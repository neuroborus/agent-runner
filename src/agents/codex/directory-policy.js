import { createHash } from "node:crypto";
import { lstat } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { createWorkspaceService } from "../../workspace/index.js";
import { deepFreeze, isRecord } from "../adapter-contract.js";

const PROFILE = "agent_runner_directory";
const CONTRACT = "codex-declared-directory-v1";

// The named-profile route cannot enforce an existing regular-file write root.
// Never substitute its parent: that would grant undeclared sibling writes.
export async function assertDirectoryOutputSupport(request, AdapterError) {
  if (request.access !== "workspace-write" || !request.workspacePolicy) return;
  assertLiteralPermissionPaths(
    request.workspacePolicy.outputPaths ?? [],
    AdapterError,
  );
  let hasMissingOutput = false;
  for (const path of request.workspacePolicy.outputPaths ?? []) {
    let stat;
    try {
      stat = await lstat(path);
    } catch (cause) {
      if (cause.code === "ENOENT") {
        if (
          request.preparableOutputPaths === undefined ||
          request.preparableOutputPaths.includes(path)
        )
          continue;
        hasMissingOutput = true;
        continue;
      }
      throw directoryPolicyError(AdapterError);
    }
    if (stat.isFile())
      throw new AdapterError(
        "Codex named-profile access does not support existing regular-file output roots. " +
          "Use directory outputs or a supported backend in an authorized fresh run.",
        {
          code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
          diagnosticClass: "capability_existing_file_output",
        },
      );
  }
  if (hasMissingOutput)
    throw new AdapterError(
      "Codex output root is missing and exact-file creation is unsupported. " +
        "Declare a directory with a trailing / or select a supported backend in an authorized fresh run.",
      {
        code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
        diagnosticClass: "capability_missing_output",
      },
    );
}

// config/read may serialize these optional permission-profile settings as null.
// Normalize only these unset defaults, never access rules or inherited policy.
const PROFILE_NULL_DEFAULTS = Object.freeze([
  "description",
  "extends",
  "workspace_roots",
  "credentials",
]);
const FILESYSTEM_NULL_DEFAULTS = Object.freeze(["glob_scan_max_depth"]);
const NETWORK_NULL_DEFAULTS = Object.freeze([
  "proxy_url",
  "enable_socks5",
  "socks_url",
  "enable_socks5_udp",
  "allow_upstream_proxy",
  "dangerously_allow_non_loopback_proxy",
  "dangerously_allow_all_unix_sockets",
  "mode",
  "domains",
  "unix_sockets",
  "allow_local_binding",
  "mitm",
  "transparent_tcp",
]);

function withoutNullDefaults(value, fields) {
  if (!isRecord(value)) return value;
  return Object.fromEntries(
    Object.entries(value).filter(
      ([key, setting]) => setting !== null || !fields.includes(key),
    ),
  );
}

function matchesDeclaredProfile(actual, expected) {
  if (!isRecord(actual)) return false;
  return isDeepStrictEqual(
    {
      ...withoutNullDefaults(actual, PROFILE_NULL_DEFAULTS),
      filesystem: withoutNullDefaults(
        actual.filesystem,
        FILESYSTEM_NULL_DEFAULTS,
      ),
      network: withoutNullDefaults(actual.network, NETWORK_NULL_DEFAULTS),
    },
    expected,
  );
}

function assertLiteralPermissionPaths(paths, AdapterError) {
  // Native filesystem keys interpret glob syntax, including backslash escapes.
  // Reject ambiguous keys to preserve literal directory bindings.
  if (paths.some((path) => /[\\*?[\]{}]/u.test(path)))
    throw directoryPolicyError(AdapterError);
}

function within(parent, path) {
  const name = relative(parent, path);
  return (
    name === "" ||
    (!isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`))
  );
}

export function directoryPolicyError(AdapterError) {
  return new AdapterError(
    "Codex declared workspace policy could not be enforced.",
    {
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "isolation_workspace_policy",
    },
  );
}

// The workspace capability owns path/control validation and race-safe content
// inspection. Native permissions narrow writes; snapshots also guard commands
// and any unexpected provider-side effects before acceptance or reconstruction.
export async function prepareDirectoryPolicy(request, AdapterError) {
  if (request.workspacePolicy === undefined) return undefined;
  const inspection = await inspectDirectoryPolicy(request, AdapterError);
  return createDirectoryProfile(inspection, "linux");
}

export async function inspectDirectoryPolicy(
  request,
  AdapterError,
  service = createWorkspaceService(),
) {
  try {
    const { kind: _kind, ...declarations } = request.workspacePolicy;
    const inspection = await service.inspect(declarations);
    const { path, identity } = inspection.bindings.find(
      (binding) => binding.path === inspection.workspacePath,
    );
    return Object.freeze({
      inspection,
      workingDirectory: Object.freeze({ path, identity }),
      request,
      AdapterError,
      service,
    });
  } catch {
    throw directoryPolicyError(AdapterError);
  }
}

export async function createDirectoryProfile(
  { inspection, request, AdapterError, service },
  form,
) {
  const windowsReadOnly = form === "windows-read-only";
  if (form !== "linux" && (!windowsReadOnly || request.access !== "read-only"))
    throw directoryPolicyError(AdapterError);
  try {
    const writable = request.access === "workspace-write";
    // The Windows form needs only the root read grant. Drive paths would be
    // interpreted as escaped filesystem patterns if emitted as literal keys.
    const literalReadPaths = windowsReadOnly
      ? []
      : [...inspection.protectedPaths, ...(request.readPaths ?? [])];
    assertLiteralPermissionPaths(
      [...(writable ? inspection.outputPaths : []), ...literalReadPaths],
      AdapterError,
    );
    const before = await service.snapshot({ inspection });
    const fingerprint = createHash("sha256")
      .update(
        JSON.stringify({
          contract: CONTRACT,
          ...(windowsReadOnly ? { form } : {}),
          access: request.access,
          inspection: {
            ...inspection,
            // These declarations remain bound by path, but their contents and
            // identities can change through authorized output/state effects
            // and runner-owned artifact publication. Explicit reads stay pinned.
            bindings: inspection.bindings.filter(
              ({ path }) =>
                path !== inspection.stateRoot &&
                !inspection.outputPaths.includes(path) &&
                (!inspection.artifactPaths.includes(path) ||
                  [
                    inspection.workspacePath,
                    inspection.taskPath,
                    ...inspection.inputPaths,
                    ...inspection.sourcePaths,
                    ...inspection.configurationPaths,
                    ...inspection.infrastructurePaths,
                  ].includes(path)),
            ),
          },
        }),
      )
      .digest("hex");
    return Object.freeze({
      fingerprint,
      permissions(storage) {
        if (windowsReadOnly && storage !== undefined)
          throw directoryPolicyError(AdapterError);
        assertLiteralPermissionPaths(
          storage ? [storage.rootPath] : [],
          AdapterError,
        );
        if (
          storage &&
          [
            inspection.workspacePath,
            inspection.stateRoot,
            ...inspection.protectedPaths,
            ...(request.storageForbiddenPaths ?? []),
          ].some(
            (path) =>
              within(path, storage.rootPath) || within(storage.rootPath, path),
          )
        )
          throw directoryPolicyError(AdapterError);
        const filesystem = {
          ":root": "read",
          ":workspace_roots": { ".": "read" },
          ...Object.fromEntries(
            (writable ? inspection.outputPaths : []).map((path) => [
              path,
              "write",
            ]),
          ),
          ...(storage ? { [storage.rootPath]: "write" } : {}),
          ...Object.fromEntries(literalReadPaths.map((path) => [path, "read"])),
        };
        return deepFreeze({
          default_permissions: PROFILE,
          permissions: {
            [PROFILE]: { filesystem, network: { enabled: false } },
          },
        });
      },
      async verify() {
        try {
          service.assertUnchanged({
            before,
            after: await service.snapshot({ inspection }),
            allowOutputs: writable,
          });
        } catch {
          throw directoryPolicyError(AdapterError);
        }
      },
      allowsChange(change) {
        const paths = [
          change?.path,
          ...(change?.kind?.move_path == null ? [] : [change.kind.move_path]),
        ];
        return (
          writable &&
          paths.every(
            (path) =>
              typeof path === "string" &&
              inspection.outputPaths.some((output) =>
                within(output, resolve(request.cwd, path)),
              ),
          )
        );
      },
    });
  } catch {
    throw directoryPolicyError(AdapterError);
  }
}

export function directoryPermissionArguments(permissions) {
  if (permissions === undefined) return [];
  const policy = permissions.permissions[PROFILE];
  const filesystem = Object.entries(policy.filesystem)
    .map(
      ([path, access]) =>
        `${JSON.stringify(path)}=${typeof access === "string" ? JSON.stringify(access) : '{"."="read"}'}`,
    )
    .join(",");
  return [
    "-c",
    `default_permissions=${JSON.stringify(PROFILE)}`,
    "-c",
    `permissions.${PROFILE}={filesystem={${filesystem}},network={enabled=false}}`,
  ];
}

export function assertDirectoryConfiguration(
  config,
  permissions,
  AdapterError,
) {
  if (
    permissions !== undefined &&
    (config?.default_permissions !== PROFILE ||
      !matchesDeclaredProfile(
        config?.permissions?.[PROFILE],
        permissions.permissions[PROFILE],
      ))
  )
    throw directoryPolicyError(AdapterError);
}

export function assertDirectorySelection(result, request, AdapterError) {
  if (
    request.directoryPermissions !== undefined &&
    (result?.activePermissionProfile?.id !== PROFILE ||
      result.activePermissionProfile.extends != null ||
      result.cwd !== request.cwd)
  )
    throw directoryPolicyError(AdapterError);
}
