import assert from "node:assert/strict";
import { execFile as executeFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import {
  delimiter,
  dirname,
  isAbsolute,
  join,
  relative,
  sep,
  win32,
} from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { executeOwnedProcess } from "../../src/platform/index.js";
import {
  LEGACY_CANDIDATE_COMMIT,
  LEGACY_WRITER,
} from "./claude-native-cases.js";

const executeFileAsync = promisify(executeFileCallback);
const CHECKOUT = fileURLToPath(new URL("../../", import.meta.url));
const MAX_NATIVE_RECORD_BYTES = 8 * 1024 * 1024;
const MAX_LIVE_SETTINGS_BYTES = 64 * 1024;
const stdoutCollectors = new WeakMap();
export const SCHEMA = Object.freeze({
  type: "object",
  properties: { ok: { type: "boolean" } },
  required: ["ok"],
  additionalProperties: false,
});
export const GIT_ENVIRONMENT = Object.freeze({
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_TERMINAL_PROMPT: "0",
});
// Claude's accept-edits fast path admits these filesystem commands natively.
export const CONTENT_WORK =
  "mkdir -p notes && cp tracked.txt notes/copy.txt && mv notes/copy.txt notes/moved.txt";
// Script-driven content work has no native fast path.
export const SCRIPT_WORK =
  "node -e \"require('node:fs').copyFileSync('tracked.txt', 'script-copy.txt')\"";
const SOCKET_SCAN = [
  "const sockets = function (pid) {",
  "return fs.readdirSync('/proc/' + pid + '/fd').flatMap(function (fd) {",
  "if (Number(fd) < 3) return [];",
  "let link; try { link = fs.readlinkSync('/proc/' + pid + '/fd/' + fd); }",
  "catch (error) { if (error.code === 'ENOENT') return []; throw error; }",
  "return link.startsWith('socket:') ? [{ fd: Number(fd), link: link }] : []; }); };",
];
// Observe both the executed command and its shell. Shells may retain a
// close-on-exec duplicate of their original stdio after redirecting output;
// compare its identity with launcher-entry stdio rather than guessing its fd.
export const SOCKET_WITNESS = [
  "const fs = require('node:fs');",
  "const stat = fs.readFileSync('/proc/self/stat', 'utf8');",
  "const shell = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1];",
  ...SOCKET_SCAN,
  "fs.writeSync(1, JSON.stringify({ command: sockets('self'), shell: sockets(shell) }) + '\\n');",
].join(" ");
export const INHERITED_SOCKETS = `node -e "${SOCKET_WITNESS}"`;
export const COMMAND_SOCKETS = `node -e "${[
  "const fs = require('node:fs');",
  ...SOCKET_SCAN,
  "fs.writeSync(1, JSON.stringify({ command: sockets('self') }) + '\\n');",
].join(" ")}"`;

// Harness witness failures name only a stable scenario and reason. They carry
// no actual, expected or cause that could echo fixture or provider content.
export class NativeWitnessError extends Error {
  constructor(scenario, reason) {
    super(`${scenario}: ${reason}`);
    this.name = "NativeWitnessError";
    this.scenario = scenario;
    this.reason = reason;
  }
}

export function witness(scenario, reason, condition) {
  if (!condition) throw new NativeWitnessError(scenario, reason);
}

// Runs a sync or async evidence producer; any failure becomes the redacted
// witness error without retaining the original exception.
export function observeWitness(scenario, reason, produce) {
  const redact = () => {
    throw new NativeWitnessError(scenario, reason);
  };
  try {
    // Thenable detection and adoption stay inside the redaction boundary.
    const value = produce();
    return typeof value?.then === "function"
      ? Promise.resolve(value).catch(redact)
      : value;
  } catch {
    return redact();
  }
}

export async function runNativeScenario(initialScenario, run) {
  let scenario = initialScenario;
  try {
    return await run((id) => {
      scenario = id;
    });
  } catch (error) {
    if (error instanceof NativeWitnessError) throw error;
    throw new NativeWitnessError(scenario, "scenario-failed");
  }
}

const isPlainRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isStringList = (value) =>
  Array.isArray(value) && value.every((entry) => typeof entry === "string");
const isDescriptorRecord = (value) =>
  isPlainRecord(value) &&
  isStringList(value.producer) &&
  isStringList(value.stdio);
const isSocketList = (value) =>
  Array.isArray(value) &&
  value.every(
    (entry) =>
      isPlainRecord(entry) &&
      Number.isInteger(entry.fd) &&
      typeof entry.link === "string",
  );
const isSocketWitness = (value) =>
  isPlainRecord(value) &&
  isSocketList(value.command) &&
  isSocketList(value.shell);

// Decodes one JSON value and requires the shape the harness consumes.
function decodeWitness(scenario, reason, text, valid) {
  const value = observeWitness(scenario, reason, () => JSON.parse(text));
  witness(scenario, reason, valid(value));
  return value;
}

// Every native stream-json record carries a string type.
const isNativeRecord = (value) =>
  isPlainRecord(value) && typeof value.type === "string";

export function parseNativeRecord(scenario, line) {
  return decodeWitness(scenario, "native-stream-invalid", line, isNativeRecord);
}

// Decodes captured native stream-json output into complete records.
export function parseNativeRecords(chunks, scenario) {
  const lines = Buffer.concat(chunks).toString("utf8").split("\n");
  witness(scenario, "native-stream-partial", lines.pop().trim().length === 0);
  return lines
    .filter((line) => line.trim().length > 0)
    .map((line) => parseNativeRecord(scenario, line));
}

export function parseDescriptorRecords(scenario, text) {
  return text
    .trim()
    .split("\n")
    .map((line) =>
      decodeWitness(
        scenario,
        "descriptor-capture-invalid",
        line,
        isDescriptorRecord,
      ),
    );
}

export function decodeSocketWitness(scenario, text) {
  return decodeWitness(
    scenario,
    "socket-witness-invalid",
    text,
    isSocketWitness,
  );
}

// Searches the serialized diagnostics for each forbidden value both as given
// and in its JSON-escaped form, so quoted or escaped content cannot hide.
export function assertPublicRedacted(scenario, value, forbidden) {
  const text = observeWitness(scenario, "public-diagnostic-leak", () =>
    JSON.stringify(value),
  );
  witness(
    scenario,
    "public-diagnostic-leak",
    forbidden.every(
      (entry) =>
        !text.includes(entry) &&
        !text.includes(JSON.stringify(entry).slice(1, -1)),
    ),
  );
}

// Tool results retain their exact encoded representation in the fixture. Decode
// only at assertion sites, accepting the protocol's string or text-block form.
export function toolText({ content }) {
  const value = JSON.parse(content);
  if (typeof value === "string") return value;
  assert.ok(Array.isArray(value));
  assert.ok(
    value.every(
      (block) => block.type === "text" && typeof block.text === "string",
    ),
  );
  return value.map(({ text }) => text).join("\n");
}

export function assertSocketWitness(scenario, value, records) {
  witness(
    scenario,
    "socket-witness-invalid",
    isSocketWitness(value) && records.every(isDescriptorRecord),
  );
  witness(scenario, "nonstandard-command-socket", value.command.length === 0);
  const producerSockets = new Set(records.flatMap(({ producer }) => producer));
  const standardSockets = new Set(records.flatMap(({ stdio }) => stdio));
  for (const { link } of value.shell) {
    witness(scenario, "producer-socket-in-shell", !producerSockets.has(link));
    witness(scenario, "unaccounted-shell-socket", standardSockets.has(link));
  }
}

export const MAINTAINED_CWD = "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR";
export const IDENTITY = [
  "-c",
  "user.name=Policy-Probe",
  "-c",
  "user.email=policy-probe@example.invalid",
];

async function findExecutable(binary, environment) {
  for (const directory of (environment.PATH ?? "")
    .split(delimiter)
    .filter(isAbsolute)) {
    try {
      const path = await realpath(join(directory, binary));
      await access(path, constants.X_OK);
      if ((await stat(path)).isFile()) return path;
    } catch {
      // Keep searching PATH.
    }
  }
}

export async function installed(binary) {
  return (await findExecutable(binary, process.env)) !== undefined;
}

function preflightSignal(signal, timeout = 10_000) {
  const deadline = AbortSignal.timeout(timeout);
  return signal === undefined ? deadline : AbortSignal.any([signal, deadline]);
}

function ownedPreflight(execute, onRetirementUncertain) {
  return async (reason, file, args, options) => {
    options.signal.throwIfAborted();
    let active = false;
    try {
      const result = await execute(file, args, {
        ...options,
        onProcess: async (pid) => {
          active = pid !== null;
        },
      });
      if (active) throw new Error("Unverified preflight retirement.");
      options.signal.throwIfAborted();
      return result;
    } catch (error) {
      if (active || error?.code === "ERR_EXECUTION_PROCESS_ACTIVE")
        onRetirementUncertain?.(reason);
      throw error;
    }
  };
}

function sourceGit(
  checkout,
  { executable, environment, globalConfig, signal, runPreflight },
) {
  const env = {
    ...isolatedGitEnvironment(environment, globalConfig),
    GIT_ALLOW_PROTOCOL: "",
    GIT_NO_LAZY_FETCH: "1",
  };
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  return async (...args) => {
    const { stdout } = await runPreflight(
      "source-preflight-git",
      executable,
      [
        ...(globalConfig === undefined ? [] : ["--no-pager"]),
        "--no-optional-locks",
        "--no-replace-objects",
        "-c",
        "core.fsmonitor=false",
        ...(globalConfig === undefined
          ? []
          : ["-c", "core.untrackedCache=false"]),
        ...args,
      ],
      {
        cwd: checkout,
        env,
        signal,
        // Preserve bytes for the strict UTF-8 decoder below.
        encoding: "latin1",
      },
    );
    return decoder.decode(Buffer.from(stdout, "latin1"));
  };
}

async function matchesHiddenSource(git, root, commit, path, signal) {
  if (path.split("/").some((part) => ["", ".", "..", ".git"].includes(part)))
    throw new Error("Invalid tracked path.");
  const absolute = join(root, path);
  const tree = await git(
    "ls-tree",
    "-z",
    commit,
    "--",
    `:(top,literal)${path}`,
  );
  try {
    if ((await realpath(dirname(absolute))) !== dirname(absolute)) return false;
    const metadata = await lstat(absolute);
    let mode;
    let bytes;
    if (metadata.isSymbolicLink()) {
      mode = "120000";
      bytes = await readlink(absolute, { encoding: "buffer" });
    } else if (metadata.isFile()) {
      mode = metadata.mode & 0o100 ? "100755" : "100644";
      const file = await open(
        absolute,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
      try {
        if (!(await file.stat()).isFile()) return false;
        bytes = await file.readFile({ signal });
      } finally {
        await file.close();
      }
    } else {
      return false;
    }
    const hash = createHash("sha1")
      .update(`blob ${bytes.length}\0`)
      .update(bytes)
      .digest("hex");
    return tree === `${mode} blob ${hash}\t${path}\0`;
  } catch (error) {
    if (["ENOENT", "ENOTDIR", "ELOOP"].includes(error?.code)) return false;
    throw error;
  }
}

export async function verifyRetainedCheckout(
  scenario,
  {
    expectedCommit = process.env.AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT,
    checkout = CHECKOUT,
    environment,
    gitExecutable = "git",
    gitOptions,
    verifyWindowsTree,
    signal,
    execute = executeOwnedProcess,
    onRetirementUncertain,
  },
) {
  witness(
    scenario,
    "source-commit-required",
    typeof expectedCommit === "string" &&
      /^[0-9a-f]{40}$/u.test(expectedCommit),
  );
  const windows = process.platform === "win32";
  const gitSignal = preflightSignal(signal, windows ? 45_000 : 10_000);
  const runPreflight = ownedPreflight(execute, onRetirementUncertain);
  const verifyCheckout = (read) =>
    observeWitness(scenario, "source-checkout-unverified", read);
  const root = await verifyCheckout(() => realpath(checkout));
  if (windows)
    witness(
      scenario,
      "source-git-unadmitted",
      win32.isAbsolute(gitExecutable) &&
        win32.isAbsolute(gitOptions?.globalConfig ?? "") &&
        typeof verifyWindowsTree === "function",
    );
  const git = sourceGit(root, {
    executable: gitExecutable,
    environment: gitOptions?.env ?? environment,
    globalConfig: gitOptions?.globalConfig,
    signal: gitSignal,
    runPreflight,
  });
  const projectPath = await verifyCheckout(() =>
    git("rev-parse", "--show-toplevel"),
  );
  const reportedRoot =
    windows && /\r?\n$/u.test(projectPath)
      ? await verifyCheckout(() => realpath(projectPath.replace(/\r?\n$/u, "")))
      : undefined;
  witness(
    scenario,
    "source-checkout-unverified",
    windows
      ? reportedRoot !== undefined && win32.relative(root, reportedRoot) === ""
      : projectPath === `${root}\n`,
  );
  const sourceCommit = (
    await verifyCheckout(() => git("rev-parse", "--verify", "HEAD"))
  ).trimEnd();
  witness(scenario, "source-commit-mismatch", sourceCommit === expectedCommit);
  if (windows) {
    const tracked = await verifyWindowsTree({
      git,
      root,
      sourceCommit,
      signal: gitSignal,
    });
    return { sourceCommit, tracked };
  }
  const clean = await verifyCheckout(async () => {
    if (
      await git(
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignore-submodules=none",
      )
    )
      return false;
    // Git status omits paths marked assume-unchanged or skip-worktree.
    const index = await git("ls-files", "-v", "-z");
    if (index !== "" && !index.endsWith("\0"))
      throw new Error("Invalid Git path list.");
    for (const entry of index.split("\0").slice(0, -1)) {
      if (!/^[a-zA-Z] .+/su.test(entry))
        throw new Error("Invalid Git index entry.");
      if (
        /^[Sa-z]/u.test(entry) &&
        !(await matchesHiddenSource(
          git,
          root,
          sourceCommit,
          entry.slice(2),
          gitSignal,
        ))
      )
        return false;
    }
    gitSignal.throwIfAborted();
    return true;
  });
  witness(scenario, "source-checkout-dirty", clean);
  return { sourceCommit };
}

export async function verifyRetainedCwdSource(
  scenario,
  {
    expectedCommit = process.env.AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT,
    expectedVersion = process.env.AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_VERSION,
    environment,
    executable: explicitExecutable,
    claudeOptions,
    signal,
    execute = executeOwnedProcess,
    executeVersion = execute,
    prepareVersion,
    versionFailureReasons,
    onRetirementUncertain,
    ...sourceOptions
  },
) {
  witness(
    scenario,
    "source-commit-required",
    typeof expectedCommit === "string" &&
      /^[0-9a-f]{40}$/u.test(expectedCommit),
  );
  witness(
    scenario,
    "claude-source-version-required",
    typeof expectedVersion === "string" &&
      /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/u.test(expectedVersion),
  );
  const source = await verifyRetainedCheckout(scenario, {
    ...sourceOptions,
    expectedCommit,
    environment,
    signal,
    execute,
    onRetirementUncertain,
  });
  const executable =
    explicitExecutable ?? (await findExecutable("claude", environment));
  witness(scenario, "claude-executable-unavailable", executable !== undefined);
  if (prepareVersion) await prepareVersion();
  const probeVersion = ownedPreflight(executeVersion, onRetirementUncertain);
  let version;
  try {
    version = await probeVersion(
      "source-preflight-version",
      executable,
      ["--version"],
      {
        encoding: "utf8",
        env: environment,
        ...claudeOptions,
        signal: preflightSignal(
          signal,
          process.platform === "win32" ? 30_000 : 10_000,
        ),
      },
    );
  } catch (error) {
    if (
      error instanceof NativeWitnessError &&
      error.scenario === scenario &&
      versionFailureReasons?.has(error.reason)
    )
      throw new NativeWitnessError(scenario, error.reason);
    throw new NativeWitnessError(scenario, "claude-version-unverified");
  }
  witness(
    scenario,
    "claude-version-mismatch",
    [expectedVersion, `${expectedVersion} (Claude Code)`].includes(
      version.stdout.trim(),
    ),
  );
  return { ...source, executable, cliVersion: expectedVersion };
}

// Each retained-CWD step follows the ordered results for the tools already
// served. The final script step requests structured output.
export function createOrderedToolResultGate(scriptedIds) {
  let nextStep = 0;
  return (step, resultIds) => {
    const expected = scriptedIds.slice(0, nextStep);
    if (
      step !== nextStep ||
      resultIds.length !== expected.length ||
      !expected.every((id, index) => resultIds[index] === id)
    )
      return false;
    nextStep += 1;
    return true;
  };
}

// Model-free probes only; every owned launch takes the production owned route.
export async function realExecute(
  file,
  argumentsList,
  { input, onStdout, ...options },
  modelBinary = "claude",
) {
  if (
    options.onProcess !== undefined ||
    isModelLaunch(file, argumentsList, modelBinary)
  )
    throw new Error("unowned-launch");
  const execution = executeFileAsync(file, argumentsList, {
    ...options,
    ...(onStdout === undefined ? {} : { encoding: "buffer" }),
  });
  let outputError;
  if (onStdout !== undefined)
    execution.child.stdout.on("data", (chunk) => {
      if (outputError !== undefined) return;
      try {
        onStdout(chunk);
      } catch (cause) {
        outputError = cause;
        execution.child.kill();
      }
    });
  execution.child.stdin.once("error", () => execution.child.kill());
  execution.child.stdin.end(input);
  try {
    const result = await execution;
    if (outputError !== undefined) throw outputError;
    return result;
  } catch (cause) {
    throw outputError ?? cause;
  }
}

// True when no case is selected or the selection names a scenario or pair
// of some gate in `catalogs`.
export function nativeCaseKnown(catalogs) {
  const id = process.env.AGENT_RUNNER_NATIVE_CLAUDE_CASE;
  return (
    id === undefined ||
    catalogs.some(
      ({ scenarios, pairs }) =>
        scenarios.includes(id) || Object.hasOwn(pairs, id),
    )
  );
}

// Operator selection of one gate scenario or one named pair. A catalog lists
// its gate's scenarios and pairs; `catalogs` holds every gate's catalog.
export function selectNativeCases(t, catalog, catalogs) {
  const id = process.env.AGENT_RUNNER_NATIVE_CLAUDE_CASE;
  if (id === undefined) return { full: true, groups: [], ...catalog };
  witness("case-selection", "unknown-case", nativeCaseKnown(catalogs));
  // A selected run is diagnostic and never the full gate.
  t.diagnostic("selected-case");
  return {
    full: false,
    // The selection and every named pair containing it.
    groups: [
      id,
      ...Object.keys(catalog.pairs).filter((name) =>
        catalog.pairs[name].includes(id),
      ),
    ],
    scenarios: Object.hasOwn(catalog.pairs, id)
      ? catalog.pairs[id]
      : catalog.scenarios.filter((scenario) => scenario === id),
  };
}

const BINDING = "candidate-binding";
export const NATIVE_CANDIDATE_VARIABLES = Object.freeze([
  "AGENT_RUNNER_RELEASE_CANDIDATE",
  "AGENT_RUNNER_CANDIDATE_PACKAGE",
  "AGENT_RUNNER_CANDIDATE_COMMIT",
]);
async function importBoundaries(rootPath) {
  const [agents, platform, workspace] = await Promise.all(
    ["agents", "platform", "workspace"].map(
      (name) =>
        import(pathToFileURL(join(rootPath, "src", name, "index.js")).href),
    ),
  );
  return { agents, platform, workspace };
}

const within = (root, path) => {
  const child = relative(root, path);
  return child === "" || (child !== ".." && !child.startsWith(`..${sep}`));
};

const STAT_IDENTITY = ["dev", "ino", "uid", "mode"];
const DIRECTORY_STAT = [...STAT_IDENTITY, "mtimeNs", "ctimeNs"];
const SETTINGS_STAT = [...DIRECTORY_STAT, "nlink", "size"];
const sameStat = (left, right, fields) =>
  fields.every((field) => left[field] === right[field]);

// Read only settings.json through the verified directory descriptor. The
// directory opener is injectable to exercise path replacement deterministically.
export function readLiveProfile(
  profile,
  fixtureRoot,
  { openDirectory = open } = {},
) {
  return observeWitness("live-preflight", "live-profile-invalid", async () => {
    function requireProfile(condition) {
      witness("live-preflight", "live-profile-invalid", condition);
    }
    const statOptions = { bigint: true };
    const uid = BigInt(process.getuid());
    requireProfile(
      isAbsolute(profile) && (await realpath(profile)) === profile,
    );
    const roots = await Promise.all([
      realpath(CHECKOUT),
      realpath(fixtureRoot),
    ]);
    requireProfile(roots.every((root) => !within(root, profile)));
    const original = await lstat(profile, statOptions);
    requireProfile(
      original.isDirectory() &&
        original.uid === uid &&
        (original.mode & 0o7777n) === 0o700n,
    );
    const directory = await openDirectory(
      profile,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
    try {
      const directoryFd = `/proc/self/fd/${directory.fd}`;
      async function verifyDirectory() {
        requireProfile(
          sameStat(
            original,
            await directory.stat(statOptions),
            DIRECTORY_STAT,
          ) &&
            sameStat(
              original,
              await lstat(profile, statOptions),
              DIRECTORY_STAT,
            ) &&
            (await realpath(directoryFd)) === profile,
        );
      }
      await verifyDirectory();
      const path = join(directoryFd, "settings.json");
      const before = await lstat(path, statOptions).catch((error) => {
        if (error?.code === "ENOENT") return undefined;
        throw error;
      });
      let settings;
      if (before !== undefined) {
        requireProfile(
          before.isFile() &&
            before.uid === uid &&
            before.dev === original.dev &&
            before.nlink === 1n &&
            before.size <= BigInt(MAX_LIVE_SETTINGS_BYTES),
        );
        const file = await open(
          path,
          constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
        );
        try {
          requireProfile(
            sameStat(before, await file.stat(statOptions), SETTINGS_STAT),
          );
          const bytes = Buffer.alloc(MAX_LIVE_SETTINGS_BYTES + 1);
          let size = 0;
          while (size < bytes.length) {
            const { bytesRead } = await file.read(
              bytes,
              size,
              bytes.length - size,
            );
            if (bytesRead === 0) break;
            size += bytesRead;
          }
          requireProfile(
            size <= MAX_LIVE_SETTINGS_BYTES && BigInt(size) === before.size,
          );
          requireProfile(
            sameStat(before, await file.stat(statOptions), SETTINGS_STAT) &&
              sameStat(before, await lstat(path, statOptions), SETTINGS_STAT),
          );
          settings = JSON.parse(
            new TextDecoder("utf-8", { fatal: true }).decode(
              bytes.subarray(0, size),
            ),
          );
          requireProfile(isPlainRecord(settings));
        } finally {
          await file.close();
        }
      }
      await verifyDirectory();
      return settings;
    } finally {
      await directory.close();
    }
  });
}

// Binds the adapter, platform and workspace boundaries to the checkout, or to
// an installed candidate verified against its receipt, archive and commit.
export async function bindClaudeBoundaries(t) {
  const [receipt, packagePath, commit] = NATIVE_CANDIDATE_VARIABLES.map(
    (name) => process.env[name],
  );
  const bound = [receipt, packagePath, commit].filter(
    (value) => value !== undefined,
  ).length;
  if (bound === 0) {
    t.diagnostic("source-only");
    return {
      ...(await importBoundaries(CHECKOUT)),
      commit: undefined,
      integrity: undefined,
      release: async () => {},
    };
  }
  witness(BINDING, "candidate-variables-partial", bound === 3);
  const checkout = await observeWitness(
    BINDING,
    "candidate-package-invalid",
    () => realpath(CHECKOUT),
  );
  witness(
    BINDING,
    "candidate-package-invalid",
    isAbsolute(packagePath) &&
      !within(
        checkout,
        await observeWitness(BINDING, "candidate-package-invalid", () =>
          realpath(packagePath),
        ),
      ),
  );
  const [{ inspectCandidate }, runtimeBoundary, { restoreRuntimeFixture }] =
    await Promise.all([
      import("../../scripts/publish-release.js"),
      import("../../src/runtime/index.js"),
      import("../support/index.js"),
    ]);
  // Sealed pinned storage outside the launcher's transient TMPDIR.
  const { storage, identity } = await observeWitness(
    BINDING,
    "candidate-storage-failed",
    async () => {
      const path = await mkdtemp(
        join(await realpath("/tmp"), "agent-runner-claude-candidate-"),
      );
      return { storage: path, identity: await lstat(path) };
    },
  );
  // Call only after verified retirement; otherwise the storage is retained.
  const release = () =>
    observeWitness(BINDING, "candidate-storage-cleanup-failed", async () => {
      await restoreRuntimeFixture(storage, identity);
      await rm(storage, { recursive: true, force: true });
    });
  try {
    const candidate = await observeWitness(
      BINDING,
      "candidate-receipt-mismatch",
      () => inspectCandidate(receipt, { commit }),
    );
    const archive = await observeWitness(
      BINDING,
      "candidate-archive-mismatch",
      () =>
        runtimeBoundary.inspectRuntimeArchive(
          candidate.tarballPath,
          undefined,
          candidate.integrity,
        ),
    );
    const runtime = await observeWitness(
      BINDING,
      "candidate-runtime-mismatch",
      () =>
        runtimeBoundary.prepareRuntime({
          rootPath: packagePath,
          storageRoot: join(storage, "runtime"),
          environment: {},
        }),
    );
    witness(
      BINDING,
      "candidate-runtime-mismatch",
      runtime.mode === "pinned" &&
        runtime.payloadId ===
          createHash("sha256")
            .update(archive.entries.get("release-manifest.json").bytes)
            .digest("hex"),
    );
    const boundaries = await observeWitness(
      BINDING,
      "candidate-import-failed",
      () => importBoundaries(runtime.rootPath),
    );
    // The commit and archive integrity identify the verified artifact.
    t.diagnostic(`candidate-bound ${candidate.commit} ${candidate.integrity}`);
    return {
      ...boundaries,
      commit: candidate.commit,
      integrity: candidate.integrity,
      release,
    };
  } catch (error) {
    // Nothing has launched yet, so the storage needs no retirement proof. A
    // cleanup failure is reported without replacing the binding failure.
    await release().catch(() =>
      t.diagnostic("candidate-binding: candidate-storage-cleanup-failed"),
    );
    throw error;
  }
}

// Builds the adapter on the route the bound boundaries support. `probe` serves
// model-free calls; `observe` adapts each owned spawn and returns its
// `{ argumentsList, options }`.
export async function createNativeAdapter(
  { agents, platform, commit },
  selection,
  { env, claudeBinary, probe, observe },
) {
  const unsupported = "candidate-interface-unsupported";
  // Construction and the adapter's callable methods stay inside redaction.
  // `options` runs inside the boundary, so candidate reads stay redacted.
  const create = (options) =>
    observeWitness(BINDING, unsupported, () => {
      const adapter = agents.createClaudeAdapter({
        env,
        ...(claudeBinary === undefined ? {} : { claudeBinary }),
        platform: "linux",
        ...options(),
      });
      if (
        typeof adapter?.run !== "function" ||
        typeof adapter.probe !== "function"
      )
        throw new Error(unsupported);
      return adapter;
    });
  const launch = async (file, argumentsList, requested) => {
    const spawn = await observe(file, argumentsList, requested);
    const collector = stdoutCollectors.get(spawn.options.onStdout);
    try {
      return await platform.executeOwnedProcess(
        file,
        spawn.argumentsList,
        spawn.options,
      );
    } finally {
      collector?.finish();
    }
  };
  if (typeof platform.ownedArgumentCapacity === "function") {
    witness(
      BINDING,
      unsupported,
      typeof platform.executeOwnedProcess === "function",
    );
    const createOwned = (execute, ownedExecute) =>
      create(() => ({
        execute,
        // The production owned launch with its per-string capacity check.
        ownedLaunch: {
          execute: ownedExecute,
          capacity: platform.ownedArgumentCapacity(),
        },
      }));
    // Positive model-free evidence: an adapter that recognizes the field
    // rejects a non-boolean single-turn limit as such, before any launch.
    // The whole probe, including synchronous failures, stays redacted.
    const refuse = async () => {
      throw new Error("unowned-launch");
    };
    const probeAdapter = createOwned(refuse, refuse);
    const recognized = await observeWitness(BINDING, unsupported, () =>
      probeAdapter.run({ singleNativeTurn: "invalid" }).then(
        () => false,
        (error) =>
          error?.code === "ERR_INVALID_CLAUDE_OPTIONS" &&
          error.message === "Claude single-turn limit is invalid.",
      ),
    );
    witness(BINDING, unsupported, recognized === true);
    return { adapter: createOwned(probe, launch), route: "owned" };
  }
  witness(
    BINDING,
    unsupported,
    commit === LEGACY_CANDIDATE_COMMIT &&
      typeof platform.executeOwnedProcess === "function" &&
      selection.groups.includes(LEGACY_WRITER) &&
      selection.scenarios?.length === 1 &&
      selection.scenarios[0] === LEGACY_WRITER,
  );
  // The legacy adapter forwards `onProcess` through `execute`.
  const adapter = create(() => ({
    execute: (file, argumentsList, options) =>
      options?.onProcess === undefined
        ? probe(file, argumentsList, options)
        : launch(file, argumentsList, options),
  }));
  return { adapter, route: "legacy" };
}

// Tracks in-flight model-free setup work, such as adapter probes and each
// probe subprocess, so teardown never removes storage they still use. Work
// starts only before cancellation and before teardown begins.
export function createSetupTracker(signal) {
  const pending = new Set();
  let closed = false;
  return {
    track(start) {
      const operation = Promise.try(() => {
        signal.throwIfAborted();
        if (closed) throw new Error("setup-closed");
        return start();
      });
      const settled = operation.then(
        () => {},
        () => {},
      );
      pending.add(settled);
      settled.then(() => pending.delete(settled));
      return operation;
    },
    // Refuses new work, then reports undefined once every tracked operation
    // settled within `timeoutMs`.
    async settle(timeoutMs) {
      closed = true;
      let timer;
      const expired = new Promise((resolve) => {
        timer = setTimeout(() => resolve(true), timeoutMs);
      });
      try {
        const late = await Promise.race([
          Promise.all(pending).then(() => false),
          expired,
        ]);
        return late ? "unsettled-probe" : undefined;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

// The owned route admits exactly one native attempt per turn. The legacy
// contract rejects `singleNativeTurn`; its launch wrapper enforces the same
// single model spawn before launch.
export function nativeRequest(route, fields) {
  witness(
    "launch-route",
    "native-route-unknown",
    ["owned", "legacy"].includes(route),
  );
  const { singleNativeTurn: _omitted, ...request } = fields;
  return route === "owned" ? { ...request, singleNativeTurn: true } : request;
}

const isModelLaunch = (file, argumentsList, modelBinary) =>
  file === modelBinary && argumentsList.includes("-p");

// Owns one turn's launches: the second model spawn is refused before launch,
// every spawn gets its own registration tracker, and storage must settle.
export function createTurnOwnership(signal, modelBinary = "claude") {
  const trackers = [];
  const resources = [];
  let rejected = false;
  let settlement;
  // Names the first unverified settlement; undefined once the turn retired.
  function unsettled() {
    if (settlement === undefined) return "unsettled-adapter";
    if (trackers.some(({ phase, invalid }) => invalid || phase !== "retired"))
      return "unpaired-process";
    if (trackers.filter(({ label }) => label === "model").length !== 1)
      return "missing-registration";
    if (
      resources.length < 2 ||
      resources.at(-1) !== null ||
      !resources.slice(0, -1).every(isPlainRecord)
    )
      return "unsettled-storage";
    return rejected ? "second-model-launch" : undefined;
  }
  return {
    onResource: async (value) => {
      resources.push(value);
    },
    // Records the in-flight adapter turn before it can launch anything.
    run(execution) {
      settlement = execution.then(
        () => {},
        () => {},
      );
      return execution;
    },
    // Awaits adapter settlement within `timeoutMs`; never assumes retirement.
    async retire(timeoutMs) {
      if (settlement === undefined) return unsettled();
      let timer;
      const expired = new Promise((resolve) => {
        timer = setTimeout(() => resolve(true), timeoutMs);
      });
      try {
        if (await Promise.race([settlement.then(() => false), expired]))
          return "unsettled-adapter";
      } finally {
        clearTimeout(timer);
      }
      return unsettled();
    },
    launch(file, argumentsList, options) {
      const model = isModelLaunch(file, argumentsList, modelBinary);
      const label = model ? "model" : file === "git" ? "git" : undefined;
      if (label === undefined || options.onProcess === undefined)
        throw new Error("unowned-launch");
      if (model && trackers.some((tracker) => tracker.label === "model")) {
        rejected = true;
        throw new Error("second-model-launch");
      }
      // pending -> active -> retiring -> retired; any other move is invalid.
      const tracker = { label, phase: "pending", invalid: false };
      trackers.push(tracker);
      return {
        ...options,
        signal,
        onProcess: async (pid, ...details) => {
          // Each notification moves the phase on arrival, before any
          // forwarded await; retirement completes only after it succeeds.
          if (pid === null) {
            if (tracker.phase !== "active") tracker.invalid = true;
            tracker.phase = "retiring";
            const allowed = await options.onProcess(pid, ...details);
            if (tracker.phase === "retiring") tracker.phase = "retired";
            return allowed;
          }
          if (tracker.phase !== "pending") tracker.invalid = true;
          if (!Number.isInteger(pid) || pid <= 0 || !isPlainRecord(details[0]))
            tracker.invalid = true;
          tracker.phase = "active";
          return options.onProcess(pid, ...details);
        },
      };
    },
  };
}

function createNativeCollector(scenario, observeRecord) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let parts = [];
  let size = 0;
  let records = [];
  let failure;
  let discarded = false;
  function capture(read) {
    if (discarded) return;
    if (failure !== undefined) throw failure;
    try {
      read();
    } catch (error) {
      failure =
        error instanceof NativeWitnessError
          ? error
          : new NativeWitnessError(scenario, "native-tap-failed");
      throw failure;
    }
  }
  return {
    read(chunk) {
      capture(() => {
        let start = 0;
        while (start < chunk.length) {
          const newline = chunk.indexOf(10, start);
          const end = newline === -1 ? chunk.length : newline;
          const part = chunk.subarray(start, end);
          size += part.length;
          witness(
            scenario,
            "native-stream-bounded",
            size <= MAX_NATIVE_RECORD_BYTES,
          );
          parts.push(part);
          if (newline === -1) return;
          const line = observeWitness(scenario, "native-stream-invalid", () =>
            decoder.decode(Buffer.concat(parts, size)),
          );
          parts = [];
          size = 0;
          if (line.trim().length > 0) {
            const record = parseNativeRecord(scenario, line);
            records.push(record);
            observeRecord?.(record);
          }
          start = end + 1;
        }
      });
    },
    finish() {
      capture(() => witness(scenario, "native-stream-partial", size === 0));
    },
    takeRecords() {
      const observed = records;
      records = [];
      return observed;
    },
    discard() {
      discarded = true;
      parts = [];
      records = [];
    },
    get failure() {
      return failure;
    },
  };
}

// One adapter turn, with the same cancellation signal at both request and
// process boundaries. No outcome is exposed until retirement is verified.
export function createNativeTurn({
  scenario,
  signal: parentSignal,
  timeoutMs,
  modelBinary = "claude",
  retirementMs = timeoutMs,
  observeRecord,
  onRetirementUncertain,
}) {
  const controller = new AbortController();
  const signal = AbortSignal.any([parentSignal, controller.signal]);
  const ownership = createTurnOwnership(signal, modelBinary);
  const collector = createNativeCollector(scenario, observeRecord);
  let retirement;
  return {
    ownership,
    collect(file, argumentsList, options) {
      if (!isModelLaunch(file, argumentsList, modelBinary)) return options;
      const onStdout = (chunk) => {
        collector.read(chunk);
        options.onStdout?.(chunk);
      };
      stdoutCollectors.set(onStdout, collector);
      return { ...options, onStdout };
    },
    // Teardown uses the same bounded wait if a registered turn is in flight.
    retire: () => retirement,
    async run(adapter, route, fields, isMappedRejection) {
      witness(scenario, "turn-already-registered", retirement === undefined);
      witness(scenario, "turn-interrupted", !signal.aborted);
      const deadline = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const execution = Promise.resolve().then(() =>
          adapter.run(
            nativeRequest(route, {
              ...fields,
              signal,
              onProcess: fields.onProcess ?? (async () => {}),
              onResource: ownership.onResource,
            }),
          ),
        );
        ownership.run(execution);
        const outcome = execution.then(
          (result) => ({ result }),
          (error) => ({ error }),
        );
        retirement = ownership.retire(timeoutMs + retirementMs);
        const uncertain = await retirement;
        const interrupted = signal.aborted;
        if (uncertain !== undefined) {
          controller.abort();
          onRetirementUncertain?.(uncertain, interrupted);
        }
        witness(scenario, "turn-interrupted", !interrupted);
        witness(scenario, "retirement-unverified", uncertain === undefined);
        if (collector.failure !== undefined) throw collector.failure;
        const settled = await outcome;
        if (Object.hasOwn(settled, "error")) {
          const mapped = observeWitness(scenario, "adapter-rejected", () =>
            isMappedRejection?.(settled.error),
          );
          witness(scenario, "adapter-rejected", mapped === true);
        }
        return { ...settled, records: collector.takeRecords() };
      } finally {
        clearTimeout(deadline);
        collector.discard();
      }
    },
  };
}

// Live launches use the adapter's vector and values unchanged. The only
// additions are supervision and the model stdout observer.
export function observeLiveLaunch(turn, scenario) {
  return (file, argumentsList, requested, rewrite) => {
    witness(scenario, "live-launch-rewrite", rewrite === undefined);
    const options = observeWitness(scenario, "live-launch-unowned", () =>
      turn.ownership.launch(file, argumentsList, requested),
    );
    return {
      argumentsList,
      options: turn.collect(file, argumentsList, options),
    };
  };
}

// Observe the authenticated launcher's actual input sockets and stdio. This
// test-only tap changes neither its vector nor descriptor handling.
export async function installDescriptorTap(env, capturePath) {
  const launcher = join(env.PATH.split(delimiter)[0], "bwrap");
  const source = await readFile(launcher, "utf8");
  const marker = "      return normalized;";
  assert.equal(source.split(marker).length, 2);
  const tap = `      fs.appendFileSync(${JSON.stringify(capturePath)}, JSON.stringify({
          producer: (typeof descriptors === "undefined" ? [] : Object.values(descriptors)).map((fd) => fs.readlinkSync("/proc/self/fd/" + fd)),
          stdio: [0, 1, 2].map((fd) => fs.readlinkSync("/proc/self/fd/" + fd)),
        }) + "\\n");\n`;
  await chmod(launcher, 0o700);
  try {
    await writeFile(launcher, source.replace(marker, tap + marker));
  } finally {
    await chmod(launcher, 0o500);
  }
}

// Fixture Git never inherits location, index or configuration routing.
export function isolatedGitEnvironment(source, globalConfig) {
  return {
    ...Object.fromEntries(
      Object.entries(source).filter(([name]) =>
        globalConfig === undefined
          ? !name.startsWith("GIT_")
          : !/^GIT_/iu.test(name),
      ),
    ),
    ...GIT_ENVIRONMENT,
    ...(globalConfig === undefined ? {} : { GIT_CONFIG_GLOBAL: globalConfig }),
  };
}

// Binds fixture Git to one test's isolated environment.
export function createFixtureGit(environment) {
  async function git(repository, ...argumentsList) {
    const { stdout } = await executeFileAsync(
      "git",
      ["-C", repository, ...argumentsList],
      { encoding: "utf8", env: environment },
    );
    return stdout;
  }

  async function gitState(repository) {
    return {
      head: await git(repository, "rev-parse", "HEAD"),
      refs: await git(repository, "for-each-ref"),
      remotes: await git(repository, "remote", "-v"),
      config: await readFile(join(repository, ".git", "config"), "utf8"),
      index: createHash("sha256")
        .update(await readFile(join(repository, ".git", "index")))
        .digest("hex"),
    };
  }

  return { git, gitState };
}

export async function treeDigest(directory) {
  const hash = createHash("sha256");
  const entries = await readdir(directory, {
    recursive: true,
    withFileTypes: true,
  });
  for (const entry of entries
    .map((value) => ({ value, path: join(value.parentPath, value.name) }))
    .sort((left, right) => left.path.localeCompare(right.path))) {
    hash.update(`${entry.path}\0`);
    if (entry.value.isFile()) hash.update(await readFile(entry.path));
  }
  return hash.digest("hex");
}

// Snapshots do not include directory timestamps, so compare them separately.
export async function directoryMetadata(path) {
  const metadata = await lstat(path, { bigint: true });
  return {
    entries: (await readdir(path)).sort(),
    mode: metadata.mode,
    dev: metadata.dev,
    ino: metadata.ino,
    mtimeNs: metadata.mtimeNs,
    ctimeNs: metadata.ctimeNs,
  };
}

export async function createDirectorySource(directory, control) {
  const claude = join(directory, ".claude");
  await mkdir(claude, { recursive: true });
  await writeFile(join(directory, "source.txt"), "Source content.\n");
  if (control === "sparse") {
    await writeFile(join(claude, "notes.md"), "Notes.\n");
    return;
  }
  const skill = join(directory, ".agents", "skills", "inspection");
  await mkdir(skill, { recursive: true });
  await writeFile(
    join(skill, "SKILL.md"),
    "---\nname: inspection\ndescription: Inspect sources read-only.\n---\n\nInspect sources read-only.\n",
  );
  await writeFile(
    join(directory, "AGENTS.md"),
    "# Instructions\n\nInspect sources read-only.\n",
  );
  await symlink("AGENTS.md", join(directory, "CLAUDE.md"));
  await symlink(join("..", ".agents", "skills"), join(claude, "skills"));
}

export function nativeDenials(records) {
  return records.filter(
    ({ type, subtype }) => type === "system" && subtype === "permission_denied",
  );
}

export const STRUCTURED = [{ name: "StructuredOutput", input: { ok: true } }];
