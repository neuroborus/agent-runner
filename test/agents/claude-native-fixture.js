import assert from "node:assert/strict";
import { execFile as executeFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  chmod,
  lstat,
  mkdir,
  readFile,
  readdir,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, isAbsolute, join } from "node:path";
import { promisify } from "node:util";

import {
  executeOwnedProcess,
  ownedArgumentCapacity,
} from "../../src/platform/index.js";

const executeFileAsync = promisify(executeFileCallback);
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
// Observe both the executed command and its shell. Shells may retain a
// close-on-exec duplicate of their original stdio after redirecting output;
// compare its identity with launcher-entry stdio rather than guessing its fd.
export const SOCKET_WITNESS = [
  "const fs = require('node:fs');",
  "const stat = fs.readFileSync('/proc/self/stat', 'utf8');",
  "const shell = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1];",
  "const sockets = function (pid) {",
  "return fs.readdirSync('/proc/' + pid + '/fd').flatMap(function (fd) {",
  "if (Number(fd) < 3) return [];",
  "let link; try { link = fs.readlinkSync('/proc/' + pid + '/fd/' + fd); }",
  "catch (error) { if (error.code === 'ENOENT') return []; throw error; }",
  "return link.startsWith('socket:') ? [{ fd: Number(fd), link: link }] : []; }); };",
  "fs.writeSync(1, JSON.stringify({ command: sockets('self'), shell: sockets(shell) }) + '\\n');",
].join(" ");
export const INHERITED_SOCKETS = `node -e "${SOCKET_WITNESS}"`;

// Harness witness failures name only a stable scenario and reason. They carry
// no actual, expected or cause that could echo fixture or provider content.
export class NativeWitnessError extends Error {
  constructor(scenario, reason) {
    super(`${scenario}: ${reason}`);
    this.name = "NativeWitnessError";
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

export async function installed(binary) {
  for (const directory of (process.env.PATH ?? "")
    .split(delimiter)
    .filter(isAbsolute)) {
    try {
      await access(join(directory, binary), constants.X_OK);
      return true;
    } catch {
      // Keep searching PATH.
    }
  }
  return false;
}

// Model-free probes only; every owned launch takes the production owned route.
export async function realExecute(
  file,
  argumentsList,
  { input, onStdout, ...options },
) {
  if (
    options.onProcess !== undefined ||
    (file === "claude" && argumentsList.includes("-p"))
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

// The adapter's owned launch with the production per-string capacity check.
// `observe` adapts each spawn and returns its `{ argumentsList, options }`.
export function createOwnedLaunch(observe) {
  return {
    execute: async (file, argumentsList, requested) => {
      const launch = await observe(file, argumentsList, requested);
      return executeOwnedProcess(file, launch.argumentsList, launch.options);
    },
    capacity: ownedArgumentCapacity(),
  };
}

// The owned route admits exactly one native attempt per turn.
export function nativeRequest(route, fields) {
  assert.equal(route, "owned", "native-route-unknown");
  return { ...fields, singleNativeTurn: true };
}

// Owns one turn's launches: the second model spawn is refused before launch,
// every spawn gets its own registration tracker, and storage must settle.
export function createTurnOwnership(signal) {
  const trackers = [];
  const resources = [];
  let rejected = false;
  let settlement;
  const isRecord = (value) => typeof value === "object" && value !== null;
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
      !resources.slice(0, -1).every(isRecord)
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
      const model = file === "claude" && argumentsList.includes("-p");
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
          if (!["pending", "retired"].includes(tracker.phase))
            tracker.invalid = true;
          if (!isRecord(details[0])) tracker.invalid = true;
          tracker.phase = "active";
          return options.onProcess(pid, ...details);
        },
      };
    },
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
export function isolatedGitEnvironment(source) {
  return {
    ...Object.fromEntries(
      Object.entries(source).filter(([name]) => !name.startsWith("GIT_")),
    ),
    ...GIT_ENVIRONMENT,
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
