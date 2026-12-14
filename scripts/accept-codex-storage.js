// Operator-owned, model-free acceptance against a separately installed package.
import assert from "node:assert/strict";
import { execFile, fork } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { constants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  watch,
  realpath,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { inspectRuntimeArchive, prepareRuntime } from "../src/runtime/index.js";
import { RUN_STATE_SCHEMA_VERSION as SOURCE_RUN_STATE_SCHEMA_VERSION } from "../src/state/index.js";

const digest = (data) => createHash("sha256").update(data).digest("hex");
const initialNamespace = "pid:[4026531836]";
const execute = promisify(execFile);
const filename = fileURLToPath(import.meta.url);
const quote = (value) => "'" + value.replaceAll("'", "'\\''") + "'";
const routes = ["nested", "enclosing", "host", "standalone"];
const args = process.argv.slice(2);
const readOption = (index, label) => {
  const prefix = `--${label}=`;
  assert.ok(args[index]?.startsWith(prefix), `Supply ${prefix}.`);
  return args[index].slice(prefix.length);
};
assert.equal(
  args[0],
  "--enable",
  "Explicit native-acceptance opt-in required.",
);
const candidate = readOption(1, "candidate");
const codex = readOption(2, "codex");
const route = readOption(3, "route");
const settlement = readOption(4, "settlement");
const isFixture =
  args[5] === "--fixture-child" && typeof process.send === "function";
assert.equal(args.length, isFixture ? 6 : 5);
assert.ok(["removed", "retained"].includes(settlement));
assert.ok(route !== "standalone" || settlement === "retained");
assert.ok(isAbsolute(candidate) && isAbsolute(codex));
assert.ok(routes.includes(route));
assert.equal(process.versions.node, "24.14.0");
assert.equal(process.platform, "linux");
assert.notEqual(
  await realpath(candidate),
  await realpath(join(dirname(filename), "..")),
);

const archivePath = process.env.AGENT_RUNNER_CANDIDATE_ARCHIVE ?? "";
const archiveIntegrity = process.env.AGENT_RUNNER_CANDIDATE_INTEGRITY ?? "";
assert.ok(isAbsolute(archivePath), "Supply the inspected candidate tarball.");
assert.match(archiveIntegrity, /^sha512-[A-Za-z0-9+/]{86}==$/u);
const archive = await inspectRuntimeArchive(
  archivePath,
  undefined,
  archiveIntegrity,
);
const root = isFixture
  ? process.env.AGENT_RUNNER_STORAGE_FIXTURE_ROOT
  : await mkdtemp(join(tmpdir(), "runner-codex-storage-acceptance-"));
assert.ok(root && isAbsolute(root));
const runtime = await prepareRuntime({
  rootPath: candidate,
  storageRoot: join(root, "runtime"),
  environment: {},
});
assert.equal(runtime.mode, "pinned");
assert.equal(
  runtime.payloadId,
  digest(archive.entries.get("release-manifest.json").bytes),
  "Installed runtime must match the complete inspected candidate.",
);

const installed = (path) =>
  import(pathToFileURL(join(runtime.rootPath, "src", path)));
const [
  { createRunner, getPipeline, parseRunnerConfiguration, createGitService },
  { createRunStore, RUN_STATE_SCHEMA_VERSION },
  { createCodexAdapter, CODEX_STORAGE_IDENTITY },
  platform,
] = await Promise.all([
  installed("index.js"),
  installed("state/index.js"),
  installed("agents/codex/index.js"),
  installed("platform/index.js"),
]);
assert.equal(RUN_STATE_SCHEMA_VERSION, SOURCE_RUN_STATE_SCHEMA_VERSION);

const identity = (stat) => ({
  device: String(stat.dev),
  inode: String(stat.ino),
});

async function scratchTree(resource) {
  const root = await lstat(resource.path, { bigint: true });
  assert.equal(root.mode & 0o7777n, 0o700n);
  assert.deepEqual(identity(root), resource.directory);
  const parent = await lstat(resource.root.path, { bigint: true });
  if (resource.root.private !== false)
    assert.equal(parent.mode & 0o7777n, 0o700n);
  assert.deepEqual(identity(parent), {
    device: resource.root.device,
    inode: resource.root.inode,
  });
  const result = {};
  async function inspect(path, prefix) {
    for (const name of (await readdir(path)).sort()) {
      const file = join(path, name);
      const stat = await lstat(file, { bigint: true });
      const entry = join(prefix, name);
      result[entry] = { ...identity(stat), mode: String(stat.mode) };
      if (stat.isDirectory()) await inspect(file, entry);
      else {
        assert.ok(stat.isFile(), "Unexpected scratch fixture entry.");
        result[entry].digest = digest(await readFile(file));
      }
    }
  }
  await inspect(resource.path, "");
  for (const name of ["tmp", "cache", "runtime"]) {
    const { device, inode } = result[name];
    assert.deepEqual({ device, inode }, resource.children[name]);
  }
  return result;
}

function fixtureCommand({ nonce, output, acknowledge }) {
  const script = `
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const dirs = ["TMPDIR", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"].map(key => process.env[key]);
const scratch = path.dirname(dirs[0]);
assert.ok(dirs.every(dir => path.dirname(dir) === scratch));
const nonce = ${JSON.stringify(nonce)};
const token = process.env.AGENT_RUNNER_OWNED_PROCESS;
const payload = JSON.stringify({ nonce, token });
assert.match(process.env.AGENT_RUNNER_OWNED_PROCESS, /^[a-f0-9]{64}$/);
for (const dir of dirs) fs.writeFileSync(path.join(dir, ${JSON.stringify(nonce)}), payload, { flag: "wx" });
const denied = action => assert.throws(action, error => ["EACCES", "EPERM", "EROFS", "EBUSY"].includes(error.code));
denied(() => fs.writeFileSync(path.join(path.dirname(scratch), ${JSON.stringify(nonce)}), payload, { flag: "wx" }));
denied(() => fs.renameSync(scratch, scratch + "-renamed"));
const witness = ${JSON.stringify(output)};
fs.writeFileSync(witness + ".pending", JSON.stringify({ nonce, token, scratch }), { flag: "wx" });
fs.renameSync(witness + ".pending", witness);
const deadline = process.hrtime.bigint() + 30_000_000_000n;
const pause = new Int32Array(new SharedArrayBuffer(4));
for (;;) {
  try {
    assert.equal(fs.readFileSync(${JSON.stringify(acknowledge)}, "utf8"), nonce);
    break;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  assert.ok(process.hrtime.bigint() < deadline, "External process capture did not complete.");
  Atomics.wait(pause, 0, 0, 25);
}
console.log(nonce);
`;
  return `${quote(process.execPath)} -e ${quote(script)}`;
}

async function captureProcess(pid, bootId, token) {
  try {
    const stat = await readFile(`/proc/${pid}/stat`, "utf8");
    const fields = stat
      .slice(stat.lastIndexOf(")") + 2)
      .trim()
      .split(/\s+/u);
    const startTicks = fields[19];
    if (!/^\d+$/u.test(startTicks)) return null;
    const owner = digest(`${pid}\0${bootId}\0${startTicks}`) === token;
    const inherited = (
      await readFile(`/proc/${pid}/environ`).catch((error) => {
        if (!["EACCES", "EPERM"].includes(error.code)) throw error;
        return Buffer.alloc(0);
      })
    )
      .toString()
      .split("\0")
      .includes(`AGENT_RUNNER_OWNED_PROCESS=${token}`);
    const namespace = await readlink(`/proc/${pid}/ns/pid`).catch((error) => {
      if (!["EACCES", "EPERM"].includes(error.code)) throw error;
      return null;
    });
    return {
      pid,
      parent: Number(fields[1]),
      session: Number(fields[3]),
      startTicks,
      namespace,
      owner,
      inherited,
    };
  } catch (error) {
    if (["ENOENT", "ESRCH", "EACCES", "EPERM"].includes(error.code))
      return null;
    throw error;
  }
}

async function observeActiveCommand(fixture, signal) {
  const events = watch(dirname(fixture.output), {
    signal: AbortSignal.any([signal, AbortSignal.timeout(35_000)]),
  });
  for await (const { filename } of events) {
    if (filename === basename(fixture.output)) break;
  }
  const { nonce, token, scratch } = JSON.parse(
    await readFile(fixture.output, "utf8"),
  );
  assert.equal(nonce, fixture.nonce);
  assert.match(token, /^[a-f0-9]{64}$/u);
  const bootId = (
    await readFile("/proc/sys/kernel/random/boot_id", "utf8")
  ).trim();
  const processes = (
    await Promise.all(
      (await readdir("/proc"))
        .filter((name) => /^\d+$/u.test(name))
        .map((name) => captureProcess(Number(name), bootId, token)),
    )
  ).filter(Boolean);
  const owners = processes.filter(({ owner }) => owner);
  assert.equal(
    owners.length,
    1,
    "The active scratch token must identify one supervisor.",
  );
  const [supervisor] = owners;
  assert.ok(supervisor.namespace);
  const consumers = processes.filter(
    (process) => process.inherited && !process.owner,
  );
  assert.ok(
    consumers.length >= 2,
    "Capture the App Server and native command while active.",
  );
  if (route === "standalone") assert.equal(supervisor.session, supervisor.pid);
  for (const consumer of consumers) {
    assert.ok(consumer.namespace);
    const ancestors = new Set([consumer.pid]);
    let current = consumer;
    while (current !== undefined && !ancestors.has(current.parent)) {
      ancestors.add(current.parent);
      current = processes.find(({ pid }) => pid === current.parent);
    }
    assert.ok(
      ancestors.has(supervisor.pid) || consumer.session === supervisor.session,
    );
  }
  const children = {};
  for (const name of ["tmp", "cache", "runtime"]) {
    const path = join(scratch, name);
    children[name] = identity(await lstat(path, { bigint: true }));
    assert.deepEqual(JSON.parse(await readFile(join(path, nonce), "utf8")), {
      nonce,
      token,
    });
  }
  const parent = dirname(scratch);
  const resource = {
    path: scratch,
    root: {
      path: parent,
      ...identity(await lstat(parent, { bigint: true })),
      ...(route === "standalone" ? { private: false } : {}),
    },
    directory: identity(await lstat(scratch, { bigint: true })),
    children,
  };
  const tree = await scratchTree(resource);
  await access(fixture.acknowledge).then(
    () =>
      assert.fail("The native command cannot author its observation receipt."),
    (error) => assert.equal(error.code, "ENOENT"),
  );
  await writeFile(fixture.acknowledge, nonce, { flag: "wx" });
  return { resource, tree, bootId, supervisor, consumers };
}

async function assertExternalRetirement(evidence) {
  for (const { pid, startTicks } of [
    evidence.supervisor,
    ...evidence.consumers,
  ]) {
    const identity = await platform.readProcessIdentity(pid);
    if (identity === null) {
      await assert.rejects(access(`/proc/${pid}`), { code: "ENOENT" });
    } else {
      assert.notDeepEqual(identity, { bootId: evidence.bootId, startTicks });
    }
  }
}

function assertAllocationMatches(expected, observed) {
  for (const field of ["path", "root", "directory", "children"])
    assert.deepEqual(expected[field], observed[field]);
}

async function assertHostFixture() {
  const mountInfo = (await readFile("/proc/self/mountinfo", "utf8"))
    .trim()
    .split("\n")
    .map((line) => {
      const [, , , , name, options] = line.split(" ");
      return {
        path: name.replace(/\\([0-7]{3})/gu, (_, octal) =>
          String.fromCharCode(parseInt(octal, 8)),
        ),
        options: options.split(","),
      };
    })
    .sort((a, b) => b.path.length - a.path.length);
  const mount = async (path) => {
    const canonical = await realpath(path).catch((error) => {
      if (error.code !== "ENOENT") throw error;
      return null;
    });
    if (canonical === null) return null;
    return mountInfo.find(
      ({ path }) =>
        path === "/" || canonical === path || canonical.startsWith(path + "/"),
    ).options;
  };
  if (settlement === "retained") {
    const locations = [
      tmpdir(),
      "/tmp",
      "/var/tmp",
      ...(route === "standalone"
        ? ["/dev/shm", process.env.XDG_RUNTIME_DIR]
        : []),
    ];
    for (const directory of new Set(locations.filter(Boolean))) {
      const flags = await mount(directory);
      if (flags !== null)
        assert.ok(
          flags.includes("noexec"),
          "Helper staging must be naturally unavailable.",
        );
    }
  }
  if (route === "standalone") {
    for (const path of [process.execPath, codex, candidate]) {
      const options = await mount(path);
      assert.ok(
        options.includes("ro") && !options.includes("noexec"),
        "Standalone acceptance needs an executable read-only base.",
      );
    }
    for (const path of platform.BUBBLEWRAP_CANDIDATES)
      await assert.rejects(lstat(path), { code: "ENOENT" });
    assert.equal(
      platform.resolveOwnedProcessLauncher(root, {
        ownershipMode: "standalone-native-sandbox-provider",
      }).isolatedNamespace,
      false,
    );
  }
}

async function startResponses(fixture) {
  let posts = 0;
  let failure;
  const server = createServer(async (request, response) => {
    try {
      if (request.method === "GET" && request.url === "/v1/models") {
        response.setHeader("Content-Type", "application/json");
        response.end(
          JSON.stringify({
            object: "list",
            data: [{ id: "gpt-5.3-codex", object: "model" }],
          }),
        );
        return;
      }
      assert.equal(request.method, "POST");
      assert.equal(request.url, "/v1/responses");
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const sequence = ++posts;
      assert.ok(sequence <= 2, "Unexpected Responses request.");
      const callId = "call_fixture";
      let item;
      if (sequence === 1) {
        assert.ok(body.tools.some(({ name }) => name === "exec_command"));
        item = {
          id: "fc_fixture",
          type: "function_call",
          status: "completed",
          call_id: callId,
          name: "exec_command",
          arguments: JSON.stringify({
            cmd: fixtureCommand(fixture),
            workdir: fixture.projectPath,
          }),
        };
      } else {
        const tool = body.input.find(
          ({ type, call_id }) =>
            type === "function_call_output" && call_id === callId,
        );
        assert.ok(tool, "Native tool completion is required.");
        assert.ok(
          JSON.stringify(tool.output).includes(fixture.nonce),
          "Native command result did not carry the nonce.",
        );
        item = {
          id: "msg_fixture",
          type: "message",
          status: "completed",
          role: "assistant",
          content: [
            {
              type: "output_text",
              text: JSON.stringify({ nonce: fixture.nonce }),
              annotations: [],
            },
          ],
        };
      }
      const envelope = {
        id: `resp_fixture_${sequence}`,
        object: "response",
        created_at: 1,
        status: "completed",
        model: body.model,
        output: [item],
        usage: {
          input_tokens: 80,
          output_tokens: 40,
          total_tokens: 120,
          input_tokens_details: { cached_tokens: 0 },
          output_tokens_details: { reasoning_tokens: 0 },
        },
      };
      response.writeHead(200, { "Content-Type": "text/event-stream" });
      let event = 0;
      const send = (type, fields) =>
        response.write(
          `event: ${type}\ndata: ${JSON.stringify({ type, sequence_number: event++, ...fields })}\n\n`,
        );
      send("response.created", {
        response: { ...envelope, status: "in_progress", output: [] },
      });
      send("response.output_item.added", {
        output_index: 0,
        item:
          item.type === "message"
            ? { ...item, status: "in_progress", content: [] }
            : { ...item, status: "in_progress", arguments: "" },
      });
      if (item.type === "message") {
        const part = item.content[0];
        const indices = { output_index: 0, content_index: 0, item_id: item.id };
        send("response.content_part.added", {
          ...indices,
          part: { ...part, text: "" },
        });
        send("response.output_text.delta", { ...indices, delta: part.text });
        send("response.output_text.done", { ...indices, text: part.text });
        send("response.content_part.done", { ...indices, part });
      } else {
        send("response.function_call_arguments.delta", {
          output_index: 0,
          item_id: item.id,
          delta: item.arguments,
        });
        send("response.function_call_arguments.done", {
          output_index: 0,
          item_id: item.id,
          arguments: item.arguments,
        });
      }
      send("response.output_item.done", { output_index: 0, item });
      send("response.completed", { response: envelope });
      response.end();
    } catch (cause) {
      failure ??= cause;
      response.statusCode = 400;
      response.end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return {
    port: server.address().port,
    verify() {
      if (failure !== undefined) throw failure;
      assert.equal(posts, 2);
    },
    close: () => server.close(),
  };
}

function fixtureRunner(fixture, runStore, workflow, adapter) {
  const base = getPipeline("polishing");
  const pipeline = {
    ...base,
    stateVersion: 1,
    migrations: {},
    workspace:
      fixture.kind === "git"
        ? base.workspace
        : {
            kind: "directory",
            lease: "exclusive",
            outputPaths: ["output"],
          },
    taskInputs: {},
    roleAccess: { worker: ["workspace-write"] },
    initialRoleAccess: () => ["workspace-write"],
    prepareRecovery: undefined,
    resumeAction: undefined,
    requiresExplicitInputs: undefined,
    projections: { status: () => ({}), pause: () => null },
    workflow: {
      createState: ({ settings }) => ({ workflowState: "CLARIFY", settings }),
      validateRun() {},
      run: workflow,
    },
  };
  return createRunner({
    getPipeline: (id) => (id === pipeline.id ? pipeline : undefined),
    runStore,
    ...(adapter === undefined ? {} : { adapters: { codex: adapter } }),
    loadConfiguration: async () =>
      parseRunnerConfiguration(
        JSON.stringify({
          schemaVersion: 1,
          defaultBackend: "codex",
          defaultModel: "current",
          pipelines: { polishing: { mode: "lazy" } },
        }),
      ),
  });
}

async function runNative(fixture) {
  const { projectPath, taskPath, kind, nonce, stateRoot, interrupted } =
    fixture;
  const launcher = platform.resolveOwnedProcessLauncher(projectPath, {
    ownershipMode: "native-sandbox-provider",
  });
  const naturalRoute = launcher.isolatedNamespace
    ? "nested"
    : launcher.hostSession
      ? "host"
      : "enclosing";
  assert.equal(
    naturalRoute,
    route,
    "The selected host must naturally use the requested route.",
  );
  const namespace = await platform.readProcessNamespace(process.pid);
  let runId;
  let evidence;
  const scratchHandles = [];
  const store = createRunStore({ stateRoot });
  const runStore = {
    ...store,
    async recordExecutionProcess(lease, pid, proof) {
      const before = pid === null ? await store.loadRun(runId) : null;
      const settled = await store.recordExecutionProcess(lease, pid, proof);
      const resource = before?.executionResource;
      if (resource?.commandIdentity !== CODEX_STORAGE_IDENTITY) return settled;
      assert.equal(
        evidence,
        undefined,
        "Each native case must have one App Server.",
      );
      assert.equal(resource.phase, "allocated");
      assert.equal(settled.executionProcess, null);
      assert.deepEqual(settled.executionResource, resource);
      const owner = before.executionProcess;
      assert.ok(owner?.processIdentity);
      assert.equal(await platform.readProcessIdentity(owner.pid), null);
      assert.equal(owner.namespaceId === namespace, route !== "nested");
      if (route === "host") assert.equal(namespace, initialNamespace);
      if (route === "enclosing") assert.notEqual(namespace, initialNamespace);
      const token = digest(
        `${owner.pid}\0${owner.processIdentity.bootId}\0${owner.processIdentity.startTicks}`,
      );
      for (const path of ["tmp", "cache", "runtime"].map((name) =>
        join(resource.path, name, nonce),
      )) {
        assert.deepEqual(JSON.parse(await readFile(path, "utf8")), {
          nonce,
          token,
        });
      }
      await assert.rejects(access(join(resource.root.path, nonce)), {
        code: "ENOENT",
      });
      await assert.rejects(access(resource.path + "-renamed"), {
        code: "ENOENT",
      });
      evidence = { resource, owner, tree: await scratchTree(resource), runId };
      if (interrupted) {
        process.channel.ref();
        process.send({ retired: evidence });
        // The parent kills only this isolated fixture Runner. The provider
        // has already retired and its exact process-slot clear is durable.
        await new Promise(() => {});
      }
      for (const [name, expected] of [
        ["", resource.directory],
        ...Object.entries(resource.children),
      ]) {
        const handle = await open(
          join(resource.path, name),
          constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
        );
        scratchHandles.push(handle);
        assert.deepEqual(
          identity(await handle.stat({ bigint: true })),
          expected,
        );
      }
      return settled;
    },
  };
  const git = createGitService();
  const runner = fixtureRunner(
    fixture,
    runStore,
    async ({ run, runtime }) => {
      runId = run.runId;
      const turn = { role: "worker", phase: "implement" };
      const repository =
        kind === "git"
          ? await git.snapshot({ projectPath })
          : await runtime.workspace.snapshot();
      await runtime.inactivity.before({
        role: "worker",
        checkpoint: "implement",
        repository,
      });
      await runtime.startAgentTurn(turn);
      const result = await runtime.adapters.worker.run({
        cwd: projectPath,
        access: "workspace-write",
        prompt: "Run the fixture command and report its nonce.",
        schema: {
          type: "object",
          properties: { nonce: { type: "string" } },
          required: ["nonce"],
          additionalProperties: false,
        },
      });
      assert.deepEqual(result.structured, { nonce });
      await runtime.finishAgentTurn(turn);
      return runtime.transition({
        pipelineState: { ...run.pipelineState, workflowState: "DONE" },
      });
    },
    createCodexAdapter({ codexBinary: codex }),
  );
  try {
    await runner.run({ pipelineId: "polishing", projectPath, taskPath });
    assert.ok(
      evidence,
      "The native process and allocation must both be observed.",
    );
    assert.equal(scratchHandles.length, 4);
    if (settlement === "removed") {
      for (const handle of scratchHandles) {
        const { nlink } = await handle.stat({ bigint: true });
        assert.equal(
          nlink,
          0n,
          "The observed scratch directory must be unlinked.",
        );
      }
      for (const path of [
        evidence.resource.path,
        ...["tmp", "cache", "runtime"].map((name) =>
          join(evidence.resource.path, name),
        ),
      ])
        await assert.rejects(lstat(path), { code: "ENOENT" });
    } else {
      assert.deepEqual(await scratchTree(evidence.resource), evidence.tree);
    }
    const retirementPath = join(
      evidence.resource.root.path,
      `.${basename(evidence.resource.path)}.retiring`,
    );
    await assert.rejects(lstat(retirementPath), { code: "ENOENT" });
    assert.deepEqual(
      identity(await lstat(evidence.resource.root.path, { bigint: true })),
      {
        device: evidence.resource.root.device,
        inode: evidence.resource.root.inode,
      },
    );
  } finally {
    await Promise.all(scratchHandles.map((handle) => handle.close()));
  }
  const { run, events } = await store.loadRunHistory(runId);
  assert.equal(run.executionResource, null);
  assert.equal(run.executionProcess, null);
  const clears = events.filter(
    ({ resourceWitness }) => resourceWitness !== undefined,
  );
  assert.equal(clears.length, 1);
  const [clear] = clears;
  assert.deepEqual(clear.resourceWitness.resource, evidence.resource);
  assert.equal(
    clear.resourceWitness.kind,
    settlement === "removed" ? "synced-removal" : "retained-without-removal",
  );
  const predecessor = events.find(
    ({ revision }) => revision === clear.revision - 1,
  );
  assert.equal(predecessor.state.executionProcess, null);
  assert.deepEqual(predecessor.state.executionResource, evidence.resource);
  const allocated = events.find(
    ({ state }) =>
      state.executionResource?.id === evidence.resource.id &&
      state.executionResource.phase === "allocated",
  );
  const registration = events.find(
    ({ activity, state }) =>
      activity?.kind === "started" &&
      activity.phase === "execution" &&
      state.executionProcess?.pid === evidence.owner.pid &&
      state.executionResource?.id === evidence.resource.id,
  );
  assert.deepEqual(registration.state.executionProcess, evidence.owner);
  assert.ok(
    allocated.revision < registration.revision &&
      registration.revision < clear.revision,
  );
  process.send({
    complete: {
      runId,
      kind,
      evidence,
      witness: clear.resourceWitness,
      activity: clear.activity,
    },
  });
}

async function runStandalone(fixture) {
  const adapter = createCodexAdapter({ codexBinary: codex });
  const result = await adapter.run({
    cwd: fixture.projectPath,
    access: "workspace-write",
    prompt: "Run the fixture command and report its nonce.",
    schema: {
      type: "object",
      properties: { nonce: { type: "string" } },
      required: ["nonce"],
      additionalProperties: false,
    },
  });
  assert.deepEqual(result.structured, { nonce: fixture.nonce });
  process.send({
    complete: { kind: fixture.kind, nonce: result.structured.nonce },
  });
}

async function qualify(root, kind, interrupted) {
  const directory = await mkdtemp(join(root, "case-"));
  const projectPath = join(directory, "workspace");
  const taskPath = join(directory, "task");
  const home = join(directory, "home");
  const configHome = join(home, ".codex");
  const destination =
    kind === "git" ? projectPath : join(projectPath, "output");
  await mkdir(destination, { recursive: true });
  await mkdir(taskPath);
  await mkdir(configHome, { recursive: true, mode: 0o700 });
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    CODEX_HOME: configHome,
    TMPDIR: directory,
    GIT_CONFIG_NOSYSTEM: "1",
    XDG_CONFIG_HOME: join(home, ".config"),
    AGENT_RUNNER_CANDIDATE_ARCHIVE: archivePath,
    AGENT_RUNNER_CANDIDATE_INTEGRITY: archiveIntegrity,
    AGENT_RUNNER_STORAGE_FIXTURE_ROOT: root,
  };
  if (kind === "git") {
    const git = (...argumentsList) =>
      execute("git", argumentsList, { cwd: projectPath, env });
    await git("init");
    await git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.test",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-m",
      "chore(fixture): initialize",
    );
  }
  const fixture = {
    projectPath,
    taskPath,
    kind,
    interrupted,
    nonce: randomUUID(),
    output: join(destination, "witness.json"),
    stateRoot: join(directory, "state"),
    acknowledge: join(directory, "external-observation"),
  };
  const responses = await startResponses(fixture);
  const child = fork(filename, [...args, "--fixture-child"], {
    env,
    execArgv: [],
    stdio: ["ignore", "ignore", "pipe", "ipc"],
  });
  const standaloneDiagnostic =
    "Codex writable-attempt scratch retained without cleanup.";
  let diagnostics = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    diagnostics = (diagnostics + chunk).slice(-4096);
  });
  const exit = once(child, "exit");
  const seen = new Promise((resolve, reject) => {
    child.once("message", resolve);
    child.once("error", reject);
    void exit.then(([code, signal]) =>
      reject(new Error(`Fixture exited early (${code ?? signal}).`)),
    );
  });
  const observation = new AbortController();
  const timer = setTimeout(() => child.kill("SIGKILL"), 90_000);
  try {
    await writeFile(
      join(configHome, "config.toml"),
      `
model = "gpt-5.3-codex"
model_provider = "fixture"
check_for_update_on_startup = false
web_search = "disabled"

[features]
unified_exec = true

[analytics]
enabled = false

[feedback]
enabled = false

[model_providers.fixture]
name = "Fixture"
base_url = "http://127.0.0.1:${responses.port}/v1"
wire_api = "responses"
supports_websockets = false
request_max_retries = 0
stream_max_retries = 0
`,
    );
    const active = observeActiveCommand(fixture, observation.signal);
    child.send(fixture);
    const [external, result] = await Promise.all([active, seen]);
    await assertExternalRetirement(external);
    const observed = JSON.parse(await readFile(fixture.output, "utf8"));
    assert.equal(observed.nonce, fixture.nonce);
    assert.equal(observed.scratch, external.resource.path);
    responses.verify();
    if (interrupted) {
      const { runId, resource, tree } = result.retired;
      assertAllocationMatches(resource, external.resource);
      assert.deepEqual(tree, external.tree);
      assert.equal(result.retired.owner.pid, external.supervisor.pid);
      const store = createRunStore({ stateRoot: fixture.stateRoot });
      const before = await store.loadRun(runId);
      assert.equal(before.executionProcess, null);
      assert.deepEqual(before.executionResource, resource);
      child.kill("SIGKILL");
      assert.deepEqual(await exit, [null, "SIGKILL"]);
      const replacement = fixtureRunner(fixture, store, () =>
        assert.fail("Scratch hold must precede provider work."),
      );
      await assert.rejects(replacement.resume({ runId }), {
        code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
        message: "Codex writable-attempt storage custody is held.",
      });
      const recovered = await store.loadRun(runId);
      assert.equal(recovered.executionProcess, null);
      assert.deepEqual(recovered.executionResource, resource);
      assert.deepEqual(await scratchTree(resource), tree);
      await writeFile(
        join(directory, "operator-evidence.json"),
        JSON.stringify({ external, result }, null, 2),
      );
      process.stdout.write(
        `Verified ${route} interrupted custody for ${runId}; evidence at ${directory}\n`,
      );
    } else {
      assert.equal(result.complete.kind, kind);
      assert.deepEqual(await exit, [0, null]);
      if (route === "standalone") {
        assert.equal(result.complete.nonce, fixture.nonce);
        assert.equal(
          diagnostics
            .split("\n")
            .filter((line) => line === standaloneDiagnostic).length,
          1,
        );
      } else {
        const { resource, owner, tree } = result.complete.evidence;
        assertAllocationMatches(resource, external.resource);
        assert.deepEqual(tree, external.tree);
        assert.equal(owner.pid, external.supervisor.pid);
        assert.equal(
          owner.processIdentity.startTicks,
          external.supervisor.startTicks,
        );
        assert.equal(owner.namespaceId, external.supervisor.namespace);
      }
      if (settlement === "retained") {
        assert.deepEqual(await scratchTree(external.resource), external.tree);
        const retirement = join(
          external.resource.root.path,
          `.${basename(external.resource.path)}.retiring`,
        );
        await assert.rejects(lstat(retirement), { code: "ENOENT" });
      }
      await writeFile(
        join(directory, "operator-evidence.json"),
        JSON.stringify(
          {
            external,
            result,
            settlement,
            nonce: fixture.nonce,
            ...(route === "standalone"
              ? { diagnostic: standaloneDiagnostic }
              : {}),
          },
          null,
          2,
        ),
      );
      process.stdout.write(
        `Verified ${route} ${kind} ${settlement} scratch; evidence at ${directory}\n`,
      );
    }
  } finally {
    observation.abort();
    clearTimeout(timer);
    responses.close();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await exit;
    }
  }
}

if (isFixture) {
  const [fixture] = await once(process, "message");
  if (route === "standalone") await runStandalone(fixture);
  else await runNative(fixture);
  process.disconnect();
} else {
  await assertHostFixture();
  const { stdout } = await execute(codex, ["--version"], {
    cwd: root,
    env: { PATH: process.env.PATH, HOME: root, CODEX_HOME: root },
    timeout: 10_000,
  });
  assert.equal(stdout.trim(), "codex-cli 0.172.0");
  process.stdout.write(`Fixture records are under ${root}\n`);
  await qualify(root, "git", false);
  if (route !== "standalone") {
    await qualify(root, "directory", false);
    await qualify(root, "directory", true);
  }
}
