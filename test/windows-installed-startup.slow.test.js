import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { lstat, realpath } from "node:fs/promises";
import { homedir, release, tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { isWithin, resolveRuntimeRoot } from "../src/runtime/contract.js";
import { resolveStateLocation } from "../src/state/location/index.js";
import {
  assertPackageMcpDiscovery,
  createMcpClient,
  initializePackageMcp,
} from "./support/package-mcp.js";
import {
  bindWindowsCandidate,
  createWindowsPackageFixture,
  installWindowsCandidate,
  runNativeCommand,
} from "./support/windows-package-install.js";
import {
  observeNativeHost,
  runFixtureScript,
  within,
} from "./support/windows/index.js";
import {
  captureInstalledFixture,
  removeInstalledFixture,
} from "./support/windows/installed-cleanup.js";
import {
  runInstalledShim,
  WITNESS_FAILURES,
} from "./support/windows/installed-job.js";
import {
  captureCleanupTargets,
  fileEvidence,
  openAdmissionEvidence,
  pinnedEvidence,
  seedIdleRun,
  snapshotTree,
} from "./support/windows/installed-state.js";

const checkout = fileURLToPath(new URL("../", import.meta.url));
const pipelines = [
  "audit",
  "init",
  "plan-authoring",
  "plan-execution",
  "polishing",
];
const waitTimeout = 30_000;

const PREFLIGHT = String.raw`
param($Reader, $Writer, $Encoding, $State)
$root = $Reader.ReadLine()
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  $admin = [Security.Principal.WindowsBuiltInRole]::Administrator
  if ($principal.IsInRole($admin) -or
      [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or
      'S-1-5-4' -notin @($identity.Groups | ForEach-Object { $_.Value })) {
    $State.code = 3
    return
  }
  $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
  if ($drive.DriveFormat -cne 'NTFS') {
    $State.code = 4
    return
  }
  $State.code = 0
} finally { $identity.Dispose() }
`;

function statusContent(result, { runId, revision }) {
  assert.notEqual(result.isError, true, JSON.stringify(result.content));
  const content = result.structuredContent;
  assert.equal(content.runId, runId);
  assert.equal(content.revision, revision);
  assert.equal(content.pipelineId, "plan-authoring");
  assert.equal(content.status, "CLARIFY");
  assert.deepEqual(content.execution, {
    state: "idle",
    leaseOwner: "none",
    processRecord: "none",
    role: null,
    phase: null,
  });
  return content;
}

async function observeIdleWait(transport, version, run, admissions, activity) {
  const token = randomUUID();
  const statusRequest = Promise.withResolvers();
  let notified = false;
  const replies = [];
  function track({ id, reply }) {
    assert.ok(Number.isInteger(id), "The client did not send a request.");
    const observed = reply.then((result) => {
      replies.push(id);
      return result;
    });
    observed.catch(() => {});
    return { id, observed };
  }
  const mcp = createMcpClient({
    ...transport.streams,
    onFailure: transport.fail,
    onNotification(message) {
      if (message.method !== "notifications/progress") return;
      assert.equal(message.params.progressToken, token);
      assert.equal(
        notified,
        false,
        "Creation progress arrived more than once.",
      );
      notified = true;
      assert.equal(message.params.progress, activity.revision);
      assert.equal(
        message.params.message,
        `[${activity.actor}/${activity.phase}] ${activity.message}`,
      );
      statusRequest.resolve(
        track(
          mcp.requestWithId("tools/call", {
            name: "run_status",
            arguments: { runId: run.runId },
          }),
        ),
      );
    },
  });
  await transport.release();
  await within(
    initializePackageMcp(mcp, version),
    120_000,
    WITNESS_FAILURES.mcpInitializationTimedOut,
  );
  // The host samples its exact retained Node member while MCP is live and
  // stdin is still open, before any wait or EOF can retire the admission.
  await transport.inspectNode();
  const admitted = await admissions.projection();
  await within(
    assertPackageMcpDiscovery(mcp, pipelines),
    10_000,
    WITNESS_FAILURES.mcpDiscoveryTimedOut,
  );
  const wait = track(
    mcp.requestWithId("tools/call", {
      name: "run_wait",
      arguments: {
        runId: run.runId,
        cursor: 0,
        timeoutMs: waitTimeout,
        progress: true,
      },
      _meta: { progressToken: token },
    }),
  );
  const status = await within(
    Promise.race([
      statusRequest.promise,
      wait.observed.then(() =>
        assert.fail("Wait replied before reporting creation."),
      ),
    ]),
    waitTimeout + 10_000,
    WITNESS_FAILURES.mcpWaitProgressTimedOut,
  );
  statusContent(
    await within(
      status.observed,
      waitTimeout,
      WITNESS_FAILURES.mcpConcurrentStatusTimedOut,
    ),
    run,
  );
  const waited = await within(
    wait.observed,
    waitTimeout + 10_000,
    WITNESS_FAILURES.mcpWaitReplyTimedOut,
  );
  assert.equal(statusContent(waited, run).timedOut, true);
  assert.deepEqual(
    replies,
    [status.id, wait.id],
    "Status must reply while the wait is outstanding.",
  );
  await transport.inspectNode();
  await transport.closeInput();
  await within(
    transport.exited,
    10_000,
    WITNESS_FAILURES.mcpRetirementAtEofTimedOut,
  );
  mcp.assertCleanEof();
  return { admitted, replyOrder: replies, token, timedOut: true };
}

test(
  "the Windows installed shim admits the CLI and serves asynchronous STDIO MCP",
  {
    skip: process.platform !== "win32" || process.arch !== "x64",
    timeout: 1_200_000,
  },
  async (t) => {
    assert.match(process.version, /^v24\./u);
    assert.equal(release(), "10.0.26300");
    const lab = process.env.AGENT_RUNNER_WINDOWS_STARTUP_LAB;
    assert.ok(
      lab && isAbsolute(lab),
      "Set AGENT_RUNNER_WINDOWS_STARTUP_LAB to the owned NTFS lab.",
    );
    const temp = await realpath(tmpdir());
    assert.equal(
      temp,
      await realpath(lab),
      "Use the declared lab as TEMP and run directly with node --test.",
    );
    const originalRoots = [
      resolveRuntimeRoot(),
      resolveStateLocation({ homeDirectory: homedir() }),
    ];
    for (const root of [resolve(checkout), ...originalRoots]) {
      assert.ok(
        !isWithin(root, temp) && !isWithin(temp, root),
        `The lab must be disjoint from ${root}.`,
      );
    }
    const drive = await lstat(resolve(temp, "\\"), { bigint: true });
    assert.equal((await lstat(temp, { bigint: true })).dev, drive.dev);
    assert.equal(
      await runFixtureScript(observeNativeHost, PREFLIGHT, temp + "\n"),
      0,
      "Native preflight requires an interactive unelevated account and NTFS (3: account, 4: filesystem).",
    );

    async function cleanCheckout() {
      const { stdout } = await runNativeCommand(
        "git",
        [
          "--no-optional-locks",
          "status",
          "--porcelain",
          "--untracked-files=all",
        ],
        { cwd: checkout },
      );
      assert.equal(
        stdout,
        "",
        "The operator must use the exact clean reviewed checkout.",
      );
    }
    await cleanCheckout();
    const original = await Promise.all(originalRoots.map(snapshotTree));
    const binding = await bindWindowsCandidate(checkout);
    const { candidate } = binding;
    assert.ok(!isWithin(resolve(checkout), candidate.tarballPath));
    let targets;
    let inventory;
    const fixture = await createWindowsPackageFixture(t, {
      remove: (root) => removeInstalledFixture(root, inventory, targets),
    });
    t.after(async () => {
      const after = await Promise.all(originalRoots.map(snapshotTree));
      assert.deepEqual(
        after,
        original,
        "Original operator runtime or state changed.",
      );
      t.diagnostic(`original roots unchanged: ${JSON.stringify(after)}`);
    });
    await fixture.custody(async () => {
      const installation = await installWindowsCandidate(fixture, binding);
      // Keep startup's default Windows runtime path. Select a separate
      // existing base under the isolated profile for durable run state.
      installation.env.XDG_STATE_HOME = installation.env.APPDATA;
      const runtimeRoot = resolveRuntimeRoot({ env: installation.env });
      const stateRoot = resolveStateLocation({ env: installation.env });
      assert.ok(
        isWithin(fixture.root, runtimeRoot) &&
          isWithin(fixture.root, stateRoot),
      );
      const shim = join(fixture.paths.prefix, "agent-run.cmd");
      const files = async () => ({
        archive: await fileEvidence(
          join(fixture.root, "candidate.tgz"),
          t.signal,
        ),
        node: await fileEvidence(installation.node, t.signal),
        shim: await fileEvidence(shim, t.signal),
      });
      const launcher = await files();
      assert.equal(
        relative(fixture.root, launcher.shim.path),
        relative(fixture.root, shim),
      );
      const cli = await runInstalledShim(
        fixture,
        installation,
        "pipelines",
        t.signal,
        async ({ streams, release: start, exited }) => {
          await start();
          streams.stdin.end();
          await exited;
        },
      );
      const cliLines = cli.stdout.trimEnd().split(/\r?\n/u);
      assert.deepEqual(
        cliLines
          .filter((line) => !line.startsWith("  "))
          .map((line) => line.split("\t")[0])
          .sort(),
        pipelines,
      );

      const admissions = await openAdmissionEvidence(
        installation.installed,
        stateRoot,
      );
      const cliReceipt = await admissions.settled(cli, "cli", 0);
      const runtime = cliReceipt.runtime;
      assert.equal(
        runtime.nodePath.toLowerCase(),
        launcher.node.path.toLowerCase(),
      );
      assert.deepEqual(runtime.nodeIdentity, launcher.node.identity);
      assert.equal(runtime.nodeVersion, process.version);
      const startupFiles = await pinnedEvidence(
        runtime,
        candidate,
        installation.installed,
        runtimeRoot,
        t.signal,
      );
      const cleanupSignal = AbortSignal.any([
        t.signal,
        AbortSignal.timeout(120_000),
      ]);
      targets = await captureCleanupTargets(
        runtimeRoot,
        runtime,
        candidate.manifest,
        cleanupSignal,
      );

      const run = await seedIdleRun(fixture, installation.installed, stateRoot);
      const before = await run.snapshot();
      const mcp = await runInstalledShim(
        fixture,
        installation,
        "mcp",
        t.signal,
        (transport) =>
          observeIdleWait(
            transport,
            candidate.version,
            run,
            admissions,
            before.activity,
          ),
      );
      const mcpReceipt = await admissions.settled(
        mcp,
        "mcp",
        cliReceipt.revision,
        mcp.result.admitted,
      );
      assert.deepEqual(mcpReceipt.runtime, runtime);
      assert.deepEqual(await run.snapshot(), before);
      assert.deepEqual(await files(), launcher);
      assert.deepEqual(
        await pinnedEvidence(
          runtime,
          candidate,
          installation.installed,
          runtimeRoot,
          t.signal,
        ),
        startupFiles,
      );

      await cleanCheckout();
      const head = await runNativeCommand(
        "git",
        ["rev-parse", "--verify", "HEAD"],
        { cwd: checkout },
      );
      assert.equal(head.stdout.trim(), candidate.commit);
      inventory = await captureInstalledFixture(
        fixture.root,
        AbortSignal.any([t.signal, AbortSignal.timeout(120_000)]),
      );
      t.diagnostic(
        JSON.stringify({
          candidate: {
            commit: candidate.commit,
            version: candidate.version,
            receipt: candidate.receiptPath,
            tarball: candidate.tarballPath,
            installedFrom: launcher.archive.path,
            sha256: launcher.archive.sha256,
            integrity: candidate.integrity,
            manifestSha256: candidate.manifestSha256,
          },
          fixture: fixture.root,
          commandDirectory: fixture.paths.prefix,
          nodeVersion: process.version,
          os: release(),
          session: "interactive unelevated NTFS",
          ...launcher,
          ...startupFiles,
          cli: { live: cli.live, retirement: cli.retirement, ...cliReceipt },
          mcp: {
            live: mcp.live,
            retirement: mcp.retirement,
            ...mcpReceipt,
            replyOrder: mcp.result.replyOrder,
            token: mcp.result.token,
            timedOut: mcp.result.timedOut,
          },
          idleRun: { runId: run.runId, revision: run.revision, ...before },
        }),
      );
    });
  },
);
