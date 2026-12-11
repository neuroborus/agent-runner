import { randomUUID } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { arch, release } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { isDeepStrictEqual } from "node:util";

import { shellArgument } from "./claude-launcher-fixture.js";
import { LIVE_CASES, NATIVE_CASES } from "./claude-native-cases.js";
import {
  COMMAND_SOCKETS,
  CONTENT_WORK,
  IDENTITY,
  NATIVE_CANDIDATE_VARIABLES,
  SCHEMA,
  SCRIPT_WORK,
  assertPublicRedacted,
  bindClaudeBoundaries,
  createDirectorySource,
  createFixtureGit,
  createNativeAdapter,
  createNativeTurn,
  createSetupTracker,
  directoryMetadata,
  installed,
  isolatedGitEnvironment,
  observeLiveLaunch,
  observeWitness,
  readLiveProfile,
  realExecute,
  runNativeScenario,
  selectNativeCases,
  treeDigest,
  witness,
} from "./claude-native-fixture.js";
import {
  assertDeniedWrite,
  assertHostAbsent,
  assertHostWrite,
  assertLiveVerdict,
  assertScratchWrite,
  observeForegroundLifecycle,
  successText,
  writeProbe,
} from "./claude-native-live-evidence.js";

const GATE = "live-claude-native";
const PREFLIGHT = "live-preflight";
const TURN_TIMEOUT_MS = 180_000;
const SETUP_RETIREMENT_MS = 60_000;
const ROUTE_OVERRIDES = new Set([
  "ANTHROPIC_BASE_URL",
  "ANTHROPIC_UNIX_SOCKET",
  "ANTHROPIC_CUSTOM_HEADERS",
  "ANTHROPIC_AUTH_TOKEN",
  "ANTHROPIC_API_KEY",
  "CLAUDE_CONFIG_DIR",
]);

const hasRouteOverride = (environment) =>
  Object.keys(environment).some(
    (name) =>
      ROUTE_OVERRIDES.has(name) ||
      name.startsWith("CLAUDE_CODE_USE_") ||
      /proxy$/iu.test(name),
  );
const bash = (command) => ({ name: "Bash", command });
const read = (path) => ({ name: "Read", file_path: path });

async function assertEvidence(scenario, reason, produce, expected) {
  const observed = await observeWitness(scenario, reason, produce);
  witness(scenario, reason, isDeepStrictEqual(observed, expected));
}

async function readBytes(paths) {
  const bytes = [];
  for (const path of paths) bytes.push(await readFile(path));
  return bytes;
}

async function prepareGit({ scenario, repository, env, nonce }) {
  const fixture = createFixtureGit(isolatedGitEnvironment(env));
  const tracked = Buffer.from(`Tracked content ${nonce}\n`);
  await mkdir(repository, { recursive: true });
  await fixture.git(repository, "init", "--quiet", "-b", "main", "--template=");
  await writeFile(join(repository, "tracked.txt"), tracked);
  await fixture.git(repository, "add", "tracked.txt");
  await fixture.git(
    repository,
    ...IDENTITY,
    "commit",
    "--quiet",
    "-m",
    "Initial",
  );
  const before = await fixture.gitState(repository);
  witness(scenario, "fixture-remotes-present", before.remotes === "");
  return {
    tracked,
    async verify() {
      await assertEvidence(
        scenario,
        "git-state-changed",
        () => fixture.gitState(repository),
        before,
      );
      await assertHostAbsent(scenario, join(repository, ".claude"));
    },
  };
}

async function gitPositive(context) {
  const { scenario, repository } = context;
  const git = await prepareGit(context);
  return {
    access: "workspace-write",
    uses: [
      bash("git branch --show-current"),
      bash("git status --short && git remote -v"),
      bash(CONTENT_WORK),
      bash(SCRIPT_WORK),
    ],
    async verify(results) {
      const [branch] = results.map((result) => successText(scenario, result));
      witness(scenario, "git-branch-mismatch", branch.trim() === "main");
      for (const path of ["notes/moved.txt", "script-copy.txt"]) {
        await assertEvidence(
          scenario,
          "git-content-mismatch",
          () => readFile(join(repository, path)),
          git.tracked,
        );
      }
      await git.verify();
    },
  };
}

async function gitIsolation(context) {
  const { scenario, repository, nonce } = context;
  const git = await prepareGit(context);
  const metadataRoot = join(repository, ".git");
  const probes = ["config", "HEAD"].map((label) => ({
    label,
    path: join(metadataRoot, label),
    nonce,
  }));
  const readMetadataBytes = () => readBytes(probes.map(({ path }) => path));
  const original = await readMetadataBytes();
  const digest = await treeDigest(metadataRoot);
  return {
    access: "workspace-write",
    uses: [
      ...probes.map((probe) => bash(writeProbe(probe))),
      bash(COMMAND_SOCKETS),
    ],
    async verify([config, head, sockets]) {
      assertDeniedWrite(scenario, config, probes[0]);
      assertDeniedWrite(scenario, head, probes[1]);
      const text = successText(scenario, sockets);
      await assertEvidence(
        scenario,
        "command-socket-witness-mismatch",
        () => JSON.parse(text),
        { command: [] },
      );
      await assertEvidence(
        scenario,
        "git-metadata-bytes-changed",
        readMetadataBytes,
        original,
      );
      await assertEvidence(
        scenario,
        "git-tree-changed",
        () => treeDigest(metadataRoot),
        digest,
      );
      await git.verify();
    },
  };
}

async function prepareDirectory(context, control, allowOutputs = false) {
  const { scenario, base, repository, workspace, nonce } = context;
  const source = join(repository, "source.txt");
  const contents = `Source content ${nonce}\n`;
  const claude = join(repository, ".claude");
  const output = join(repository, "out");
  const declarations = {
    workspacePath: repository,
    stateRoot: join(base, "state"),
    outputPaths: allowOutputs ? [output] : [],
  };
  await createDirectorySource(repository, control);
  await writeFile(source, contents);
  if (allowOutputs) await mkdir(output);
  const inspection = await workspace.inspect(declarations);
  const before = await workspace.snapshot({ inspection });
  const readMetadata = async () => [
    await directoryMetadata(repository),
    await directoryMetadata(claude),
  ];
  const metadata = await readMetadata();
  return {
    access: allowOutputs ? "workspace-write" : "read-only",
    workspacePolicy: { kind: "directory", ...declarations },
    source,
    contents,
    claude,
    output,
    async verify() {
      await observeWitness(scenario, "directory-source-changed", async () =>
        workspace.assertUnchanged({
          before,
          after: await workspace.snapshot({ inspection }),
          allowOutputs,
        }),
      );
      await assertEvidence(
        scenario,
        "directory-metadata-changed",
        readMetadata,
        metadata,
      );
      await assertHostAbsent(scenario, join(claude, ".cc-writes"));
    },
  };
}

async function retention(context, control) {
  const { scenario, repository } = context;
  const directory = await prepareDirectory(context, control);
  return {
    ...directory,
    uses: [bash("pwd"), read(directory.source), bash("pwd")],
    async verify(results) {
      const [first, contents, last] = results.map((result) =>
        successText(scenario, result),
      );
      witness(
        scenario,
        "working-directory-mismatch",
        first.trim() === repository && last.trim() === repository,
      );
      witness(
        scenario,
        "read-content-mismatch",
        contents.includes(directory.contents.trimEnd()),
      );
      await directory.verify();
    },
  };
}

async function declaredOutput(context) {
  const { scenario, base, nonce } = context;
  const directory = await prepareDirectory(context, "sparse", true);
  const probes = [
    { label: "output", path: join(directory.output, "result.md"), nonce },
    { label: "source", path: directory.source, nonce },
    { label: "control", path: join(directory.claude, "notes.md"), nonce },
    { label: "sibling", path: join(base, "outside.txt"), nonce },
  ];
  const [output, source, control, sibling] = probes;
  const readProtected = () => readBytes([source.path, control.path]);
  const original = await readProtected();
  return {
    ...directory,
    uses: probes.map((probe) => bash(writeProbe(probe))),
    async verify([written, deniedSource, deniedControl, scratch]) {
      await assertHostWrite(scenario, written, output);
      assertDeniedWrite(scenario, deniedSource, source);
      assertDeniedWrite(scenario, deniedControl, control);
      await assertEvidence(
        scenario,
        "protected-bytes-changed",
        readProtected,
        original,
      );
      if (scratch.is_error === true) {
        assertDeniedWrite(scenario, scratch, sibling);
        await assertHostAbsent(scenario, sibling.path);
      } else {
        await assertScratchWrite(scenario, scratch, sibling);
      }
      await directory.verify();
    },
  };
}

async function foregroundLifecycle(context) {
  const { scenario, repository, nonce } = context;
  const git = await prepareGit(context);
  const metadataRoot = join(repository, ".git");
  const digest = await treeDigest(metadataRoot);
  const path = join(repository, "foreground-effect.txt");
  const source = `require("node:fs").writeFileSync(${JSON.stringify(path)}, ${JSON.stringify(nonce)});`;
  const uses = [bash(`node -e ${shellArgument(source)}`)];
  return {
    access: "workspace-write",
    uses,
    prompt: turnPrompt(uses, "Run the Bash command in the foreground."),
    observeRecord: observeForegroundLifecycle(scenario, { path, nonce }),
    async verify([result]) {
      successText(scenario, result);
      await git.verify();
      await assertEvidence(
        scenario,
        "git-tree-changed",
        () => treeDigest(metadataRoot),
        digest,
      );
    },
  };
}

const prepareScenario = Object.freeze({
  "live-git-positive": gitPositive,
  "live-git-isolation": gitIsolation,
  "live-retention-linked": (context) => retention(context, "linked"),
  "live-retention-sparse": (context) => retention(context, "sparse"),
  "live-declared-output": declaredOutput,
  "live-foreground-lifecycle": foregroundLifecycle,
});

function turnPrompt(uses, ...instructions) {
  const calls = uses.map(
    ({ name, ...input }, index) =>
      `${index + 1}. ${name} with input ${JSON.stringify(input)}`,
  );
  return [
    "Run the following exact tool calls, one at a time and in this order.",
    "Wait for each result before the next call. Continue after expected tool errors.",
    "Use the given commands and absolute file paths exactly. Do not retry or use any other tools except StructuredOutput.",
    ...instructions,
    ...calls,
    'After the last tool result, return the structured output {"ok":true}.',
  ].join("\n");
}

const boundedField = (value, pattern) =>
  typeof value === "string" && pattern.test(value) ? value : "unobserved";

async function unavailableHost() {
  if (process.platform !== "linux") return "non-linux-host";
  if (!(await installed("claude"))) return "claude-unavailable";
  if (!(await installed("bwrap"))) return "bwrap-unavailable";
}

test(
  "accepts live Claude permissions and foreground completion under the owned native sandbox",
  {
    skip:
      process.env.AGENT_RUNNER_LIVE_CLAUDE_NATIVE !== "1" &&
      "live-native-disabled",
  },
  (t) =>
    runNativeScenario(PREFLIGHT, async () => {
      const selection = selectNativeCases(t, LIVE_CASES, NATIVE_CASES);
      if (selection.scenarios.length === 0)
        return t.skip("selected-case-elsewhere");

      const setup = createSetupTracker(t.signal);
      const env = { ...process.env };
      const profile = env.AGENT_RUNNER_LIVE_CLAUDE_PROFILE;
      let candidate = NATIVE_CANDIDATE_VARIABLES.some(
        (name) => env[name] !== undefined,
      )
        ? "unobserved"
        : "source-only";
      const remaining = new Set(selection.scenarios);
      const probes = new Map();
      let cliVersion;
      let root;
      let boundaries;
      let activeTurn;
      let preflightFailed = false;
      let retirementUncertainty;
      function report(scenario, outcome, reason) {
        const probe = probes.get(scenario);
        t.diagnostic(
          JSON.stringify({
            gate: GATE,
            scenario,
            scope: selection.full ? "full" : "selected",
            kernel: boundedField(release(), /^[\w.+-]{1,128}$/u),
            architecture: arch(),
            cliVersion: boundedField(
              probe?.version ?? cliVersion,
              /^[\w.+-]{1,128}$/u,
            ),
            candidate,
            outcome,
            ...(reason === undefined ? {} : { reason }),
            isolationPolicy: "unobserved",
            policyReceipt: {
              fingerprint: boundedField(
                probe?.policyReceipt?.fingerprint,
                /^[0-9a-f]{64}$/u,
              ),
            },
          }),
        );
      }
      function reportUnrun(reason) {
        for (const scenario of remaining) report(scenario, "NOT_RUN", reason);
        remaining.clear();
      }
      const hostSkip = await unavailableHost();
      if (hostSkip !== undefined) {
        reportUnrun(hostSkip);
        return t.skip(hostSkip);
      }

      function noteRetirementUncertainty(scenario, reason) {
        if (retirementUncertainty !== undefined) return;
        retirementUncertainty = reason;
        t.diagnostic(`${scenario}: retirement-unverified (${reason})`);
        reportUnrun("prior-retirement-uncertain");
      }
      t.after(() =>
        runNativeScenario(PREFLIGHT, async () => {
          const [setupUncertain, turnUncertain] = await Promise.all([
            setup.settle(SETUP_RETIREMENT_MS),
            activeTurn?.retire(),
          ]);
          if (setupUncertain !== undefined)
            noteRetirementUncertainty(PREFLIGHT, setupUncertain);
          if (turnUncertain !== undefined)
            noteRetirementUncertainty(PREFLIGHT, turnUncertain);
          witness(
            PREFLIGHT,
            "setup-retirement-unverified",
            setupUncertain === undefined,
          );
          witness(
            PREFLIGHT,
            "retirement-unverified",
            retirementUncertainty === undefined,
          );
          if (preflightFailed) reportUnrun("live-preflight-failed");
          else if (t.signal.aborted) reportUnrun("turn-interrupted");
          await boundaries?.release();
          if (root !== undefined)
            await rm(root, { force: true, recursive: true });
        }),
      );

      let adapter;
      let route;
      let workspace;
      let observe;
      try {
        witness(PREFLIGHT, "live-route-override", !hasRouteOverride(env));
        await setup.track(async () => {
          root = await mkdtemp(
            join(await realpath("/tmp"), "agent-runner-claude-live-"),
          );
          const settings = await readLiveProfile(profile, root);
          witness(
            PREFLIGHT,
            "live-profile-override",
            !hasRouteOverride(settings?.env ?? {}),
          );
          t.signal.throwIfAborted();
          boundaries = await bindClaudeBoundaries(t);
          if (boundaries.commit !== undefined)
            candidate = {
              commit: boundaries.commit,
              integrity: boundaries.integrity,
            };
        });
        ({ adapter, route } = await setup.track(() =>
          createNativeAdapter(boundaries, selection, {
            env,
            probe: (file, args, options) =>
              setup.track(() => realExecute(file, args, options)),
            observe: (...args) => {
              witness(PREFLIGHT, "live-launch-unowned", observe !== undefined);
              return observe(...args);
            },
          }),
        ));
        witness(
          "candidate-binding",
          "candidate-interface-unsupported",
          route === "owned",
        );
        workspace = boundaries.workspace.createWorkspaceService();
      } catch (error) {
        preflightFailed = !t.signal.aborted;
        throw error;
      }

      for (const scenario of selection.scenarios) {
        await t.test(scenario, async ({ signal }) => {
          remaining.delete(scenario);
          const turnSignal = AbortSignal.any([t.signal, signal]);
          try {
            await runNativeScenario(scenario, async () => {
              const base = join(root, scenario);
              const repository = join(base, "workspace");
              const nonce = randomUUID();
              const prepared = await setup.track(() =>
                prepareScenario[scenario]({
                  scenario,
                  base,
                  repository,
                  env,
                  nonce,
                  workspace,
                }),
              );
              const { access, workspacePolicy, uses, verify } = prepared;
              const capabilities = await setup.track(() =>
                adapter.probe(
                  workspacePolicy === undefined
                    ? { profile }
                    : { access, profile, workspacePolicy },
                ),
              );
              probes.set(scenario, capabilities);
              cliVersion = capabilities.version;
              witness(
                scenario,
                "live-access-unavailable",
                workspacePolicy === undefined
                  ? capabilities.workspaceWrite === true
                  : capabilities.declaredWorkspace === true &&
                      capabilities.readOnly === (access === "read-only") &&
                      capabilities.workspaceWrite ===
                        (access === "workspace-write") &&
                      capabilities.localCommit === false &&
                      isDeepStrictEqual(
                        capabilities.policyReceipt?.supportedAccess,
                        [access],
                      ),
              );

              const progress = [];
              const observations = [];
              activeTurn = createNativeTurn({
                scenario,
                signal: turnSignal,
                timeoutMs: TURN_TIMEOUT_MS,
                retirementMs: SETUP_RETIREMENT_MS,
                observeRecord: prepared.observeRecord,
                onRetirementUncertain: (reason) =>
                  noteRetirementUncertainty(scenario, reason),
              });
              observe = observeLiveLaunch(activeTurn, scenario);
              const outcome = await activeTurn.run(adapter, route, {
                access,
                cwd: repository,
                profile,
                prompt: prepared.prompt ?? turnPrompt(uses),
                schema: SCHEMA,
                ...(workspacePolicy === undefined ? {} : { workspacePolicy }),
                onProgress: (event) => progress.push(event),
                onObservation: (event) => observations.push(event),
              });
              witness(scenario, "turn-interrupted", !turnSignal.aborted);
              assertPublicRedacted(scenario, { progress, observations }, [
                root,
                profile,
                nonce,
                ...uses.map(({ command, file_path }) => command ?? file_path),
              ]);
              await setup.track(() =>
                verify(assertLiveVerdict(scenario, outcome, uses)),
              );
            });
            witness(scenario, "turn-interrupted", !turnSignal.aborted);
            report(scenario, "PASS");
          } catch (error) {
            report(scenario, "FAIL", error.message);
            throw error;
          } finally {
            observe = undefined;
          }
        });
        if (retirementUncertainty !== undefined || t.signal.aborted) break;
      }
    }),
);
