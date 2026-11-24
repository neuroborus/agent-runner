import assert from "node:assert/strict";
import test from "node:test";

import { clientAttributionFingerprint } from "../../src/agents/index.js";
import {
  ConfigurationError,
  parseProjectConfiguration,
  parseRunnerConfiguration,
  resolvePipelineConfiguration,
  resolvePipelineSettings,
} from "../../src/config/index.js";
import { getPipeline } from "../../src/pipeline-registry.js";

test("audit source settings resolve at existing precedence and reject unsafe or incompatible exclusions", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: {
        audit: { sourceScope: "directory", excludePaths: ["generated"] },
      },
    }),
  );
  const project = parseProjectConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { audit: { excludePaths: ["cache"] } },
    }),
    configuration,
  );
  const resolve = (overrides = {}) =>
    resolvePipelineConfiguration(
      "audit",
      configuration,
      {},
      {},
      null,
      project,
      overrides,
    );
  assert.deepEqual(resolve().settings.excludePaths, ["cache"]);
  const selected = resolve({ sourceScope: "git", excludePaths: [] });
  assert.equal(selected.settings.sourceScope, "git");
  assert.deepEqual(selected.settings.excludePaths, []);
  assert.ok(Object.isFrozen(selected.settings.excludePaths));
  for (const overrides of [
    { sourceScope: "git" },
    { sourceScope: "other" },
    { excludePaths: ["../outside"] },
    { excludePaths: ["/outside"] },
    { excludePaths: ["."] },
    { excludePaths: ["cache/../source"] },
    { excludePaths: ["cache", "cache"] },
    { excludePaths: ["cache\nsource"] },
  ])
    assert.throws(() => resolve(overrides), ConfigurationError);
});

test("availability policy resolves a strict common ceiling before freezing", () => {
  const runner = parseRunnerConfiguration(
    JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
  );
  assert.equal(runner.availabilityRetryMaxDelayMs, 1_800_000);
  for (const value of [5_000, 7_001, 2_147_483_647]) {
    const root = parseRunnerConfiguration(
      JSON.stringify({
        schemaVersion: 1,
        defaultBackend: "codex",
        availabilityRetryMaxDelayMs: value,
      }),
    );
    const project = parseProjectConfiguration(
      JSON.stringify({ schemaVersion: 1, availabilityRetryMaxDelayMs: value }),
      runner,
    );
    assert.equal(project.availabilityRetryMaxDelayMs, value);
    for (const pipeline of ["plan-authoring", "plan-execution", "polishing"]) {
      for (const [configuration, projectConfiguration] of [
        [root, null],
        [runner, project],
      ]) {
        const resolved = resolvePipelineConfiguration(
          pipeline,
          configuration,
          {},
          {},
          null,
          projectConfiguration,
        );
        assert.deepEqual(resolved.availabilityPolicy, {
          initialDelayMs: 5_000,
          maxDelayMs: value,
        });
        assert.ok(Object.isFrozen(resolved.availabilityPolicy));
      }
    }
  }
  for (const value of [null, true, "5000", 4_999, 5_000.5, 2_147_483_648]) {
    const source = JSON.stringify({
      schemaVersion: 1,
      availabilityRetryMaxDelayMs: value,
    });
    assert.throws(
      () => parseRunnerConfiguration(source),
      /availabilityRetryMaxDelayMs/u,
    );
    assert.throws(
      () => parseProjectConfiguration(source, runner),
      /availabilityRetryMaxDelayMs/u,
    );
  }
});

test("role resolution applies CLI, role, runner, and native defaults", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: {
        "plan-execution": {
          maxFixRoundsPerStep: 8,
          roles: {
            worker: { backend: "claude", model: "runner-worker" },
            reviewer: { backend: "claude", model: "runner-reviewer" },
          },
        },
      },
    }),
  );

  const resolved = resolvePipelineConfiguration(
    "plan-execution",
    configuration,
    {
      worker: { backend: "codex", model: "cli-worker" },
    },
  );

  assert.deepEqual(resolved.roles, {
    worker: {
      backend: "codex",
      profile: "current",
      model: "cli-worker",
      contextSize: "current",
      effort: "current",
    },
    reviewer: {
      backend: "claude",
      profile: "current",
      model: "runner-reviewer",
      contextSize: "current",
      effort: "current",
    },
    arbiter: {
      backend: "codex",
      profile: "current",
      model: "current",
      contextSize: "current",
      effort: "current",
    },
  });
  assert.deepEqual(resolved.settings, {
    planKind: "commit",
    automaticCommitSplitting: true,
    preferredCommitLineLimit: 900,
    commitSizeAssessmentMultiplier: 3,
    finalization: "auto",
    maxFixRoundsPerStep: 8,
    maxDisputesPerFinding: 5,
    maxSameFindingRounds: 5,
    mode: "independent",
    stagnationWindowRounds: 3,
    trustedChecks: [],
  });
  assert.deepEqual(resolved.trustedValidation.commands, []);
  assert.ok(Object.isFrozen(resolved));
  assert.ok(Object.isFrozen(resolved.roles));
  assert.ok(Object.isFrozen(resolved.settings));
});

test("role resolution normalizes configuration objects", () => {
  const resolved = resolvePipelineConfiguration("plan-authoring", {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: {
      "plan-authoring": {
        maxRevisionRounds: 4,
      },
    },
  });

  assert.deepEqual(resolved, {
    artifactRoot: "LOCAL_ARTIFACTS",
    availabilityPolicy: { initialDelayMs: 5_000, maxDelayMs: 1_800_000 },
    providerInactivityTimeoutMs: 1_800_000,
    clientAttribution: { name: "agent_runner", title: "Agent Runner" },
    clientAttributionFingerprint: clientAttributionFingerprint({
      name: "agent_runner",
      title: "Agent Runner",
    }),
    pipelineId: "plan-authoring",
    roles: {
      planner: {
        backend: "codex",
        profile: "current",
        model: "current",
        contextSize: "current",
        effort: "current",
      },
      reviewer: {
        backend: "codex",
        profile: "current",
        model: "current",
        contextSize: "current",
        effort: "current",
      },
      arbiter: {
        backend: "codex",
        profile: "current",
        model: "current",
        contextSize: "current",
        effort: "current",
      },
    },
    settings: {
      planKind: "commit",
      criteriaPath: null,
      sourceReferences: [],
      outputPaths: [],
      maxRevisionRounds: 4,
      mode: "independent",
      preferredCommitLineLimit: 900,
      stagnationWindowRounds: 3,
    },
    sourceProfile: null,
  });
  assert.throws(
    () =>
      resolvePipelineConfiguration("plan-authoring", {
        schemaVersion: 1,
        defaultBackend: "other",
      }),
    /defaultBackend/u,
  );
});

test("client attribution is frozen at root and admitted only for active providers", () => {
  const custom = {
    name: "example/agent-runner",
    title: "Example Agent Runner",
  };
  const configuration = {
    schemaVersion: 1,
    clientAttribution: custom,
    defaultBackend: "codex",
    pipelines: {
      "plan-authoring": {
        mode: "lazy",
        roles: { reviewer: { backend: "claude" } },
      },
    },
  };
  const lazy = resolvePipelineConfiguration("plan-authoring", configuration);
  assert.deepEqual(lazy.clientAttribution, custom);
  assert.equal(
    lazy.clientAttributionFingerprint,
    clientAttributionFingerprint(custom),
  );
  assert.ok(Object.isFrozen(lazy.clientAttribution));

  assert.throws(
    () =>
      resolvePipelineConfiguration("plan-authoring", {
        ...configuration,
        pipelines: {
          "plan-authoring": {
            mode: "independent",
            roles: { reviewer: { backend: "claude" } },
          },
        },
      }),
    (error) =>
      error instanceof ConfigurationError &&
      error.code === "ERR_UNSUPPORTED_CLIENT_ATTRIBUTION" &&
      !error.message.includes(custom.name) &&
      !error.message.includes(custom.title),
  );
});

test("lazy plan authoring resolves only the Planner role", () => {
  const resolved = resolvePipelineConfiguration("plan-authoring", {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: {
      "plan-authoring": {
        mode: "lazy",
        roles: {
          reviewer: { model: "preserved-reviewer-model" },
          arbiter: { model: "preserved-arbiter-model" },
        },
      },
    },
  });

  assert.deepEqual(Object.keys(resolved.roles), ["planner"]);
  assert.equal(resolved.settings.mode, "lazy");
});

for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
  test(`combined ${pipelineId} resolves all independent roles from saved selections`, () => {
    const resolved = resolvePipelineConfiguration(pipelineId, {
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: {
        [pipelineId]: {
          mode: "combined",
          roles: {
            reviewer: { backend: "claude", model: "review-model" },
            arbiter: { model: "arbitration-model" },
          },
        },
      },
    });
    assert.equal(resolved.settings.mode, "combined");
    assert.deepEqual(Object.keys(resolved.roles), [
      pipelineId === "plan-authoring" ? "planner" : "worker",
      "reviewer",
      "arbiter",
    ]);
    assert.equal(resolved.roles.reviewer.backend, "claude");
    assert.equal(resolved.roles.reviewer.model, "review-model");
    assert.equal(resolved.roles.arbiter.model, "arbitration-model");
  });
}

test("lazy plan execution resolves only the Worker role", () => {
  const resolved = resolvePipelineConfiguration("plan-execution", {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: {
      "plan-execution": {
        mode: "lazy",
        roles: {
          reviewer: { model: "preserved-reviewer-model" },
          arbiter: { model: "preserved-arbiter-model" },
        },
      },
    },
  });

  assert.deepEqual(Object.keys(resolved.roles), ["worker"]);
  assert.equal(resolved.settings.mode, "lazy");
});

test("lazy polishing resolves only the Worker role", () => {
  const resolved = resolvePipelineConfiguration("polishing", {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: {
      polishing: {
        mode: "lazy",
        roles: {
          reviewer: { model: "preserved-reviewer-model" },
          arbiter: { model: "preserved-arbiter-model" },
        },
      },
    },
  });

  assert.deepEqual(Object.keys(resolved.roles), ["worker"]);
  assert.equal(resolved.settings.mode, "lazy");
});

test("preferred commit line targets validate and resolve through configuration precedence", () => {
  const configuration = (value) => ({
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-authoring": { preferredCommitLineLimit: value } },
  });
  const resolve = (root, project) =>
    resolvePipelineConfiguration("plan-authoring", root, {}, {}, null, project)
      .settings.preferredCommitLineLimit;

  assert.equal(resolve({ schemaVersion: 1, defaultBackend: "codex" }), 900);
  assert.equal(resolve(configuration(700)), 700);
  assert.equal(resolve(configuration(700), configuration(450)), 450);
  assert.equal(resolve(configuration(1)), 1);
  assert.equal(
    resolve(configuration(Number.MAX_SAFE_INTEGER)),
    Number.MAX_SAFE_INTEGER,
  );
  for (const invalid of [
    0,
    -1,
    1.5,
    "900",
    null,
    true,
    Number.MAX_SAFE_INTEGER + 1,
  ]) {
    assert.throws(
      () => resolve(configuration(invalid)),
      /preferredCommitLineLimit/u,
    );
    assert.throws(
      () => resolve(configuration(700), configuration(invalid)),
      /preferredCommitLineLimit/u,
    );
  }
});

test("execution size settings resolve independently and reject unsafe threshold arithmetic", () => {
  const root = (settings = {}) => ({
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-execution": settings },
  });
  const resolve = (runner, project = null) =>
    resolvePipelineConfiguration(
      "plan-execution",
      runner,
      {},
      {},
      null,
      project,
    ).settings;
  assert.equal(resolve(root()).preferredCommitLineLimit, 900);
  assert.equal(resolve(root()).commitSizeAssessmentMultiplier, 3);
  const resolved = resolve(
    root({ preferredCommitLineLimit: 800, commitSizeAssessmentMultiplier: 4 }),
    root({ preferredCommitLineLimit: 700 }),
  );
  assert.equal(resolved.preferredCommitLineLimit, 700);
  assert.equal(resolved.commitSizeAssessmentMultiplier, 4);
  for (const field of [
    "preferredCommitLineLimit",
    "commitSizeAssessmentMultiplier",
  ]) {
    for (const value of [
      0,
      -1,
      1.5,
      "900",
      true,
      null,
      Number.MAX_SAFE_INTEGER + 1,
    ]) {
      assert.throws(
        () => resolve(root({ [field]: value })),
        new RegExp(field, "u"),
      );
      assert.throws(
        () => resolve(root(), root({ [field]: value })),
        new RegExp(field, "u"),
      );
    }
  }
  const largest = Number.MAX_SAFE_INTEGER;
  assert.equal(
    resolve(
      root({
        preferredCommitLineLimit: largest,
        commitSizeAssessmentMultiplier: 1,
      }),
    ).preferredCommitLineLimit,
    largest,
  );
  assert.throws(
    () => resolve(root({ preferredCommitLineLimit: largest })),
    /threshold/u,
  );
  assert.throws(
    () =>
      resolve(
        root({
          preferredCommitLineLimit: 1,
          commitSizeAssessmentMultiplier: largest,
        }),
        root({ preferredCommitLineLimit: 2 }),
      ),
    /threshold/u,
  );
});

test("automatic commit splitting is a strict boolean with root and project precedence", () => {
  const root = (settings = {}) => ({
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-execution": settings },
  });
  const resolve = (runner, project = null) =>
    resolvePipelineConfiguration(
      "plan-execution",
      runner,
      {},
      {},
      null,
      project,
    ).settings;
  assert.equal(resolve(root()).automaticCommitSplitting, true);
  const disabled = { automaticCommitSplitting: false };
  assert.equal(resolve(root(disabled)).automaticCommitSplitting, false);
  assert.equal(
    resolve(root(disabled), root({ automaticCommitSplitting: true }))
      .automaticCommitSplitting,
    true,
  );
  assert.equal(resolve(root(), root(disabled)).automaticCommitSplitting, false);
  const customized = resolve(
    root({ ...disabled, commitSizeAssessmentMultiplier: 4 }),
  );
  assert.equal(customized.automaticCommitSplitting, false);
  assert.equal(customized.preferredCommitLineLimit, 900);
  assert.equal(customized.commitSizeAssessmentMultiplier, 4);
  for (const value of ["false", "true", 0, 1, null]) {
    const invalid = { automaticCommitSplitting: value };
    assert.throws(() => resolve(root(invalid)), /automaticCommitSplitting/u);
    assert.throws(
      () => resolve(root(), root(invalid)),
      /automaticCommitSplitting/u,
    );
  }
  // Disabled runs still validate the existing size settings and their product.
  assert.throws(
    () => resolve(root({ ...disabled, commitSizeAssessmentMultiplier: 0 })),
    /commitSizeAssessmentMultiplier/u,
  );
  assert.throws(
    () =>
      resolve(
        root(disabled),
        root({ preferredCommitLineLimit: Number.MAX_SAFE_INTEGER }),
      ),
    /threshold/u,
  );
});

test("setting overrides take precedence over project and runner settings", () => {
  const runnerConfiguration = {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-authoring": { mode: "independent" } },
  };
  const projectConfiguration = {
    schemaVersion: 1,
    pipelines: { "plan-authoring": { mode: "lazy" } },
  };

  const projectResolved = resolvePipelineConfiguration(
    "plan-authoring",
    runnerConfiguration,
    {},
    {},
    null,
    projectConfiguration,
  );
  assert.equal(projectResolved.settings.mode, "lazy");
  assert.deepEqual(Object.keys(projectResolved.roles), ["planner"]);

  const overridden = resolvePipelineConfiguration(
    "plan-authoring",
    runnerConfiguration,
    {},
    {},
    null,
    projectConfiguration,
    { mode: "independent" },
  );
  assert.equal(overridden.settings.mode, "independent");
  assert.deepEqual(Object.keys(overridden.roles), [
    "planner",
    "reviewer",
    "arbiter",
  ]);

  for (const settingOverrides of [
    { mode: "automatic" },
    { unsupported: "value" },
  ]) {
    assert.throws(
      () =>
        resolvePipelineConfiguration(
          "plan-authoring",
          runnerConfiguration,
          {},
          {},
          null,
          projectConfiguration,
          settingOverrides,
        ),
      /settingOverrides/u,
    );
  }
});

test("project configuration is a strict partial overlay", () => {
  const runnerConfiguration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      artifactRoot: "runner-artifacts",
      defaultBackend: "codex",
      defaultModel: "runner-model",
      profiles: {
        "claude-primary": {
          backend: "claude",
          configDirectory: "/profiles/claude-primary",
        },
      },
      pipelines: {
        polishing: {
          finalization: ".agents/skills/release/SKILL.md",
          maxFixRounds: 8,
          roles: { reviewer: { model: "runner-reviewer" } },
        },
      },
    }),
  );
  const projectConfiguration = parseProjectConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      artifactRoot: "project-artifacts",
      defaultProfile: "claude-primary",
      defaultModel: "project-model",
      pipelines: {
        polishing: {
          finalization: "none",
          maxFixRounds: 3,
          roles: {
            worker: { model: "project-worker" },
            reviewer: { contextSize: "200000" },
          },
        },
      },
    }),
    runnerConfiguration,
  );

  const resolved = resolvePipelineConfiguration(
    "polishing",
    runnerConfiguration,
    { worker: { model: "cli-worker" } },
    { contextSize: "300000" },
    null,
    projectConfiguration,
  );

  assert.equal(resolved.artifactRoot, "project-artifacts");
  assert.equal(resolved.settings.finalization, "none");
  assert.equal(resolved.settings.maxFixRounds, 3);
  assert.deepEqual(resolved.roles.worker, {
    backend: "claude",
    profile: "/profiles/claude-primary",
    model: "cli-worker",
    contextSize: "300000",
    effort: "current",
  });
  assert.deepEqual(resolved.roles.reviewer, {
    backend: "claude",
    profile: "/profiles/claude-primary",
    model: "project-model",
    contextSize: "300000",
    effort: "current",
  });
});

test("project selections preserve exact runner command vectors", () => {
  const runnerConfiguration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      trustedCommands: {
        "service-check": {
          command: "npm run test:service",
          executable: "/opt/validation  tools/npm",
          arguments: ["run", "  test:service  "],
        },
      },
    }),
  );
  const projectConfiguration = parseProjectConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      pipelines: {
        "plan-execution": {
          trustedChecks: ["service-check"],
        },
        polishing: {
          trustedChecks: ["service-check"],
        },
      },
    }),
    runnerConfiguration,
  );

  const resolved = resolvePipelineConfiguration(
    "plan-execution",
    runnerConfiguration,
    {},
    {},
    null,
    projectConfiguration,
  );

  assert.deepEqual(resolved.settings.trustedChecks, ["service-check"]);
  assert.equal(resolved.trustedValidation.schemaVersion, 4);
  assert.equal(resolved.trustedValidation.timeoutMs, 3_600_000);
  assert.deepEqual(resolved.trustedValidation.commands[0], {
    alias: "service-check",
    command: "npm run test:service",
    executable: "/opt/validation  tools/npm",
    arguments: ["run", "  test:service  "],
    capabilities: {},
    identity: resolved.trustedValidation.commands[0].identity,
  });
  assert.match(
    resolved.trustedValidation.commands[0].identity,
    /^[a-f0-9]{64}$/u,
  );
  assert.match(
    resolved.trustedValidation.commandFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.match(
    resolved.trustedValidation.configurationFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.ok(Object.isFrozen(resolved.trustedValidation.commands));
  const state = getPipeline("plan-execution").workflow.createState({
    settings: resolved.settings,
    trustedValidation: resolved.trustedValidation,
  });
  assert.equal(
    state.trustedValidation.commands[0].executable,
    "/opt/validation  tools/npm",
  );
  assert.equal(
    state.trustedValidation.commands[0].arguments[1],
    "  test:service  ",
  );
  const polishingResolved = resolvePipelineConfiguration(
    "polishing",
    runnerConfiguration,
    {},
    {},
    null,
    projectConfiguration,
  );
  assert.deepEqual(polishingResolved.settings.trustedChecks, ["service-check"]);
  const polishingState = getPipeline("polishing").workflow.createState({
    settings: polishingResolved.settings,
    trustedValidation: polishingResolved.trustedValidation,
  });
  assert.deepEqual(
    polishingState.trustedValidation,
    resolved.trustedValidation,
  );

  assert.throws(
    () =>
      parseProjectConfiguration(
        JSON.stringify({
          schemaVersion: 1,
          pipelines: {
            "plan-execution": { trustedChecks: ["missing"] },
          },
        }),
        runnerConfiguration,
      ),
    (error) => error.code === "ERR_UNKNOWN_TRUSTED_COMMAND",
  );
});

test("trusted profiles pin backends and resolve execution precedence", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      profiles: {
        "codex-work": { backend: "codex", profile: "native-work" },
        "claude-primary": {
          backend: "claude",
          configDirectory: "/profiles/claude-primary",
        },
      },
      defaultProfile: "codex-work",
      defaultModel: "runner-model",
      defaultContextSize: "200000",
      pipelines: {
        polishing: {
          roles: {
            reviewer: {
              profile: "claude-primary",
              model: "review-model",
              contextSize: "300000",
            },
          },
        },
      },
    }),
  );

  const resolved = resolvePipelineConfiguration(
    "polishing",
    configuration,
    {
      worker: { model: "role-model", contextSize: "400000" },
    },
    { model: "run-model", contextSize: "350000" },
  );

  assert.deepEqual(resolved.roles, {
    worker: {
      backend: "codex",
      profile: "native-work",
      model: "role-model",
      contextSize: "400000",
      effort: "current",
    },
    reviewer: {
      backend: "claude",
      profile: "/profiles/claude-primary",
      model: "run-model",
      contextSize: "350000",
      effort: "current",
    },
    arbiter: {
      backend: "codex",
      profile: "native-work",
      model: "run-model",
      contextSize: "350000",
      effort: "current",
    },
  });
});

test("configuration resolves only descriptor-selected roles after settings", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
  );

  for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
    const pipeline = getPipeline(pipelineId);
    const resolved = resolvePipelineConfiguration(
      pipelineId,
      configuration,
      Object.fromEntries(
        pipeline.roles.map((role) => [role, { model: `${role}-model` }]),
      ),
    );

    assert.deepEqual(
      Object.keys(resolved.roles),
      pipeline.resolveActiveRoles(resolved.settings),
    );
    for (const role of Object.keys(resolved.roles)) {
      assert.equal(resolved.roles[role].model, `${role}-model`);
    }
  }
});

test("source profiles inherit safely while unknown source profiles stay current", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      profiles: {
        "claude-primary": {
          backend: "claude",
          configDirectory: "/profiles/claude-primary",
        },
        "codex-arbiter": { backend: "codex", profile: "arbiter" },
      },
      pipelines: {
        "plan-authoring": {
          roles: { arbiter: { profile: "codex-arbiter" } },
        },
      },
    }),
  );
  const source = {
    backend: "claude",
    id: "opaque:source:id",
    profile: "claude-primary",
  };

  const resolved = resolvePipelineConfiguration(
    "plan-authoring",
    configuration,
    {},
    {},
    source,
  );
  assert.equal(resolved.sourceProfile, "claude-primary");
  assert.equal(resolved.roles.planner.profile, "/profiles/claude-primary");
  assert.equal(resolved.roles.reviewer.profile, "/profiles/claude-primary");
  assert.deepEqual(resolved.roles.arbiter, {
    backend: "codex",
    profile: "arbiter",
    model: "current",
    contextSize: "current",
    effort: "current",
  });

  const unknownProfile = resolvePipelineConfiguration(
    "plan-authoring",
    { schemaVersion: 1 },
    {
      planner: { backend: "claude" },
      reviewer: { backend: "claude" },
      arbiter: { backend: "codex" },
    },
    {},
    { backend: "claude", id: "opaque" },
  );
  assert.equal(unknownProfile.sourceProfile, null);
  assert.equal(unknownProfile.roles.planner.profile, "current");
  assert.equal(unknownProfile.roles.reviewer.profile, "current");
  assert.equal(unknownProfile.roles.planner.backend, "claude");
});

test("profile and source conflicts fail closed", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      profiles: {
        "claude-primary": {
          backend: "claude",
          configDirectory: "/profiles/claude-primary",
        },
        "codex-work": { backend: "codex", profile: "work" },
      },
    }),
  );

  assert.throws(
    () =>
      resolvePipelineConfiguration("polishing", configuration, {
        worker: { backend: "codex", profile: "claude-primary" },
      }),
    (error) => error.code === "ERR_PROFILE_BACKEND_MISMATCH",
  );
  assert.throws(
    () =>
      resolvePipelineConfiguration(
        "polishing",
        configuration,
        { worker: { profile: "codex-work" } },
        {},
        { backend: "claude", id: "opaque" },
      ),
    (error) => error.code === "ERR_SOURCE_PROFILE_MISMATCH",
  );
  assert.throws(
    () =>
      resolvePipelineConfiguration(
        "polishing",
        configuration,
        {},
        {},
        {
          backend: "codex",
          id: "opaque",
          profile: "claude-primary",
        },
      ),
    (error) => error.code === "ERR_SOURCE_PROFILE_BACKEND_MISMATCH",
  );
});

test("inherited object members are unknown profile selections", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      profiles: { "codex-work": { backend: "codex", profile: "work" } },
    }),
  );

  for (const profile of ["constructor", "__proto__", "toString"]) {
    for (const [path, roleOverrides, executionOverrides, sourceSession] of [
      ["polishing.worker.profile", {}, { profile }, null],
      ["polishing.worker.profile", { worker: { profile } }, {}, null],
      [
        "sourceSession.profile",
        {},
        {},
        { backend: "codex", id: "opaque", profile },
      ],
    ]) {
      assert.throws(
        () =>
          resolvePipelineConfiguration(
            "polishing",
            configuration,
            roleOverrides,
            executionOverrides,
            sourceSession,
          ),
        (error) =>
          error instanceof ConfigurationError &&
          error.code === "ERR_UNKNOWN_PROFILE" &&
          error.message === `${path} selects unknown profile: ${profile}.`,
      );
    }
  }
});

test("role resolution rejects missing backends and invalid overrides", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({ schemaVersion: 1 }),
  );

  assert.throws(
    () => resolvePipelineConfiguration("plan-authoring", configuration),
    (error) =>
      error instanceof ConfigurationError &&
      error.code === "ERR_MISSING_ROLE_BACKEND",
  );
  assert.throws(
    () =>
      resolvePipelineConfiguration("plan-authoring", configuration, {
        worker: { backend: "codex" },
      }),
    /roleOverrides\.worker/u,
  );
  assert.throws(
    () =>
      resolvePipelineConfiguration("plan-authoring", configuration, {
        planner: { backend: "other" },
      }),
    /roleOverrides\.planner\.backend/u,
  );
  assert.throws(
    () =>
      resolvePipelineConfiguration("plan-authoring", configuration, {
        planner: null,
      }),
    /roleOverrides\.planner must be an object/u,
  );
  assert.throws(
    () => resolvePipelineConfiguration("unknown", configuration),
    (error) =>
      error instanceof ConfigurationError &&
      error.code === "ERR_UNKNOWN_PIPELINE",
  );
});

test("provider inactivity timeout is strict, shared, and project-overridable without a role override", () => {
  const root = parseRunnerConfiguration(
    JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
  );
  assert.equal(root.providerInactivityTimeoutMs, 1_800_000);
  for (const value of [1, 90_000, 2_147_483_647]) {
    const configured = parseRunnerConfiguration(
      JSON.stringify({
        schemaVersion: 1,
        defaultBackend: "codex",
        providerInactivityTimeoutMs: value,
      }),
    );
    const project = parseProjectConfiguration(
      JSON.stringify({ schemaVersion: 1, providerInactivityTimeoutMs: value }),
      root,
    );
    for (const pipeline of ["plan-execution", "plan-authoring", "polishing"]) {
      assert.equal(
        resolvePipelineConfiguration(pipeline, configured)
          .providerInactivityTimeoutMs,
        value,
      );
      assert.equal(
        resolvePipelineConfiguration(pipeline, root, {}, {}, null, project)
          .providerInactivityTimeoutMs,
        value,
      );
    }
  }
  for (const value of [null, true, "1000", 0, -1, 1.5, 2_147_483_648]) {
    const text = JSON.stringify({
      schemaVersion: 1,
      providerInactivityTimeoutMs: value,
    });
    assert.throws(
      () => parseRunnerConfiguration(text),
      /providerInactivityTimeoutMs/u,
    );
    assert.throws(
      () => parseProjectConfiguration(text, root),
      /providerInactivityTimeoutMs/u,
    );
  }
  assert.throws(
    () =>
      resolvePipelineConfiguration(
        "plan-execution",
        root,
        {},
        { providerInactivityTimeoutMs: 1 },
      ),
    /not supported/u,
  );
});

test("authoring plan selection resolves additively without inferring kind from criteria", () => {
  const root = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: {
        "plan-authoring": {
          criteriaPath: "criteria.md",
          sourceReferences: ["sources/a.md"],
        },
      },
    }),
  );
  assert.equal(
    resolvePipelineConfiguration("plan-authoring", root).settings.planKind,
    "commit",
  );
  const project = parseProjectConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      pipelines: {
        "plan-authoring": {
          planKind: "custom",
          outputPaths: ["reports/a.md"],
        },
      },
    }),
    root,
  );
  const resolved = resolvePipelineConfiguration(
    "plan-authoring",
    root,
    {},
    {},
    null,
    project,
    { sourceReferences: ["sources/b.md"] },
  );
  assert.equal(resolved.settings.planKind, "custom");
  assert.equal(resolved.settings.criteriaPath, "criteria.md");
  assert.deepEqual(resolved.settings.sourceReferences, ["sources/b.md"]);
  assert.deepEqual(resolved.settings.outputPaths, ["reports/a.md"]);
  assert.equal(
    resolvePipelineConfiguration("plan-execution", root, {}, {}, null, null, {
      planKind: "custom",
    }).settings.planKind,
    "custom",
  );
});

test("workspace discovery resolves settings before a project supplies role backends", () => {
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { "plan-authoring": { planKind: "custom" } },
    }),
  );
  assert.equal(
    resolvePipelineSettings("plan-authoring", configuration).planKind,
    "custom",
  );
  assert.equal(
    resolvePipelineSettings("plan-authoring", configuration, {
      planKind: "commit",
    }).planKind,
    "commit",
  );
});
