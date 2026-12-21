export const SNAPSHOT_RACE_CODE = "ERR_WORKSPACE_SNAPSHOT_RACE";

const GUARDS = new Set([
  "directory-safety",
  "execution-workflow",
  "persisted-boundary",
  "runner-adapter",
  "stop-reconciliation",
  "workspace-service",
]);
const CHECKPOINTS = new Set([
  "adapter-after-read-only",
  "adapter-after-write",
  "adapter-before-invocation",
  "custom-acceptance-candidate",
  "custom-acceptance-pending",
  "custom-accepted-baseline",
  "implementation-baseline-before-turn",
  "implementation-candidate-before-turn",
  "implementation-capture-after-turn-start",
  "output-after-existing-root-verification",
  "output-after-publication",
  "output-before-preparation",
  "output-ledger-verification",
  "output-preparation-intent",
  "output-preparation-invocation",
  "output-preparation-pending",
  "output-prepared-baseline",
  "output-prepared-identity",
  "output-root-preflight",
  "output-settled-baseline",
  "resume-boundary",
  "role-baseline-before-turn",
  "role-candidate-after-invocation",
  "role-candidate-before-turn",
  "role-saved-baseline-after-invocation",
  "role-turn-snapshot-after-invocation",
  "stop-boundary",
]);

// Workspace evidence names only the failing check and declaration scopes.
export const SNAPSHOT_RACE_WORKSPACE_GUARDS = Object.freeze([
  "control-directory",
  "control-alias",
  "control-file",
  "control-file-parent",
  "control-set",
  "capture-file",
  "capture-directory",
  "capture-link",
  "capture-root-parent",
  "capture-binding",
  "capture-dependency",
  "directory-open",
]);
export const SNAPSHOT_RACE_SCOPES = Object.freeze([
  "workspace",
  "inspection",
  "input",
  "source",
  "configuration",
  "artifact",
  "infrastructure",
  "output",
  "task",
  "state",
  "external",
]);
const WORKSPACE_GUARDS = new Set(SNAPSHOT_RACE_WORKSPACE_GUARDS);
const TURN_RESULTS = new Set(["completed", "failed"]);

const observations = new WeakMap();
const details = new WeakMap();
const turnResults = new WeakMap();

// The innermost failing check owns the evidence; enclosing checks that observe
// the same error never replace it. Checked paths stay internal.
export function markSnapshotRace(cause, workspaceGuard, paths, comparison) {
  if (
    cause?.code === SNAPSHOT_RACE_CODE &&
    WORKSPACE_GUARDS.has(workspaceGuard) &&
    !details.has(cause)
  )
    details.set(cause, { workspaceGuard, paths: [...paths], comparison });
  return cause;
}

// Inspection and snapshot entry points translate checked paths into every
// containing declaration scope, then drop the paths. A known path outside
// every declaration is external.
export function scopeSnapshotRace(cause, scopesOf) {
  const detail = details.get(cause);
  if (detail?.paths === undefined) return;
  const scopes = new Set();
  for (const path of detail.paths) {
    const containing = scopesOf(path);
    for (const scope of containing.length === 0 ? ["external"] : containing)
      scopes.add(scope);
  }
  details.set(cause, {
    workspaceGuard: detail.workspaceGuard,
    comparison: detail.comparison,
    scopes: [...scopes].sort(),
  });
}

export function markSnapshotRaceTurnResult(cause, turnResult) {
  if (
    cause?.code === SNAPSHOT_RACE_CODE &&
    TURN_RESULTS.has(turnResult) &&
    !turnResults.has(cause)
  )
    turnResults.set(cause, turnResult);
}

export function normalizeSnapshotRace(value) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "guard") ||
    !Object.hasOwn(value, "checkpoint") ||
    !GUARDS.has(value.guard) ||
    !CHECKPOINTS.has(value.checkpoint)
  )
    return null;
  return { guard: value.guard, checkpoint: value.checkpoint };
}

// Inner guards describe the failing operation more precisely. The enclosing
// lifecycle can supply a checkpoint without replacing that guard or the error.
export async function observeSnapshotRace(labels, operation) {
  try {
    return await operation();
  } catch (cause) {
    if (cause?.code === SNAPSHOT_RACE_CODE)
      observations.set(cause, { ...labels, ...observations.get(cause) });
    throw cause;
  }
}

function evidence({ guard, checkpoint }) {
  return `Snapshot guard ${guard}. Checkpoint ${checkpoint}.`;
}

export function describeSnapshotRace(cause) {
  const snapshotRace = normalizeSnapshotRace(observations.get(cause));
  return snapshotRace === null
    ? null
    : {
        snapshotRace,
        message: `${SNAPSHOT_RACE_CODE} prevented a valid workspace snapshot. ${evidence(snapshotRace)}`,
      };
}

// Workspace evidence is available with or without shared lifecycle labels.
export function describeSnapshotRaceDetail(cause) {
  if (cause?.code !== SNAPSHOT_RACE_CODE) return null;
  const detail = details.get(cause);
  const turnResult = turnResults.get(cause);
  return {
    snapshotRace: normalizeSnapshotRace(observations.get(cause)),
    ...(detail === undefined ? {} : { workspaceGuard: detail.workspaceGuard }),
    ...(detail?.comparison === undefined
      ? {}
      : { comparison: detail.comparison }),
    ...(detail?.scopes?.length > 0 ? { scopes: [...detail.scopes] } : {}),
    ...(turnResult === undefined ? {} : { turnResult }),
  };
}

export function workspaceChangePause(cause) {
  const race = describeSnapshotRace(cause);
  if (race !== null)
    return {
      reason: "workspace_changed",
      code: SNAPSHOT_RACE_CODE,
      snapshotRace: race.snapshotRace,
    };
  return {
    reason: "workspace_changed",
    code:
      cause?.code === SNAPSHOT_RACE_CODE
        ? SNAPSHOT_RACE_CODE
        : "ERR_WORKSPACE_DRIFT",
    ...(cause?.code === "ERR_WORKSPACE_DRIFT"
      ? { workspaceDriftVerified: true }
      : {}),
  };
}

export function projectSnapshotPause(saved, pause) {
  const retained = saved?.operatorResume?.pause;
  const blocker = retained ?? saved;
  if (
    blocker?.reason === "project_configuration_changed" &&
    blocker.code === "ERR_PROJECT_CONFIGURATION_CHANGED"
  ) {
    const race = normalizeSnapshotRace(blocker.snapshotRace);
    if (race !== null)
      return Object.freeze({
        ...pause,
        evidence: Object.freeze([
          ...pause.evidence,
          `Secondary diagnosis: ${SNAPSHOT_RACE_CODE} prevented a valid workspace snapshot. ${evidence(race)}`,
        ]),
      });
  }
  if (
    ["operator_paused", "operator_canceled"].includes(saved?.reason) &&
    retained?.reason === "workspace_changed"
  ) {
    const projected = projectSnapshotPause(retained, null);
    return Object.freeze({
      ...pause,
      code: projected.code,
      evidence: Object.freeze([
        `Retained blocker: ${projected.explanation}`,
        ...projected.evidence,
      ]),
    });
  }
  const race =
    saved?.code === SNAPSHOT_RACE_CODE
      ? normalizeSnapshotRace(saved.snapshotRace)
      : null;
  if (saved?.reason === "workspace_changed") {
    let explanation =
      "Workspace verification blocked this run. The cause is unknown.";
    if (race !== null)
      explanation =
        saved.workspaceDriftVerified === true
          ? "A workspace snapshot race prevented a valid snapshot. Reconciliation verified that frozen workspace inputs or controls changed. This run cannot continue."
          : "A workspace snapshot race prevented a valid snapshot. This run cannot continue.";
    else if (
      saved.workspaceDriftVerified === true &&
      saved.code === "ERR_WORKSPACE_DRIFT"
    )
      explanation =
        "Frozen workspace inputs or controls changed. This run cannot continue.";
    return Object.freeze({
      reason: saved.reason,
      code: [SNAPSHOT_RACE_CODE, "ERR_WORKSPACE_DRIFT"].includes(saved.code)
        ? saved.code
        : null,
      explanation,
      evidence: Object.freeze(race === null ? [] : [evidence(race)]),
      resumeState: null,
      nextActions: Object.freeze([]),
    });
  }
  if (saved?.reason === "internal_failure" && saved.code === SNAPSHOT_RACE_CODE)
    return Object.freeze({
      ...pause,
      explanation:
        race === null
          ? "A workspace snapshot race prevented a valid snapshot. Its cause is unknown."
          : "A workspace snapshot race prevented a valid snapshot.",
      evidence:
        race === null
          ? pause.evidence
          : Object.freeze([...pause.evidence, evidence(race)]),
    });
  return pause;
}
