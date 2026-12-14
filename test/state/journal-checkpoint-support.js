import {
  appendFile,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createRunStore } from "../../src/state/index.js";

export async function journalFixture(
  t,
  { pipelineId = "plan-execution", runInput = {}, ...options } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-checkpoint-"));
  let created;
  t.after(async () => {
    try {
      await created?.lease.release().catch(() => {});
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
  const input = {
    pipelineId,
    pipelineStateVersion: 1,
    projectPath: join(root, "project"),
    taskPath: join(root, "task"),
    roles: { worker: { backend: "codex", model: "base" } },
    pipelineState: { workflowState: "IMPLEMENT" },
    ...runInput,
  };
  await Promise.all([mkdir(input.projectPath), mkdir(input.taskPath)]);
  const stateRoot = join(root, "state");
  const store = createRunStore({ stateRoot, ...options });
  created = await store.createRun(input);
  return { store, created, input, stateRoot };
}

// Count decoding separately from full state validation's project-path access.
// No elapsed-time assertions or production cache-inspection API are needed.
export function eventDecodes(t, onEvent = () => {}) {
  const parse = JSON.parse;
  const revisions = [];
  const normalized = [];
  Object.defineProperty(revisions, "normalized", { value: normalized });
  t.mock.method(JSON, "parse", (...args) => {
    const value = parse(...args);
    if (value?.state?.runId && value?.recordedAt) {
      revisions.push(value.revision);
      onEvent(value);
      const projectPath = value.state.projectPath;
      let inspected = false;
      Object.defineProperty(value.state, "projectPath", {
        enumerable: true,
        get() {
          if (!inspected) normalized.push(value.revision);
          inspected = true;
          return projectPath;
        },
      });
    }
    return value;
  });
  return revisions;
}

export async function seedActivities(
  f,
  count,
  message,
  base = f.created.state,
) {
  const expected = [];
  const segments = [""];
  let latest;
  for (let index = 0; index <= count; index += 1) {
    const revision = base.revision + index + 1;
    latest = { ...base, revision, counters: { rounds: index + 1 } };
    const activity =
      index === count
        ? null
        : {
            actor: "runner",
            phase: "run",
            kind: "recorded",
            message,
          };
    if (activity)
      expected.push({ revision, recordedAt: latest.updatedAt, ...activity });
    const segment = Math.floor(index / 100);
    segments[segment] =
      (segments[segment] ?? "") +
      `${JSON.stringify({
        schemaVersion: latest.schemaVersion,
        revision,
        runId: latest.runId,
        recordedAt: latest.updatedAt,
        state: latest,
        activity,
      })}\n`;
  }
  for (const [index, source] of segments.entries())
    await appendFile(
      join(
        f.created.directoryPath,
        index === 0
          ? "events.jsonl"
          : `events-${String(index).padStart(6, "0")}.jsonl`,
      ),
      source,
    );
  await writeFile(
    join(f.created.directoryPath, "state.json"),
    JSON.stringify(latest),
  );
  return { expected, latest };
}

export const concurrentActivity = {
  actor: "worker",
  phase: "implement",
  kind: "summary",
  message: "Candidate updated.",
};

export function pageEntries(page) {
  return page.activities.map(({ revision, message }) => ({
    revision,
    message,
  }));
}

// Publish through the lease owner once each selected stream has taken its
// opening observation of the active segment, before it reads (or immediately
// after the selected read captures its bytes when afterRead is set). Loading a
// snapshot or an extension proof observes that segment twice, and each stream
// observes it when opening and closing, so the three bounded drains open at
// observations three, seven and eleven. Writer observations are excluded.
export async function publishDuringStreams(
  t,
  path,
  openings,
  publish,
  { afterRead = false, isPublishing = () => false } = {},
) {
  const metadata = await stat(path, { bigint: true });
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const nativeStat = prototype.stat;
  const nativeRead = prototype.read;
  let observations = 0;
  let publishing = false;
  let stream = null;
  t.mock.method(prototype, "stat", async function (...args) {
    const observation = await nativeStat.apply(this, args);
    if (
      !publishing &&
      !isPublishing() &&
      args[0]?.bigint &&
      observation.ino === metadata.ino &&
      openings.includes(++observations)
    )
      stream = this;
    return observation;
  });
  t.mock.method(prototype, "read", async function (...args) {
    if (this !== stream) return nativeRead.apply(this, args);
    // Claim the selected read before awaiting I/O.
    stream = null;
    const captured = afterRead ? await nativeRead.apply(this, args) : null;
    publishing = true;
    try {
      await publish();
    } finally {
      publishing = false;
    }
    return captured ?? nativeRead.apply(this, args);
  });
  return prototype;
}

export function publishActivity(store, created, rounds) {
  return store.transitionRun(
    created.lease,
    { counters: { rounds } },
    { activity: concurrentActivity },
  );
}

export async function readCanonicalFiles(directory) {
  const names = (await readdir(directory))
    .filter(
      (name) =>
        ["state.json", "progress.md", ".preparation-custody.jsonl"].includes(
          name,
        ) || /^events(?:-[0-9]+)?\.jsonl$/u.test(name),
    )
    .sort();
  return Promise.all(
    names.map(async (name) => [
      name,
      await readFile(join(directory, name), "utf8"),
    ]),
  );
}
