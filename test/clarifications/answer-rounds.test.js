import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CLARIFICATION_TEMPLATE,
  ClarificationError,
  createClarificationService,
} from "../../src/clarifications/index.js";

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const QUESTIONS = [
  { question: "placement: external", whyItMatters: "Placement is material." },
  {
    question: "configurationPath: /questions/agent-runner.json",
    whyItMatters: "The configuration is material.",
  },
];
const failure = (code) => (error) =>
  error instanceof ClarificationError && error.code === code;

async function fixture(t) {
  const artifactRoot = await mkdtemp(join(tmpdir(), "agent-runner-rounds-"));
  t.after(() => rm(artifactRoot, { recursive: true, force: true }));
  const location = {
    artifactRoot,
    transcriptPath: join(artifactRoot, "clarifications.md"),
  };
  const service = createClarificationService({ env: {}, interactive: false });
  const initial = await service.ensureTranscript(location);
  const present = async (instance, expectedHash, round = 1) =>
    service.appendQuestionRound({
      ...location,
      expectedHash,
      round,
      questions: QUESTIONS,
      instance,
    });
  const authorize = async (expectedHash, answerRound) => {
    let verified;
    const authorization = await service.prepareEdit({
      ...location,
      expectedHash,
      suspendedState: "CLARIFY",
      action: "clarification-answers",
      answerRound,
      persistPendingEdit: (_authorization, evidence) => {
        verified = evidence;
      },
    });
    return { authorization, verified };
  };
  return { location, service, initial, present, authorize };
}

test("bound presentations expose exact slots and outside evidence for their unique instance", async (t) => {
  const f = await fixture(t);
  const round = { instance: "round-a", number: 1, questions: QUESTIONS };
  const presented = await f.present(round.instance, f.initial.hash);
  // Selector-shaped question text is rendered on its own lines, inside the
  // delimited presentation and never in slot or outside evidence.
  assert.match(presented.content, /^placement: external$/mu);
  const { authorization, verified } = await f.authorize(presented.hash, round);
  const outside = `${CLARIFICATION_TEMPLATE}\n`;
  assert.equal(verified.content, outside);
  assert.equal(verified.outsideRound, outside);
  const untouched = await f.service.readEditAnswers(authorization, {
    expectedHash: presented.hash,
    answerRound: round,
  });
  assert.deepEqual(untouched.slots, [null, null]);
  assert.equal(untouched.outside, outside);
  assert.equal(untouched.pristine, false);

  await assert.rejects(
    f.authorize(presented.hash, {
      ...round,
      questions: [QUESTIONS[0], { ...QUESTIONS[1], question: "Other text" }],
    }),
    failure("ERR_INVALID_EDIT_AUTHORIZATION"),
  );
  await assert.rejects(
    f.authorize(presented.hash, { ...round, instance: "round-b" }),
    failure("ERR_INVALID_EDIT_AUTHORIZATION"),
  );

  const answers = ["placement: integrated", "Retain the current file."];
  const preview = await f.service.previewEditAnswers(authorization, answers, {
    answerRound: round,
  });
  const written = await f.service.writeEditAnswers(authorization, answers, {
    answerRound: round,
    expectedHash: preview.hash,
  });
  assert.equal(written.hash, preview.hash);
  const answered = await f.service.readEditAnswers(authorization, {
    expectedHash: preview.hash,
    answerRound: round,
    contextAnchor: verified.contextAnchor,
  });
  assert.deepEqual(answered.slots, answers);
  assert.equal(answered.outside, outside);
  await assert.rejects(
    f.service.readEditAnswers(authorization, {
      expectedHash: presented.hash,
      answerRound: round,
    }),
    failure("ERR_CLARIFICATIONS_CHANGED"),
  );
  // An answered presentation cannot accept another structured response.
  await assert.rejects(
    f.service.previewEditAnswers(authorization, answers.slice(1), {
      answerRound: round,
    }),
    failure("ERR_CLARIFICATIONS_CHANGED"),
  );
});

test("ambiguous, replaced or deleted presentations yield no slot or outside evidence", async (t) => {
  const f = await fixture(t);
  const older = { instance: "round-a", number: 1, questions: QUESTIONS };
  const newest = { ...older, instance: "round-b" };
  const first = await f.present(older.instance, f.initial.hash);
  const second = await f.present(newest.instance, first.hash);
  const { authorization } = await f.authorize(second.hash, newest);
  const read = async (content, answerRound = newest) => {
    await writeFile(f.location.transcriptPath, content);
    return f.service.readEditAnswers(authorization, {
      expectedHash: sha256(content),
      answerRound,
    });
  };
  const exact = await read(second.content);
  assert.deepEqual(exact.slots, [null, null]);
  assert.equal(exact.outside, `${CLARIFICATION_TEMPLATE}\n`);
  const closing = "<!-- agent-runner:round-end round-b -->";
  const opening = "<!-- agent-runner:round round-b -->";
  // Replace text only inside the newest presentation.
  const inNewest = (content, from, to) => {
    const [head, tail] = content.split(opening);
    return `${head}${opening}${tail.replace(from, to)}`;
  };
  // Deleting the newest presentation exposes only an older identical round.
  const deleted = first.content.replace(
    "<!-- Write the answer here. -->",
    "placement: integrated",
  );
  for (const content of [
    deleted,
    `${second.content}\n${opening}\n`,
    second.content.replace(closing, `${closing}\n${closing}`),
    inNewest(second.content, "## Round 1", "## Round 2"),
    inNewest(
      second.content,
      `### A1\n\n<!-- Write the answer here. -->\n\n### Q2`,
      `### A1\n\nplacement: integrated\n\n### Q2\n\n${QUESTIONS[1].question}\n\nWhy it matters: ${QUESTIONS[1].whyItMatters}\n\n### A2\n\n### Q2`,
    ),
  ]) {
    const evidence = await read(content);
    assert.equal(evidence.slots, null);
    assert.equal(evidence.outside, null);
    assert.equal(evidence.hash, sha256(content));
    assert.equal(evidence.content, null);
  }
  assert.deepEqual((await read(deleted, older)).slots, [
    "placement: integrated",
    null,
  ]);
});

test("legacy close evidence requires a unique saved round and matching questions", async (t) => {
  const f = await fixture(t);
  const round = { number: 2, questions: QUESTIONS };
  const pending = await f.present(undefined, f.initial.hash, round.number);
  const { authorization } = await f.authorize(pending.hash);
  const repeated = pending.content.slice(pending.content.indexOf("## Round 2"));
  for (const edited of [
    `${pending.content}\n${repeated.replace("## Round 2", "##  Round 2")}`,
    pending.content.replace(QUESTIONS[0].question, "A different question."),
    pending.content.replace("## Round 2", "## Round 1"),
  ]) {
    await writeFile(f.location.transcriptPath, edited);
    const evidence = await f.service.readEditAnswers(authorization, {
      expectedHash: sha256(edited),
      answerRound: round,
    });
    assert.equal(evidence.hash, sha256(edited));
    assert.equal(evidence.slots, null);
    assert.equal(evidence.content, null);
    assert.equal(evidence.unverified, null);
  }
});

test("receipt-bound closes and readback require the submitted transcript hash", async (t) => {
  const f = await fixture(t);
  const round = { instance: "round-a", number: 1, questions: QUESTIONS };
  const presented = await f.present(round.instance, f.initial.hash);
  const { authorization } = await f.authorize(presented.hash, round);
  const answers = ["Answer one.", "Answer two."];
  const preview = await f.service.previewEditAnswers(authorization, answers, {
    answerRound: round,
  });
  await f.service.writeEditAnswers(authorization, answers, {
    answerRound: round,
    expectedHash: preview.hash,
  });
  const submitted = await readFile(f.location.transcriptPath, "utf8");
  await writeFile(f.location.transcriptPath, `${submitted}\nplacement: x\n`);
  let consumed = 0;
  const consumePendingEdit = () => {
    consumed += 1;
  };
  await assert.rejects(
    f.service.acceptEdit(authorization, {
      consumePendingEdit,
      expectedHash: preview.hash,
    }),
    failure("ERR_CLARIFICATIONS_CHANGED"),
  );
  assert.equal(consumed, 0);
  await writeFile(f.location.transcriptPath, submitted);
  const result = await f.service.acceptEdit(authorization, {
    consumePendingEdit,
    expectedHash: preview.hash,
  });
  assert.equal(result.hash, preview.hash);
  assert.equal(consumed, 1);
});

test("answer writes return only the exact journaled response bytes", async (t) => {
  const f = await fixture(t);
  const round = { instance: "round-a", number: 1, questions: QUESTIONS };
  const presented = await f.present(round.instance, f.initial.hash);
  const { authorization } = await f.authorize(presented.hash, round);
  const answers = ["Answer one.", "Answer two."];
  const preview = await f.service.previewEditAnswers(authorization, answers, {
    answerRound: round,
  });
  // Another writer changes the transcript between replacement and readback.
  const nativeRename = fs.rename;
  const rename = t.mock.method(fs, "rename", async (from, to) => {
    await nativeRename(from, to);
    if (to === f.location.transcriptPath)
      await fs.appendFile(to, "\nplacement: integrated\n");
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(
      f.service.writeEditAnswers(authorization, answers, {
        answerRound: round,
        expectedHash: preview.hash,
      }),
      failure("ERR_CLARIFICATIONS_CHANGED"),
    );
  } finally {
    rename.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(rename.mock.callCount(), 1);
  // A retry against the changed bytes cannot adopt them either.
  await assert.rejects(
    f.service.writeEditAnswers(authorization, answers, {
      answerRound: round,
      expectedHash: preview.hash,
    }),
    failure("ERR_CLARIFICATIONS_CHANGED"),
  );
});

test("answers keep a leading byte-order mark and accept no-op proactive responses", async (t) => {
  const f = await fixture(t);
  const mark = Buffer.from([0xef, 0xbb, 0xbf]);
  const marked = Buffer.concat([mark, Buffer.from(CLARIFICATION_TEMPLATE)]);
  await writeFile(f.location.transcriptPath, marked);
  const proactive = await f.service.prepareEdit({
    ...f.location,
    expectedHash: sha256(marked),
    suspendedState: "CLARIFY",
    action: "proactive-clarification",
    persistPendingEdit: () => {},
  });
  const empty = await f.service.previewEditAnswers(proactive, []);
  assert.equal(empty.hash, sha256(marked));
  const unchanged = await f.service.writeEditAnswers(proactive, [], {
    expectedHash: empty.hash,
  });
  assert.equal(unchanged.hash, sha256(marked));
  assert.deepEqual(await readFile(f.location.transcriptPath), marked);
  // An interrupted legacy no-op journaled the decoded-text digest; retrying it
  // leaves the unchanged transcript, including its mark, untouched.
  const nativeRename = fs.rename;
  const rename = t.mock.method(fs, "rename", nativeRename);
  syncBuiltinESMExports();
  try {
    const legacyNoop = await f.service.writeEditAnswers(proactive, [], {
      expectedHash: sha256(CLARIFICATION_TEMPLATE),
    });
    assert.equal(legacyNoop.hash, sha256(marked));
    assert.equal(rename.mock.callCount(), 0);
  } finally {
    rename.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(await readFile(f.location.transcriptPath), marked);

  const round = { instance: "round-a", number: 1, questions: QUESTIONS };
  const presented = await f.present(round.instance, sha256(marked));
  assert.deepEqual(
    (await readFile(f.location.transcriptPath)).subarray(0, 3),
    mark,
  );
  const answers = ["Answer one.", "Answer two."];
  const { authorization } = await f.authorize(presented.hash, round);
  const preview = await f.service.previewEditAnswers(authorization, answers, {
    answerRound: round,
  });
  const written = await f.service.writeEditAnswers(authorization, answers, {
    answerRound: round,
    expectedHash: preview.hash,
  });
  const bytes = await readFile(f.location.transcriptPath);
  assert.equal(written.hash, preview.hash);
  assert.equal(sha256(bytes), preview.hash);
  assert.deepEqual(bytes.subarray(0, 3), mark);
  // A legacy journaled hash of the unmarked answered bytes still replays.
  const legacy = bytes.subarray(3);
  await writeFile(
    f.location.transcriptPath,
    Buffer.concat([mark, Buffer.from(presented.content)]),
  );
  const replay = await f.service.writeEditAnswers(authorization, answers, {
    answerRound: round,
    expectedHash: sha256(legacy),
  });
  assert.equal(replay.hash, sha256(legacy));
  assert.deepEqual(await readFile(f.location.transcriptPath), legacy);
});

test("positively observed non-isolated transcripts carry the isolation constraint", async (t) => {
  const f = await fixture(t);
  const { link, mkdir: makeDirectory, rm: remove } = fs;
  const isolation = (error) =>
    error.code === "ERR_UNSAFE_CLARIFICATION_PATH" &&
    error.constraint === "isolated_regular_file";
  await link(f.location.transcriptPath, `${f.location.artifactRoot}.link`);
  await assert.rejects(f.service.inspectTranscript(f.location), isolation);
  await remove(`${f.location.artifactRoot}.link`);
  await remove(f.location.transcriptPath);
  await makeDirectory(f.location.transcriptPath);
  await assert.rejects(f.service.inspectTranscript(f.location), isolation);
  // Other confinement failures stay untagged.
  await assert.rejects(
    f.service.inspectTranscript({
      ...f.location,
      transcriptPath: "../escape.md",
    }),
    (error) =>
      error.code === "ERR_UNSAFE_CLARIFICATION_PATH" &&
      error.constraint === undefined,
  );
});

test("pristine baselines are proved only from empty or template pre-window bytes", async (t) => {
  const f = await fixture(t);
  const prepare = async (expectedHash) =>
    f.service.prepareEdit({
      ...f.location,
      expectedHash,
      suspendedState: "CLARIFY",
      action: "proactive-clarification",
      persistPendingEdit: (_authorization, evidence) =>
        assert.equal(evidence.outsideRound, null),
    });
  for (const content of [CLARIFICATION_TEMPLATE, "", "Context.\n"]) {
    await writeFile(f.location.transcriptPath, content);
    const authorization = await prepare(sha256(content));
    const evidence = await f.service.readEditAnswers(authorization, {
      expectedHash: sha256(content),
    });
    assert.equal(evidence.pristine, content !== "Context.\n");
    assert.equal(evidence.slots, null);
  }
});

test("appends check exact capacity before journaling and prove oversized journaled results", async (t) => {
  const f = await fixture(t);
  const section = `## Round 1\n\n### Q1\n\n${QUESTIONS[0].question}\n\nWhy it matters: ${QUESTIONS[0].whyItMatters}\n\n### A1\n\n<!-- Write the answer here. -->`;
  const limit = 1024 * 1024;
  const fits = `${"x".repeat(limit - section.length - 3)}\n\n`;
  const prior = `${"x".repeat(limit - section.length - 2)}\n\n`;
  const append = (content, options = {}) =>
    f.service.appendQuestionRound({
      ...f.location,
      expectedHash: sha256(content),
      round: 1,
      questions: QUESTIONS.slice(0, 1),
      ...options,
    });
  await writeFile(f.location.transcriptPath, fits);
  assert.equal(
    Buffer.byteLength((await append(fits)).content),
    Buffer.byteLength(`${fits}${section}\n`),
  );
  let journaled = 0;
  await writeFile(f.location.transcriptPath, prior);
  const capacity = (error) =>
    error.code === "ERR_INVALID_CLARIFICATION" &&
    error.constraint === "append_capacity";
  await assert.rejects(
    append(prior, { persistAppend: () => (journaled += 1) }),
    capacity,
  );
  // A journaled legacy result is retired only after exact prior and result proof.
  await assert.rejects(
    append(prior, { resultHash: sha256(`${prior}${section}\n`) }),
    capacity,
  );
  await assert.rejects(
    append(prior, { resultHash: sha256("other") }),
    /append content changed/u,
  );
  await assert.rejects(
    append(prior, { instance: "round-a" }),
    (error) => capacity(error) && journaled === 0,
  );
  assert.equal(await readFile(f.location.transcriptPath, "utf8"), prior);
});
