import { createHash, randomUUID } from "node:crypto";
import { isAbsolute } from "node:path";

import {
  defaultLaunchEditor,
  editorCandidates,
  EditorError,
  openConfiguredEditor,
} from "../editor.js";
import {
  CLARIFICATION_TEMPLATE,
  ClarificationError,
  createTranscriptFile,
  MAX_TRANSCRIPT_BYTES,
  readTranscript,
  replaceTranscript,
  resolveTranscriptPath,
} from "./files.js";

const EDIT_AUTHORIZATION_SCHEMA_VERSION = 1;
const MAX_STRUCTURED_TEXT_LENGTH = 4_000;
const MAX_QUESTIONS = 32;
const MAX_OPTIONS = 16;
const MAX_EVIDENCE_ITEMS = 32;
const MAX_ANSWER_LENGTH = 100_000;
const ANSWER_MARKER = "<!-- Write the answer here. -->";
const ROUND_INSTANCE_PATTERN = /^[A-Za-z0-9-]{1,64}$/u;
const ANSWER_ROUND_FIELDS = new Set(["instance", "number", "questions"]);
const ROUND_MARKER_PREFIX = /^<!--[ \t]*agent-runner:round/u;
const ROUND_MARKER =
  /^<!--[ \t]*agent-runner:(round|round-end)[ \t]+([A-Za-z0-9-]{1,64})[ \t]*-->$/u;
const PRESENTATION_HEADING =
  /^##[ \t]+(Round|Product[ \t]+Decision)[ \t]+([1-9][0-9]*)(?:[ \t]+#+)?$/u;
const SLOT_HEADING = /^###[ \t]+[QA][1-9][0-9]*(?:[ \t]|$)/u;
const AUTHORIZATION_FIELDS = new Set([
  "schemaVersion",
  "id",
  "artifactRoot",
  "transcriptPath",
  "suspendedState",
  "action",
  "preEditorHash",
]);

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isEnvironment(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertOptions(value, name) {
  if (!isRecord(value)) {
    throw new ClarificationError(`${name} must be an object.`);
  }
  return value;
}

function assertNonEmptyString(value, name, maximumLength = 256) {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maximumLength ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
  ) {
    throw new ClarificationError(`${name} must be a non-empty string.`, {
      code: "ERR_INVALID_EDIT_AUTHORIZATION",
    });
  }
  return value.trim();
}

function assertHash(value, name = "expectedHash") {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) {
    throw new ClarificationError(`${name} must be a SHA-256 hash.`, {
      code: "ERR_INVALID_CLARIFICATION_HASH",
    });
  }
  return value;
}

function normalizeStructuredText(value, name) {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > MAX_STRUCTURED_TEXT_LENGTH ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
  ) {
    throw new ClarificationError(`${name} must be concise plain text.`);
  }
  return value.trim().replace(/\s+/gu, " ");
}

function normalizeTextList(value, name, { maximum, optional = false }) {
  if (
    !Array.isArray(value) ||
    (!optional && value.length === 0) ||
    value.length > maximum
  ) {
    throw new ClarificationError(`${name} has an invalid number of items.`);
  }
  return Object.freeze(
    value.map((item, index) =>
      normalizeStructuredText(item, `${name}[${index}]`),
    ),
  );
}

function normalizeQuestions(questions) {
  if (
    !Array.isArray(questions) ||
    questions.length === 0 ||
    questions.length > MAX_QUESTIONS
  ) {
    throw new ClarificationError(
      `questions must contain between 1 and ${MAX_QUESTIONS} items.`,
    );
  }

  return Object.freeze(
    questions.map((question, index) => {
      if (!isRecord(question)) {
        throw new ClarificationError(`questions[${index}] must be an object.`);
      }
      const unknownField = Object.keys(question).find(
        (field) => !["question", "whyItMatters"].includes(field),
      );
      if (unknownField !== undefined) {
        throw new ClarificationError(
          `questions[${index}].${unknownField} is not supported.`,
        );
      }
      return Object.freeze({
        question: normalizeStructuredText(
          question.question,
          `questions[${index}].question`,
        ),
        whyItMatters: normalizeStructuredText(
          question.whyItMatters,
          `questions[${index}].whyItMatters`,
        ),
      });
    }),
  );
}

function assertPositiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new ClarificationError(`${name} must be a positive integer.`);
  }
  return value;
}

// A bound presentation names one unique rendered round. Its slots are evidence
// only when the instance and every question occur exactly once in order.
function normalizeAnswerRound(value, { allowLegacy = false } = {}) {
  if (value === undefined || value === null) return null;
  assertOptions(value, "answerRound");
  const legacy = allowLegacy && !Object.hasOwn(value, "instance");
  const unknownField = Object.keys(value).find(
    (field) => !ANSWER_ROUND_FIELDS.has(field),
  );
  if (
    unknownField !== undefined ||
    (!legacy &&
      (typeof value.instance !== "string" ||
        !ROUND_INSTANCE_PATTERN.test(value.instance)))
  ) {
    throw new ClarificationError("answerRound is invalid.", {
      code: "ERR_INVALID_EDIT_AUTHORIZATION",
    });
  }
  return Object.freeze({
    ...(legacy ? {} : { instance: value.instance }),
    number: assertPositiveInteger(value.number, "answerRound.number"),
    questions: normalizeQuestions(value.questions),
  });
}

const roundOpening = (instance) => `<!-- agent-runner:round ${instance} -->`;
const roundClosing = (instance) =>
  `<!-- agent-runner:round-end ${instance} -->`;
const questionPrefix = (question, index) =>
  `\n\n### Q${index + 1}\n\n${question.question}\n\nWhy it matters: ${question.whyItMatters}\n\n### A${index + 1}\n\n`;
const normalizeLineEndings = (content) => content.replace(/\r\n?/gu, "\n");

function isPresentationLine(line) {
  const heading = line.trim();
  return (
    ROUND_MARKER_PREFIX.test(heading) ||
    PRESENTATION_HEADING.test(heading) ||
    SLOT_HEADING.test(heading)
  );
}

function contextEnd(content) {
  for (const line of content.matchAll(/[^\r\n]*(?:\r\n|[\r\n]|$)/gu))
    if (isPresentationLine(line[0])) return line.index;
  return content.length;
}

// Persist the exact historical span starting where Context ends. In a bound
// window the active opening ends that span so its answers can still change.
function contextAnchor(content, end, located) {
  const history = content.slice(end, located?.openingEnd ?? content.length);
  return Object.freeze({ length: history.length, hash: contentHash(history) });
}

// Identify candidate text in unverified regions for correction only. A copy
// of a complete presentation, including its answers, is historical.
// For a changed unbound answer window, only the saved unmarked round can
// supply answer text. Missing or ambiguous layouts require correction.
function unverifiedEditText(content, legacyRound) {
  const outside = [];
  let pendingLines = null;
  let instance = null;
  let legacy = false;
  let readingPending = false;
  const pendingNumber =
    legacyRound === null ? null : String(legacyRound.number);
  for (const line of normalizeLineEndings(content).split("\n")) {
    const heading = line.trim();
    if (ROUND_MARKER_PREFIX.test(heading)) {
      const marker = ROUND_MARKER.exec(heading);
      if (marker === null) return null;
      const [, kind, id] = marker;
      if (kind === "round") {
        if (instance !== null) return null;
        instance = id;
        readingPending = false;
      } else {
        if (instance !== id) return null;
        instance = null;
      }
    } else if (instance === null) {
      const presentation = PRESENTATION_HEADING.exec(heading);
      if (presentation !== null) {
        legacy = true;
        readingPending =
          presentation[1] === "Round" && presentation[2] === pendingNumber;
        if (readingPending) {
          if (pendingLines !== null) return null;
          pendingLines = [line];
        }
      } else if (!legacy) {
        if (SLOT_HEADING.test(heading)) return null;
        outside.push(line);
      } else if (readingPending) {
        pendingLines.push(line);
      }
    }
  }
  if (instance !== null) return null;
  if (legacyRound === null) return outside.join("\n");
  if (pendingLines === null) return null;
  const answers = locateQuestionSlots(pendingLines.join("\n"), legacyRound);
  return answers === null ? null : outside.concat(answers).join("\n");
}

function containsPresentation(content) {
  return normalizeLineEndings(content).split("\n").some(isPresentationLine);
}

function uniqueIndex(content, value) {
  const index = content.indexOf(value);
  return index < 0 || content.indexOf(value, index + 1) >= 0 ? -1 : index;
}

function locateAnswerRound(content, { instance, number, questions }) {
  const opening = roundOpening(instance);
  const closing = roundClosing(instance);
  const start = uniqueIndex(content, opening);
  const close = uniqueIndex(content, closing);
  const end = close + closing.length;
  if (
    start < 0 ||
    close < start ||
    (start > 0 && content[start - 1] !== "\n") ||
    (end < content.length && content[end] !== "\n")
  )
    return null;
  const section = content.slice(start + opening.length, close);
  if (!section.startsWith("\n\n") || !section.endsWith("\n\n")) return null;
  const slots = locateQuestionSlots(section.slice(2, -2), {
    number,
    questions,
  });
  if (slots === null) return null;
  return {
    slots: Object.freeze(slots),
    start,
    openingEnd: start + opening.length,
    end,
    replace: (replacement) =>
      content.slice(0, start) + replacement + content.slice(end),
  };
}

function locateQuestionSlots(content, { number, questions }) {
  const header = `## Round ${number}`;
  let rest = content;
  if (!rest.startsWith(header)) return null;
  rest = rest.slice(header.length);
  const slots = [];
  for (const [index, question] of questions.entries()) {
    const prefix = questionPrefix(question, index);
    if (!rest.startsWith(prefix)) return null;
    rest = rest.slice(prefix.length);
    let slot;
    if (index === questions.length - 1) {
      slot = rest;
    } else {
      const next = uniqueIndex(
        rest,
        questionPrefix(questions[index + 1], index + 1),
      );
      if (next < 0) return null;
      slot = rest.slice(0, next);
      rest = rest.slice(next);
    }
    slots.push(slot === ANSWER_MARKER ? null : slot);
  }
  // A rendered question round relocated into a slot is not operator text,
  // whichever questions it carries.
  if (slots.some((slot) => slot !== null && containsPresentation(slot)))
    return null;
  return slots;
}

function normalizeAnswers(value) {
  if (!Array.isArray(value) || value.length > MAX_QUESTIONS) {
    throw new ClarificationError("answers must be a bounded array.", {
      code: "ERR_INVALID_CLARIFICATION_ANSWERS",
    });
  }
  return value.map((answer, index) => {
    if (
      typeof answer !== "string" ||
      answer.trim().length === 0 ||
      answer.length > MAX_ANSWER_LENGTH ||
      /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(answer.replace(/[\n\r\t]/gu, ""))
    ) {
      throw new ClarificationError(
        `answers[${index}] must be non-empty plain text.`,
        { code: "ERR_INVALID_CLARIFICATION_ANSWERS" },
      );
    }
    return answer;
  });
}

function replaceLastMarkers(source, marker, sectionPattern, replacements) {
  const matches = [...source.matchAll(sectionPattern)].slice(
    -replacements.length,
  );
  if (matches.length !== replacements.length) {
    throw new ClarificationError("Clarification answer marker is missing.", {
      code: "ERR_INVALID_CLARIFICATION_ANSWERS",
    });
  }
  const positions = matches.map(
    (match) => match.index + match[0].lastIndexOf(marker),
  );

  let content = source;
  for (let index = replacements.length - 1; index >= 0; index -= 1) {
    const position = positions[index];
    content =
      content.slice(0, position) +
      replacements[index] +
      content.slice(position + marker.length);
  }
  return content;
}

function answeredContent(source, action, answers, answerRound = null) {
  if (action === "proactive-clarification") {
    if (answers.length !== 0) {
      throw new ClarificationError(
        "Proactive clarification accepts an empty answer set.",
        { code: "ERR_INVALID_CLARIFICATION_ANSWERS" },
      );
    }
    return source;
  }
  if (action === "product-decision") {
    if (answers.length !== 1) {
      throw new ClarificationError(
        "A product decision requires exactly one answer.",
        { code: "ERR_INVALID_CLARIFICATION_ANSWERS" },
      );
    }
    return replaceLastMarkers(
      source,
      "<!-- Write the decision here. -->",
      /^### Decision\n\n<!-- Write the decision here\. -->$/gmu,
      answers,
    );
  }
  if (action === "clarification-answers" && answerRound !== null) {
    const located = locateAnswerRound(source, answerRound);
    if (
      located === null ||
      located.slots.some((slot) => slot !== null) ||
      answers.length !== answerRound.questions.length
    ) {
      throw new ClarificationError("Clarification answer slots changed.", {
        code: "ERR_INVALID_CLARIFICATION_ANSWERS",
      });
    }
    return located.replace(
      formatQuestionRound(
        answerRound.number,
        answerRound.questions,
        answerRound.instance,
        answers,
      ),
    );
  }
  if (action === "clarification-answers" && answers.length > 0) {
    return replaceLastMarkers(
      source,
      "<!-- Write the answer here. -->",
      /^### A[1-9][0-9]*\n\n<!-- Write the answer here\. -->$/gmu,
      answers,
    );
  }
  throw new ClarificationError("Clarification answer action is invalid.", {
    code: "ERR_INVALID_CLARIFICATION_ANSWERS",
  });
}

function contentHash(content) {
  return createHash("sha256").update(content).digest("hex");
}

// Only an empty or untouched template proves that no prior selector existed.
const PRISTINE_HASHES = Object.freeze([
  contentHash(""),
  contentHash(CLARIFICATION_TEMPLATE),
]);

const UTF8_BYTE_ORDER_MARK = "\uFEFF";

function appendSection(source, section) {
  const separator =
    source.length === 0 || source.endsWith("\n\n")
      ? ""
      : source.endsWith("\n")
        ? "\n"
        : "\n\n";
  return `${source}${separator}${section}\n`;
}

function assertPublishedSection(content, section, expectedHash) {
  const suffix = `${section}\n`;
  if (content.endsWith(suffix)) {
    const prefix = content.slice(0, -suffix.length);
    for (const separator of ["", "\n", "\n\n"]) {
      if (!prefix.endsWith(separator)) continue;
      const prior = prefix.slice(0, prefix.length - separator.length);
      if (
        appendSection(prior, section) === content &&
        (contentHash(prior) === expectedHash ||
          // The legacy decoder stripped one initial mark before appending.
          contentHash(UTF8_BYTE_ORDER_MARK + prior) === expectedHash)
      )
        return;
    }
  }
  throw new ClarificationError("Pending transcript append content changed.");
}

function formatQuestionRound(round, questions, instance, answers = []) {
  const sections = [`## Round ${round}`];
  questions.forEach((question, index) => {
    const number = index + 1;
    sections.push(
      `### Q${number}`,
      question.question,
      `Why it matters: ${question.whyItMatters}`,
      `### A${number}`,
      answers[index] ?? ANSWER_MARKER,
    );
  });
  if (instance !== undefined) {
    sections.unshift(roundOpening(instance));
    sections.push(roundClosing(instance));
  }
  return sections.join("\n\n");
}

function formatProductDecision(number, decision) {
  const sections = [
    `## Product Decision ${number}`,
    "### Question",
    decision.question,
  ];
  if (decision.options.length > 0) {
    sections.push(
      "### Options",
      decision.options
        .map((option, index) => `${index + 1}. ${option}`)
        .join("\n"),
    );
  }
  sections.push(
    "### Why Blocked",
    decision.whyBlocked,
    "### Evidence",
    decision.evidence.map((item) => `- ${item}`).join("\n"),
    "### Decision",
    "<!-- Write the decision here. -->",
  );
  return sections.join("\n\n");
}

function assertExpectedHash(snapshot, expectedHash) {
  assertHash(expectedHash);
  if (snapshot.hash !== expectedHash) {
    throw new ClarificationError(
      "Clarification transcript changed outside an authorized edit window.",
      { code: "ERR_CLARIFICATIONS_CHANGED" },
    );
  }
}

// Answer bytes keep a leading byte-order mark outside the answered text, so a
// no-op response hashes exactly as the unchanged file.
async function answerSnapshot(normalized, read = (operation) => operation()) {
  const { hasByteOrderMark, ...snapshot } = await read(async () =>
    readTranscript(
      await resolveTranscriptPath({
        artifactRoot: normalized.artifactRoot,
        transcriptPath: normalized.transcriptPath,
      }),
      { includeByteOrderMark: true },
    ),
  );
  if (
    snapshot.artifactRoot !== normalized.artifactRoot ||
    snapshot.transcriptPath !== normalized.transcriptPath
  ) {
    throw new ClarificationError(
      "Edit authorization path changed unexpectedly.",
      { code: "ERR_UNSAFE_CLARIFICATION_PATH" },
    );
  }
  return { snapshot, mark: hasByteOrderMark ? UTF8_BYTE_ORDER_MARK : "" };
}

function matchesUnmarkedHash(snapshot, mark, hash) {
  return mark !== "" && contentHash(snapshot.content) === hash;
}

function normalizeAuthorization(value) {
  if (!isRecord(value)) {
    throw new ClarificationError("Edit authorization must be an object.", {
      code: "ERR_INVALID_EDIT_AUTHORIZATION",
    });
  }
  const unknownField = Object.keys(value).find(
    (field) => !AUTHORIZATION_FIELDS.has(field),
  );
  if (unknownField !== undefined) {
    throw new ClarificationError(
      `Edit authorization field is not supported: ${unknownField}.`,
      { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
    );
  }
  if (value.schemaVersion !== EDIT_AUTHORIZATION_SCHEMA_VERSION) {
    throw new ClarificationError("Edit authorization version is unsupported.", {
      code: "ERR_INVALID_EDIT_AUTHORIZATION",
    });
  }
  if (
    typeof value.artifactRoot !== "string" ||
    typeof value.transcriptPath !== "string" ||
    !isAbsolute(value.artifactRoot) ||
    !isAbsolute(value.transcriptPath)
  ) {
    throw new ClarificationError("Edit authorization paths must be absolute.", {
      code: "ERR_INVALID_EDIT_AUTHORIZATION",
    });
  }
  return Object.freeze({
    schemaVersion: EDIT_AUTHORIZATION_SCHEMA_VERSION,
    id: assertNonEmptyString(value.id, "authorization.id"),
    artifactRoot: value.artifactRoot,
    transcriptPath: value.transcriptPath,
    suspendedState: assertNonEmptyString(
      value.suspendedState,
      "authorization.suspendedState",
    ),
    action: assertNonEmptyString(value.action, "authorization.action"),
    preEditorHash: assertHash(
      value.preEditorHash,
      "authorization.preEditorHash",
    ),
  });
}

function sameAuthorization(left, right) {
  return [...AUTHORIZATION_FIELDS].every(
    (field) => left[field] === right[field],
  );
}

export function createClarificationService(options = {}) {
  assertOptions(options, "Clarification service options");
  const {
    env = process.env,
    interactive = process.stdin.isTTY === true && process.stdout.isTTY === true,
    launchEditor = defaultLaunchEditor,
    authorizationIdFactory = randomUUID,
  } = options;
  if (
    !isEnvironment(env) ||
    typeof interactive !== "boolean" ||
    typeof launchEditor !== "function" ||
    typeof authorizationIdFactory !== "function"
  ) {
    throw new ClarificationError("Clarification service options are invalid.", {
      code: "ERR_INVALID_CLARIFICATION_OPTIONS",
    });
  }

  const authorizationRecords = new Map();

  async function inspectTranscript(options) {
    return readTranscript(await resolveTranscriptPath(options));
  }

  async function ensureTranscript(options) {
    const location = await resolveTranscriptPath(options, {
      createParents: true,
    });
    let created = false;
    let snapshot;
    try {
      snapshot = await readTranscript(location);
    } catch (cause) {
      if (cause?.code !== "ERR_CLARIFICATION_NOT_FOUND") {
        throw cause;
      }
      created = await createTranscriptFile(location);
      snapshot = await inspectTranscript(location);
    }
    return Object.freeze({ ...snapshot, created });
  }

  async function appendTranscriptSection(options, section) {
    const {
      artifactRoot,
      transcriptPath,
      expectedHash,
      resultHash,
      persistAppend,
    } = options;
    assertHash(expectedHash);
    const { hasByteOrderMark, ...snapshot } = await readTranscript(
      await resolveTranscriptPath({ artifactRoot, transcriptPath }),
      { includeByteOrderMark: true },
    );
    const prior = hasByteOrderMark
      ? UTF8_BYTE_ORDER_MARK + snapshot.content
      : snapshot.content;
    if (resultHash !== undefined) {
      assertHash(resultHash, "resultHash");
      if (snapshot.hash === resultHash) {
        assertPublishedSection(prior, section, expectedHash);
        return Object.freeze(snapshot);
      }
    }
    assertExpectedHash(snapshot, expectedHash);
    let content = appendSection(prior, section);
    let hash = contentHash(content);
    if (resultHash !== undefined && resultHash !== hash && hasByteOrderMark) {
      // A legacy append may already have journaled the bytes without the mark.
      content = appendSection(snapshot.content, section);
      hash = contentHash(content);
    }
    if (resultHash !== undefined && resultHash !== hash)
      throw new ClarificationError(
        "Pending transcript append content changed.",
      );
    // A verified prior plus a journaled hash of these exact bytes proves that
    // an oversized result never passed the replacement guard.
    if (Buffer.byteLength(content) > MAX_TRANSCRIPT_BYTES)
      throw new ClarificationError(
        `Clarification transcript cannot exceed ${MAX_TRANSCRIPT_BYTES} bytes after this append.`,
        { constraint: "append_capacity" },
      );
    // A caller that needs crash recovery journals the exact resulting bytes'
    // hash before replacement, then supplies it on replay.
    await persistAppend?.({ expectedHash, hash });
    await replaceTranscript(snapshot, content);
    const published = await inspectTranscript(snapshot);
    assertExpectedHash(published, hash);
    return published;
  }

  async function appendQuestionRound(options) {
    assertOptions(options, "Question-round options");
    const { round, questions, instance } = options;
    assertPositiveInteger(round, "round");
    const normalizedQuestions = normalizeQuestions(questions);
    if (
      instance !== undefined &&
      (typeof instance !== "string" || !ROUND_INSTANCE_PATTERN.test(instance))
    )
      throw new ClarificationError("Question-round instance is invalid.");
    return appendTranscriptSection(
      options,
      formatQuestionRound(round, normalizedQuestions, instance),
    );
  }

  async function appendProductDecision(input) {
    assertOptions(input, "Product-decision options");
    const { number, question, options = [], whyBlocked, evidence } = input;
    assertPositiveInteger(number, "number");
    const decision = Object.freeze({
      question: normalizeStructuredText(question, "question"),
      options: normalizeTextList(options, "options", {
        maximum: MAX_OPTIONS,
        optional: true,
      }),
      whyBlocked: normalizeStructuredText(whyBlocked, "whyBlocked"),
      evidence: normalizeTextList(evidence, "evidence", {
        maximum: MAX_EVIDENCE_ITEMS,
      }),
    });
    return appendTranscriptSection(
      input,
      formatProductDecision(number, decision),
    );
  }

  async function freezeTranscript(options) {
    assertOptions(options, "Freeze options");
    const { artifactRoot, transcriptPath, expectedHash } = options;
    const snapshot = await inspectTranscript({ artifactRoot, transcriptPath });
    assertExpectedHash(snapshot, expectedHash);
    return Object.freeze({
      artifactRoot: snapshot.artifactRoot,
      transcriptPath: snapshot.transcriptPath,
      hash: snapshot.hash,
    });
  }

  async function previewEditAnswers(authorization, answers, options = {}) {
    assertOptions(options, "Answer-preview options");
    const normalized = normalizeAuthorization(authorization);
    const normalizedAnswers = normalizeAnswers(answers);
    const answerRound = normalizeAnswerRound(options.answerRound);
    const { snapshot, mark } = await answerSnapshot(normalized);
    assertExpectedHash(snapshot, normalized.preEditorHash);
    const content = answeredContent(
      snapshot.content,
      normalized.action,
      normalizedAnswers,
      answerRound,
    );
    return Object.freeze({ hash: contentHash(mark + content) });
  }

  async function matchesLegacyNoopResponse(
    authorization,
    legacyHash,
    receiptHash,
  ) {
    const normalized = normalizeAuthorization(authorization);
    if (
      normalized.action !== "proactive-clarification" ||
      normalized.preEditorHash !== receiptHash
    )
      return false;
    const { snapshot, mark } = await answerSnapshot(normalized);
    return (
      snapshot.hash === receiptHash &&
      matchesUnmarkedHash(snapshot, mark, legacyHash)
    );
  }

  async function writeEditAnswers(authorization, answers, options = {}) {
    assertOptions(options, "Answer-write options");
    const { inspectRead = (operation) => operation() } = options;
    if (typeof inspectRead !== "function")
      throw new ClarificationError(
        "Answer-read inspection must be a function.",
      );
    const normalized = normalizeAuthorization(authorization);
    const normalizedAnswers = normalizeAnswers(answers);
    const answerRound = normalizeAnswerRound(options.answerRound);
    const expectedHash = assertHash(options.expectedHash);
    const { snapshot, mark } = await answerSnapshot(normalized, inspectRead);
    if (snapshot.hash === normalized.preEditorHash) {
      const answered = answeredContent(
        snapshot.content,
        normalized.action,
        normalizedAnswers,
        answerRound,
      );
      // A legacy journaled hash names the decoded text without the mark. For
      // a changed answer it names those exact bytes; for a no-op it names the
      // unchanged transcript, which is never rewritten.
      const noop = answered === snapshot.content;
      if (noop && matchesUnmarkedHash(snapshot, mark, expectedHash))
        return Object.freeze(snapshot);
      const content = (
        noop ? [mark + answered] : [mark + answered, answered]
      ).find((candidate) => contentHash(candidate) === expectedHash);
      if (content === undefined) {
        throw new ClarificationError("Clarification answer hash is invalid.", {
          code: "ERR_INVALID_CLARIFICATION_HASH",
        });
      }
      if (content !== mark + snapshot.content) {
        await replaceTranscript(snapshot, content, { inspectRead });
      }
      // Only the exact journaled response bytes may become a receipt.
      const published = await inspectTranscript(snapshot);
      assertExpectedHash(published, expectedHash);
      return published;
    }
    if (snapshot.hash === expectedHash) {
      return snapshot;
    }
    throw new ClarificationError(
      "Clarification transcript changed outside an authorized edit window.",
      { code: "ERR_CLARIFICATIONS_CHANGED" },
    );
  }

  async function prepareEdit(options) {
    assertOptions(options, "Edit options");
    const {
      artifactRoot,
      transcriptPath,
      expectedHash,
      suspendedState,
      action,
      persistPendingEdit,
    } = options;
    if (typeof persistPendingEdit !== "function") {
      throw new ClarificationError(
        "persistPendingEdit must persist the pending edit before authorization.",
        { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
      );
    }
    const answerRound = normalizeAnswerRound(options.answerRound);
    const snapshot = await inspectTranscript({ artifactRoot, transcriptPath });
    assertExpectedHash(snapshot, expectedHash);
    // Fresh slots exist only when the accepted transcript holds the exact
    // unanswered presentation; its surroundings become outside evidence.
    const located =
      answerRound === null
        ? null
        : locateAnswerRound(snapshot.content, answerRound);
    if (
      answerRound !== null &&
      (located === null || located.slots.some((slot) => slot !== null))
    )
      throw new ClarificationError(
        "Clarification answer round does not match the transcript.",
        { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
      );
    const authorization = normalizeAuthorization({
      schemaVersion: EDIT_AUTHORIZATION_SCHEMA_VERSION,
      id: authorizationIdFactory(),
      artifactRoot: snapshot.artifactRoot,
      transcriptPath: snapshot.transcriptPath,
      suspendedState,
      action,
      preEditorHash: snapshot.hash,
    });
    if (authorizationRecords.has(authorization.id)) {
      throw new ClarificationError("Edit authorization ID is not unique.", {
        code: "ERR_INVALID_EDIT_AUTHORIZATION",
      });
    }
    const record = { authorization, status: "persisting" };
    authorizationRecords.set(authorization.id, record);
    try {
      const end = contextEnd(snapshot.content);
      const content = snapshot.content.slice(0, end);
      await persistPendingEdit(
        authorization,
        Object.freeze({
          content,
          outsideRound: answerRound === null ? null : content,
          contextAnchor: contextAnchor(snapshot.content, end, located),
        }),
      );
      record.status = "ready";
    } catch (cause) {
      authorizationRecords.delete(authorization.id);
      throw cause;
    }
    return authorization;
  }

  async function acceptEdit(authorization, options = {}) {
    assertOptions(options, "Edit-consumption options");
    const { consumePendingEdit, expectedHash } = options;
    const normalized = normalizeAuthorization(authorization);
    if (typeof consumePendingEdit !== "function") {
      throw new ClarificationError(
        "consumePendingEdit must atomically consume the pending edit.",
        { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
      );
    }
    if (expectedHash !== undefined) assertHash(expectedHash);
    let record = authorizationRecords.get(normalized.id);
    if (
      record !== undefined &&
      !sameAuthorization(record.authorization, normalized)
    ) {
      throw new ClarificationError("Edit authorization does not match.", {
        code: "ERR_INVALID_EDIT_AUTHORIZATION",
      });
    }
    if (record?.status === "consumed") {
      throw new ClarificationError("Edit authorization was already consumed.", {
        code: "ERR_EDIT_AUTHORIZATION_CONSUMED",
      });
    }
    if (["persisting", "editing", "consuming"].includes(record?.status)) {
      throw new ClarificationError("Edit authorization is already in use.", {
        code: "ERR_EDIT_AUTHORIZATION_IN_USE",
      });
    }

    const previousStatus = record?.status;
    if (record === undefined) {
      record = { authorization: normalized, status: "consuming" };
      authorizationRecords.set(normalized.id, record);
    } else {
      record.status = "consuming";
    }
    try {
      const snapshot = await inspectTranscript({
        artifactRoot: normalized.artifactRoot,
        transcriptPath: normalized.transcriptPath,
      });
      if (
        snapshot.artifactRoot !== normalized.artifactRoot ||
        snapshot.transcriptPath !== normalized.transcriptPath
      ) {
        throw new ClarificationError(
          "Edit authorization path changed unexpectedly.",
          { code: "ERR_UNSAFE_CLARIFICATION_PATH" },
        );
      }
      // A submitted response binds the close to its recorded transcript.
      if (expectedHash !== undefined)
        assertExpectedHash(snapshot, expectedHash);
      const result = Object.freeze({
        authorizationId: normalized.id,
        suspendedState: normalized.suspendedState,
        action: normalized.action,
        transcriptPath: normalized.transcriptPath,
        preEditorHash: normalized.preEditorHash,
        hash: snapshot.hash,
        changed: snapshot.hash !== normalized.preEditorHash,
      });
      await consumePendingEdit(result);
      record.status = "consumed";
      return result;
    } catch (cause) {
      if (previousStatus === undefined) {
        authorizationRecords.delete(normalized.id);
      } else {
        record.status = previousStatus;
      }
      throw cause;
    }
  }

  // Read-only close evidence for the exact accepted bytes. Bound slots and
  // outside content are null unless the unique presentation remains intact.
  async function readEditAnswers(authorization, options = {}) {
    assertOptions(options, "Answer-read options");
    const normalized = normalizeAuthorization(authorization);
    const expectedHash = assertHash(options.expectedHash);
    const answerRound = normalizeAnswerRound(options.answerRound, {
      allowLegacy: true,
    });
    const boundRound = answerRound?.instance !== undefined;
    const snapshot = await inspectTranscript({
      artifactRoot: normalized.artifactRoot,
      transcriptPath: normalized.transcriptPath,
    });
    if (
      snapshot.artifactRoot !== normalized.artifactRoot ||
      snapshot.transcriptPath !== normalized.transcriptPath
    ) {
      throw new ClarificationError(
        "Edit authorization path changed unexpectedly.",
        { code: "ERR_UNSAFE_CLARIFICATION_PATH" },
      );
    }
    assertExpectedHash(snapshot, expectedHash);
    const pristine = PRISTINE_HASHES.includes(normalized.preEditorHash);
    const located = boundRound
      ? locateAnswerRound(snapshot.content, answerRound)
      : null;
    const source = snapshot.content;
    const end = contextEnd(source);
    let anchor = options.contextAnchor ?? null;
    if (anchor === null && snapshot.hash === normalized.preEditorHash)
      anchor = contextAnchor(source, end, located);
    if (anchor === null && pristine)
      anchor = { length: 0, hash: contentHash("") };
    const historyEnd = end + (anchor?.length ?? 0);
    const verified =
      anchor !== null &&
      historyEnd <= source.length &&
      (located === null || historyEnd === located.openingEnd) &&
      contentHash(source.slice(end, historyEnd)) === anchor.hash;
    const content = verified ? source.slice(0, end) : null;
    const remainder = verified
      ? source.slice(located?.end ?? historyEnd)
      : located === null
        ? source
        : source.slice(0, located.start) + source.slice(located.end);
    const legacyRound =
      !boundRound &&
      normalized.action === "clarification-answers" &&
      snapshot.hash !== normalized.preEditorHash
        ? answerRound
        : null;
    const missingBoundRound = boundRound && located === null;
    const unverified = missingBoundRound
      ? null
      : unverifiedEditText(remainder, legacyRound);
    // Neither a missing bound layout nor an ambiguous legacy round supplies
    // selector evidence. Init reopens the saved questions before planning.
    const ambiguous =
      missingBoundRound || (legacyRound !== null && unverified === null);
    return Object.freeze({
      content: ambiguous ? null : content,
      hash: snapshot.hash,
      slots: located?.slots ?? null,
      outside: located === null ? null : content,
      unverified: ambiguous ? null : (unverified ?? remainder),
      pristine,
    });
  }

  async function openEditor(authorization, options = {}) {
    assertOptions(options, "Editor options");
    const { consumePendingEdit } = options;
    const normalized = normalizeAuthorization(authorization);
    const record = authorizationRecords.get(normalized.id);
    if (
      record === undefined ||
      !sameAuthorization(record.authorization, normalized)
    ) {
      throw new ClarificationError(
        "Edit authorization was not persisted by this service.",
        { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
      );
    }
    if (record.status === "closed") {
      throw new ClarificationError(
        "The authorized editor window was already closed.",
        { code: "ERR_EDIT_AUTHORIZATION_CLOSED" },
      );
    }
    if (["persisting", "editing", "consuming"].includes(record.status)) {
      throw new ClarificationError("Edit authorization is already in use.", {
        code: "ERR_EDIT_AUTHORIZATION_IN_USE",
      });
    }
    if (record.status === "consumed") {
      throw new ClarificationError("Edit authorization was already consumed.", {
        code: "ERR_EDIT_AUTHORIZATION_CONSUMED",
      });
    }
    if (!interactive) {
      return Object.freeze({
        status: "WAITING_FOR_USER",
        reason: "non-interactive",
        authorization: normalized,
      });
    }

    const candidates = editorCandidates(env);
    if (candidates.length === 0) {
      return Object.freeze({
        status: "WAITING_FOR_USER",
        reason: "editor-unavailable",
        authorization: normalized,
      });
    }
    if (typeof consumePendingEdit !== "function") {
      throw new ClarificationError(
        "consumePendingEdit must atomically consume the pending edit.",
        { code: "ERR_INVALID_EDIT_AUTHORIZATION" },
      );
    }

    record.status = "editing";
    try {
      const outcome = await openConfiguredEditor(normalized.transcriptPath, {
        env,
        launchEditor,
      });
      if (outcome !== null) {
        record.status = "closed";
        const result = await acceptEdit(normalized, { consumePendingEdit });
        return Object.freeze({ status: "COMPLETED", result });
      }
    } catch (cause) {
      if (cause instanceof EditorError) {
        throw new ClarificationError(cause.message, {
          cause,
          code: cause.code,
        });
      }
      throw cause;
    } finally {
      if (record.status === "editing") {
        record.status = "ready";
      }
    }

    return Object.freeze({
      status: "WAITING_FOR_USER",
      reason: "editor-unavailable",
      authorization: normalized,
    });
  }

  return Object.freeze({
    acceptEdit,
    appendProductDecision,
    appendQuestionRound,
    ensureTranscript,
    freezeTranscript,
    inspectTranscript,
    matchesLegacyNoopResponse,
    openEditor,
    prepareEdit,
    previewEditAnswers,
    readEditAnswers,
    writeEditAnswers,
  });
}
