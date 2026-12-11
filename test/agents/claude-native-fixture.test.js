import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { inspect } from "node:util";

import {
  NativeWitnessError,
  assertPublicRedacted,
  observeWitness,
  parseNativeRecords,
  toolText,
  witness,
} from "./claude-native-fixture.js";

const MARKER = "synthetic-marker";

// Harness failures name only their scenario and reason; no rendering of the
// error may echo the evidence that failed.
function assertRedacted(error, scenario, reason) {
  assert.ok(error instanceof NativeWitnessError);
  assert.equal(error.message, `${scenario}: ${reason}`);
  for (const property of ["actual", "expected", "cause"])
    assert.equal(Object.hasOwn(error, property), false, property);
  assert.equal(inspect(error).includes(MARKER), false);
  assert.equal(error.stack.includes(MARKER), false);
  return true;
}

test("a false witness fails with only its scenario and reason", () => {
  const payload = { value: MARKER };
  assert.throws(
    () => witness("synthetic-case", "synthetic-reason", payload.value === ""),
    (error) => assertRedacted(error, "synthetic-case", "synthetic-reason"),
  );
});

test("observed evidence producers fail redacted", async () => {
  // JSON decoding echoes short invalid input in its own error message.
  assert.throws(
    () =>
      observeWitness("synthetic-case", "tool-result-invalid", () =>
        toolText({ content: MARKER }),
      ),
    (error) => assertRedacted(error, "synthetic-case", "tool-result-invalid"),
  );
  // Filesystem errors echo the missing path.
  await assert.rejects(
    observeWitness("synthetic-case", "descriptor-capture-invalid", () =>
      readFile(join(tmpdir(), MARKER, "capture.jsonl"), "utf8"),
    ),
    (error) =>
      assertRedacted(error, "synthetic-case", "descriptor-capture-invalid"),
  );
  // Inspecting a returned thenable stays inside the redaction boundary.
  assert.throws(
    () =>
      observeWitness("synthetic-case", "synthetic-reason", () => ({
        get then() {
          throw new Error(MARKER);
        },
      })),
    (error) => assertRedacted(error, "synthetic-case", "synthetic-reason"),
  );
});

test("an invalid native record line fails redacted", () => {
  // Undecodable JSON and decodable non-record values are both invalid.
  for (const line of [
    MARKER,
    `["${MARKER}"]`,
    `{"type":null,"text":"${MARKER}"}`,
  ])
    assert.throws(
      () =>
        parseNativeRecords(
          [Buffer.from(`{"type":"system"}\n${line}\n`)],
          "synthetic-case",
        ),
      (error) =>
        assertRedacted(error, "synthetic-case", "native-stream-invalid"),
    );
});

test("a quoted forbidden value in public diagnostics fails redacted", () => {
  const quoted = `say "${MARKER}"`;
  assert.throws(
    () => assertPublicRedacted("synthetic-case", { message: quoted }, [quoted]),
    (error) =>
      assertRedacted(error, "synthetic-case", "public-diagnostic-leak"),
  );
});
