import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import test from "node:test";

import { createOwnershipDiagnostic } from "../../src/platform/ownership-diagnostic.js";
import { TERMINATION_CODE } from "../../src/platform/windows/job-host.js";
import {
  guardInputClose,
  runInstalledShim,
} from "../support/windows/installed-job.js";

const admissionDiagnostic =
  "Runtime verification failed (ERR_RUNTIME_ADMISSION): Runtime admission or retirement state could not be verified; the specific cause is unavailable.";

function installedShim(close) {
  const retained = [];
  const primaryExit = Promise.withResolvers();
  const streams = {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
  };
  const controller = new AbortController();
  return {
    retained,
    streams,
    primaryExit,
    controller,
    run(interact) {
      return runInstalledShim(
        {
          paths: { prefix: "fixture" },
          retain: (reason) => retained.push(reason),
        },
        { node: "node.exe", env: {} },
        "pipelines",
        controller.signal,
        interact,
        {
          cmd: "cmd.exe",
          launch: async () => ({ streams, close, exited: primaryExit.promise }),
        },
      );
    },
  };
}

function failureEvidence(error) {
  const prefix = "Installed pipelines witness failed: ";
  assert.ok(error.message.startsWith(prefix), error.message);
  return JSON.parse(error.message.slice(prefix.length));
}

function retiredJob(resume, { exitedBeforeStop = false } = {}) {
  return {
    resume,
    terminationCode: TERMINATION_CODE,
    activeProcesses: 0,
    totalProcesses: 1,
    truncated: false,
    capped: false,
    unverified: 0,
    members: [
      {
        id: 0,
        pid: 1,
        image: "private process image",
        imageOmitted: false,
        exitCode: exitedBeforeStop ? 0 : TERMINATION_CODE,
        exitedBeforeStop,
      },
    ],
  };
}

test("installed CLI evidence survives an independent Job retirement failure", async () => {
  const retirementError = {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    stage: "stop",
    reason: "unsignaled-member",
    resume: "resumed",
  };
  const witness = installedShim(async () => {
    throw Object.assign(new Error("private retirement details"), {
      ...retirementError,
      ownershipDiagnostic: createOwnershipDiagnostic(
        "parent-missing-descendant-proof",
      ),
    });
  });
  const stderr = `private stderr\n${admissionDiagnostic}\r\n`;
  await assert.rejects(
    witness.run(async ({ streams, exited }) => {
      streams.stdout.end();
      streams.stderr.end(stderr);
      witness.primaryExit.resolve();
      await exited;
    }),
    (error) => {
      assert.deepEqual(failureEvidence(error), {
        startupOutcome: "completed",
        interactionFailure: null,
        failureStage: "unknown",
        admission: "unverified",
        primaryExitObserved: true,
        stdoutEof: true,
        stderr: {
          eof: true,
          capturedBytes: Buffer.byteLength(stderr),
          truncated: false,
          runtimeDiagnostic: admissionDiagnostic,
        },
        retirement: null,
        startupJobError: null,
        retirementError: {
          ...retirementError,
          site: "parent-missing-descendant-proof",
          nativeStatus: null,
        },
      });
      assert.doesNotMatch(error.message, /private/u);
      assert.equal(error.cause, undefined);
      return true;
    },
  );
  assert.equal(witness.retained.length, 1);
  assert.ok(Object.values(witness.streams).every((stream) => stream.destroyed));
});

test("installed CLI abort retains partial stderr without inferring admission or EOF", async () => {
  const witness = installedShim(async () => {
    throw new Error("private retirement details");
  });
  await assert.rejects(
    witness.run(({ streams }) => {
      streams.stderr.write(admissionDiagnostic);
      const error = new Error("private abort details");
      witness.controller.abort(error);
      throw error;
    }),
    (error) => {
      const evidence = failureEvidence(error);
      assert.equal(evidence.startupOutcome, "aborted");
      assert.equal(evidence.failureStage, "unknown");
      assert.equal(evidence.admission, "unverified");
      assert.equal(evidence.primaryExitObserved, false);
      assert.equal(evidence.stdoutEof, false);
      assert.deepEqual(evidence.stderr, {
        eof: false,
        capturedBytes: Buffer.byteLength(admissionDiagnostic),
        truncated: false,
        runtimeDiagnostic: null,
      });
      assert.doesNotMatch(error.message, /private/u);
      return true;
    },
  );
  assert.equal(witness.retained.length, 1);
});

test("installed Job release failure preserves its validated retirement", async () => {
  const witness = installedShim(async () => {
    throw Object.assign(new Error("private release details"), {
      code: "ERR_WINDOWS_JOB_SETUP",
      stage: "release",
      error: 5,
      ownershipDiagnostic: createOwnershipDiagnostic("launcher-setup"),
      retirement: retiredJob("uncertain"),
    });
  });
  await assert.rejects(
    witness.run(() => {
      throw new Error("private interaction details");
    }),
    (error) => {
      const evidence = failureEvidence(error);
      assert.deepEqual(evidence.startupJobError, {
        code: "ERR_WINDOWS_JOB_SETUP",
        stage: "release",
        nativeStatus: 5,
        site: "launcher-setup",
        reason: null,
        resume: null,
      });
      assert.deepEqual(evidence.retirement, {
        resume: "uncertain",
        activeProcesses: 0,
        totalProcesses: 1,
        retainedMembers: 1,
        truncated: false,
        capped: false,
        unverified: 0,
      });
      assert.equal(evidence.retirementError, null);
      assert.equal(evidence.interactionFailure, null);
      assert.equal(evidence.failureStage, "unknown");
      assert.equal(evidence.admission, "unverified");
      assert.doesNotMatch(error.message, /private/u);
      return true;
    },
  );
  assert.deepEqual(witness.retained, [
    "Installed Job failed before startup qualification completed.",
  ]);
});

test("installed witness preserves premature MCP retirement after proven Job close", async () => {
  const witness = installedShim(async () =>
    retiredJob("resumed", { exitedBeforeStop: true }),
  );
  await assert.rejects(
    witness.run(async ({ streams }) => {
      const closeInput = guardInputClose(streams, witness.primaryExit.promise);
      witness.primaryExit.resolve();
      await witness.primaryExit.promise;
      await closeInput();
    }),
    (error) => {
      const evidence = failureEvidence(error);
      assert.equal(evidence.startupOutcome, "interaction-failed");
      assert.equal(evidence.interactionFailure, "mcpRetiredBeforeStdinClose");
      assert.equal(evidence.primaryExitObserved, true);
      assert.equal(evidence.retirement.resume, "resumed");
      assert.equal(evidence.retirementError, null);
      return true;
    },
  );
});

test("installed witness distinguishes MCP timeouts after proven Job close", async () => {
  for (const [message, identifier] of [
    ["MCP initialization timed out.", "mcpInitializationTimedOut"],
    ["MCP discovery timed out.", "mcpDiscoveryTimedOut"],
    ["Installed MCP did not retire at EOF.", "mcpRetirementAtEofTimedOut"],
  ]) {
    const witness = installedShim(async () => retiredJob("resumed"));
    await assert.rejects(
      witness.run(() => {
        throw new Error(message);
      }),
      (error) => {
        const evidence = failureEvidence(error);
        assert.equal(evidence.interactionFailure, identifier);
        assert.equal(evidence.retirement.resume, "resumed");
        assert.equal(evidence.retirementError, null);
        assert.ok(!error.message.includes(message));
        return true;
      },
    );
  }
});
