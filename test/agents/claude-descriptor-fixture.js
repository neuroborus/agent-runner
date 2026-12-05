import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";

// Linux sets this process flag irrevocably before an exiting process closes
// its descriptors, and keeps it while the process remains a zombie.
const PROCESS_EXITING = 0x4;

// Reads a process's start time and whether it is exiting, or nothing once it
// has been reaped.
function processStatus(pid) {
  let stat;
  try {
    stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  } catch (cause) {
    if (cause?.code === "ENOENT" || cause?.code === "ESRCH") return undefined;
    throw cause;
  }
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return {
    exiting: (Number(fields[6]) & PROCESS_EXITING) !== 0,
    start: fields[19],
  };
}

export async function sandboxDeadline(promise, description) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error(description)), 10_000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function retireSandboxProcesses(owned) {
  // Kill every verified owner before awaiting shared stderr: a leaked socket
  // must not prevent retirement of another process that still holds it.
  for (const { pid, start } of owned) {
    if (start !== undefined && processStatus(pid)?.start === start) {
      try {
        process.kill(pid, "SIGKILL");
      } catch (cause) {
        if (cause?.code !== "ESRCH") throw cause;
      }
    }
  }
  for (const owner of owned) {
    await sandboxDeadline(owner.errorEnd, "Sandbox stderr did not close.");
    const current = processStatus(owner.pid);
    assert.ok(
      current === undefined ||
        (owner.start !== undefined && current.start !== owner.start) ||
        current.exiting,
    );
    owned.delete(owner);
  }
}

// Runs in a separate authenticated producer, so the supervising test's live
// control channel cannot acquire producer provenance by sharing its ancestry.
function sandboxProducer(path, argumentsList, { info, extra, hold, relay }) {
  const child = spawn(path, argumentsList, {
    env: process.env,
    stdio: [
      "ignore",
      "ignore",
      2,
      "ignore",
      "ignore",
      relay ? 5 : "pipe",
      relay ? 3 : (info ?? "pipe"),
      ...extra,
    ],
  });
  process.send({
    type: "launcher",
    pid: child.pid,
    start: processStatus(child.pid)?.start,
  });
  const streamEnd = (stream) =>
    stream === null
      ? Promise.resolve()
      : new Promise((done) => {
          stream.once("end", done);
          stream.resume();
        });
  for (const stream of child.stdio.slice(7)) stream?.resume();
  let record = "";
  let childPid;
  child.stdio[6]?.on("data", (chunk) => {
    const known = childPid !== undefined;
    record += chunk;
    childPid = Number(/"child-pid":\s*(\d+)\D/u.exec(record)?.[1]);
    if (Number.isNaN(childPid)) childPid = undefined;
    else if (hold && !known) {
      // Registration precedes the kill; stderr is shared with bubblewrap and
      // the supervisor awaits its end after retiring this recorded identity.
      process.send(
        { type: "held", pid: childPid, start: processStatus(childPid)?.start },
        () => child.kill("SIGKILL"),
      );
    }
  });
  const exit = new Promise((done, reject) => {
    child.once("error", reject);
    child.once("exit", (status, signal) => done({ status, signal }));
  });
  Promise.all([
    streamEnd(child.stdio[5]).then(() => {
      if (childPid === undefined) return false;
      const current = processStatus(childPid);
      return current !== undefined && !current.exiting;
    }),
    streamEnd(child.stdio[6]),
    exit,
  ])
    .then(([bubblewrapOutlivedEnd, , result]) => {
      process.send(
        { type: "result", ...result, bubblewrapOutlivedEnd, childPid, record },
        () => process.disconnect(),
      );
    })
    .catch(() => process.exit(1));
}

export function sandboxProducerSource() {
  return `
      const { spawn } = require("node:child_process");
      const { readFileSync } = require("node:fs");
      const PROCESS_EXITING = ${PROCESS_EXITING};
      ${processStatus.toString()}
      (${sandboxProducer.toString()})(...JSON.parse(process.argv.at(-1)));
    `;
}

export async function runSandboxProducer(
  path,
  argumentsList,
  {
    env,
    info,
    extra = [],
    onHeld,
    relay = false,
    script,
    evalArgument,
    binary = process.execPath,
    owned,
  },
) {
  const processes = [];
  try {
    return await sandboxDeadline(
      new Promise((resolve, reject) => {
        const child = spawn(
          binary,
          [
            ...(script !== undefined
              ? [script]
              : evalArgument !== undefined
                ? [`--eval=${sandboxProducerSource()}`, evalArgument]
                : ["-e", sandboxProducerSource()]),
            JSON.stringify([
              path,
              argumentsList,
              {
                info: typeof info === "number" ? 7 : info,
                extra,
                hold: onHeld !== undefined,
                relay,
              },
            ]),
          ],
          {
            env,
            stdio: [
              "ignore",
              "ignore",
              "pipe",
              "ipc",
              "ignore",
              relay ? "pipe" : "ignore",
              "ignore",
              typeof info === "number" ? info : "ignore",
            ],
          },
        );
        child.once("error", reject);
        const errorEnd = new Promise((done) => {
          child.stderr.once("end", done);
          child.stderr.resume();
        });
        const track = (record) => {
          const owner = { ...record, errorEnd };
          processes.push(owner);
          owned.add(owner);
        };
        track({ pid: child.pid, start: processStatus(child.pid)?.start });
        child.stdio[5]?.resume();
        let result;
        let controlRecord = "";
        child.on("message", (message) => {
          if (message.type === "launcher") track(message);
          else if (message.type === "held") onHeld({ ...message, errorEnd });
          else if (message.type === "result") result = message;
          else controlRecord += JSON.stringify(message);
        });
        // Exit can precede the final IPC delivery. Await that channel's closure,
        // but not stderr: a deliberately held bubblewrap still owns stderr until
        // the supervisor receives this result and retires it.
        Promise.all([
          new Promise((done) =>
            child.once("exit", (status, signal) => done({ status, signal })),
          ),
          new Promise((done) => child.once("disconnect", done)),
        ]).then(([exit]) => {
          if (
            exit.status !== 0 ||
            exit.signal !== null ||
            result === undefined
          ) {
            reject(new Error("Sandbox producer did not retire normally."));
          } else {
            resolve({ ...result, record: result.record + controlRecord });
          }
        }, reject);
      }),
      "Sandbox producer did not complete before its deadline.",
    );
  } finally {
    for (const owner of processes) {
      const current = processStatus(owner.pid);
      if (
        current === undefined ||
        (owner.start !== undefined && current.start !== owner.start) ||
        current.exiting
      ) {
        owned.delete(owner);
      }
    }
  }
}
