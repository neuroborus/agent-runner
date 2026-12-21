import { spawn } from "node:child_process";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";

import {
  createClaudeReadGrant,
  serveClaudeReadTool,
} from "../../src/agents/claude/read-tool.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  scratchSourceSession,
  writeHostDiagnostic,
} from "./claude-windows-read-scratch.js";

// Windows stdout writes can block inside Node on either process.stdout or a
// socket opened on fd 1. Keep the synchronous write in a killable child inside
// Claude's Job. Acknowledge only completed writes, never IPC delivery.
function interruptibleOutput() {
  const child = spawn(
    process.execPath,
    [...process.execArgv, "--", "--output"],
    {
      serialization: "advanced",
      stdio: ["ignore", 1, "ignore", "ipc"],
    },
  );
  const retired = Promise.withResolvers();
  let acknowledge;
  const stream = new Writable({
    write(bytes, _encoding, done) {
      acknowledge = done;
      child.send(bytes, (error) => {
        if (error) stream.destroy(error);
      });
    },
    destroy(error, done) {
      child.kill();
      void retired.promise.then(() => {
        acknowledge?.(error ?? new Error("Output relay stopped."));
        acknowledge = undefined;
        done(error);
      });
    },
  });
  child.on("message", (message) => {
    if (message !== "written" || !acknowledge || stream.destroyed) return;
    const done = acknowledge;
    acknowledge = undefined;
    done();
  });
  child.on("error", (error) => stream.destroy(error));
  child.once("close", () => {
    retired.resolve();
    stream.destroy(new Error("Output relay closed."));
  });
  return stream;
}

async function serve(binding) {
  let stdout;
  let outputClosed;
  try {
    const grant = createClaudeReadGrant({
      root: join(binding.root, "source"),
      protectedPaths: [".git", ".claude", ".agents"],
      maxBytes: 65_536,
    });
    stdout = interruptibleOutput();
    outputClosed = new Promise((resolve) => stdout.once("close", resolve));
    const { closed } = serveClaudeReadTool({
      grant,
      readFile: createWorkspaceService({
        openInspectionSession: scratchSourceSession(binding),
      }).readFile,
      stdin: process.stdin,
      stdout,
    });
    await closed;
  } catch (error) {
    process.exitCode = 1;
    try {
      await writeHostDiagnostic(
        binding,
        JSON.stringify(
          error?.code === "ERR_CLAUDE_READ_TOOL_PROTOCOL"
            ? { code: error.code, class: error.class }
            : { code: "ERR_CLAUDE_READ_TOOL_HOST", class: "host-startup" },
        ),
      );
    } catch {
      // Keep local path and diagnostic write errors off protocol stdio.
    }
  } finally {
    stdout?.destroy();
    process.stdin.destroy();
    await outputClosed;
  }
}

// The fixture owns both invocation vectors. The output child has no grant.
if (process.argv[1] === "--output") {
  process.on("message", (bytes) => {
    try {
      writeFileSync(1, bytes);
      process.send("written");
    } catch {
      process.exit(1);
    }
  });
  await once(process, "disconnect");
} else {
  await serve(JSON.parse(process.argv[1]));
}
