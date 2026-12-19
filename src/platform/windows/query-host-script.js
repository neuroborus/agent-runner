import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { resolveWindowsPowerShell } from "./process-facts/index.js";

const executeFile = promisify(execFile);

// A fixed adapter-owned script. Its data arguments travel separately on
// stdin so they never become PowerShell source or consume command-line space.
export async function runQueryHostScript(source, input) {
  const host = resolveWindowsPowerShell();
  const script = `$ProgressPreference = 'SilentlyContinue'\n${source}`;
  const child = executeFile(
    host.path,
    [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64"),
    ],
    { env: host.env, windowsHide: true, timeout: 10_000, maxBuffer: 8192 },
  );
  if (input !== undefined) {
    child.child.stdin.on("error", () => {});
    child.child.stdin.end(
      Buffer.from(JSON.stringify(input), "utf8").toString("base64") + "\n",
    );
  }
  let result;
  try {
    result = await child;
  } catch {
    // execFile errors can contain the encoded script and native output.
    throw new Error("The Windows query host did not complete its operation.");
  }
  if (result.stderr.length !== 0)
    throw new Error(
      "The Windows query host reported an unexpected diagnostic.",
    );
  return result.stdout;
}
