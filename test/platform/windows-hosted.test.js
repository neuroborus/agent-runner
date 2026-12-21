import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import {
  spawnFilesystemHost,
  startWindowsFilesystemHost,
} from "../../src/platform/windows/filesystem-host.js";
import { nativePrelude } from "../../src/platform/windows/process-facts/index.js";
import {
  QUERY_WITNESS_CUSTODY_SCRIPT,
  QUERY_WITNESS_CUSTODY_SIGNATURES,
} from "../../src/platform/windows/query-package-fences.js";
import {
  observeNativeHost,
  runFixtureScript,
  within,
} from "../support/windows/index.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";

test(
  "aborting the Windows filesystem host before ready verifies its exit",
  { skip: !windowsX64 },
  async (t) => {
    let host;
    let writeBootstrap;
    const reading = Promise.withResolvers();
    const controller = new AbortController();
    const reason = new Error("Synthetic abort.");
    const started = startWindowsFilesystemHost({
      signal: controller.signal,
      spawn: (executable, args, options) => {
        const encodedScript = args.indexOf("-EncodedCommand") + 1;
        assert.ok(encodedScript > 0);
        const bootstrap = Buffer.from(args[encodedScript], "base64").toString(
          "utf16le",
        );
        const readLine = "  $source = $reader.ReadLine()";
        assert.ok(bootstrap.includes(readLine));
        // Signal immediately before the blocking read on a separate pipe.
        // The production supervisor still owns stdout and child retirement.
        const instrumented = bootstrap.replace(
          readLine,
          [
            "  $boundary = [Console]::OpenStandardError()",
            "  $boundary.WriteByte(1)",
            "  $boundary.Flush()",
            readLine,
          ].join("\n"),
        );
        args[encodedScript] = Buffer.from(instrumented, "utf16le").toString(
          "base64",
        );
        host = observeNativeHost(
          spawnChild(executable, args, {
            ...options,
            stdio: ["pipe", "pipe", "pipe"],
          }),
        );
        const { child } = host;
        child.stderr.once("data", reading.resolve);
        child.stderr.once("error", reading.reject);
        // Withhold the host script while leaving the bootstrap's input open.
        writeBootstrap = t.mock.method(child.stdin, "write", () => true);
        return child;
      },
    });
    try {
      const marker = await within(
        Promise.race([reading.promise, started]),
        5_000,
        "Native host did not reach the bootstrap input read.",
      );
      assert.deepEqual(marker, Buffer.from([1]));
      const { child } = host;
      assert.equal(writeBootstrap.mock.callCount(), 1);
      assert.equal(child.stdin.writable, true);
      assert.ok(child.pid > 0);
      assert.equal(process.kill(child.pid, 0), true);
      assert.equal(child.exitCode, null);
      assert.equal(child.signalCode, null);

      controller.abort(reason);
      await assert.rejects(started, (error) => error === reason);
      assert.ok(
        child.exitCode !== null || child.signalCode !== null,
        "Startup rejected before the native child exited.",
      );
      await within(host.closed, 5_000, "Aborted host streams did not close.");
    } finally {
      controller.abort(reason);
      host?.child.stderr?.destroy();
      await host?.ensureClosed();
    }
  },
);

test(
  "Windows profile custody requires absence of the reserved terminal witness",
  { skip: !windowsX64 },
  async (t) => {
    const witnessProfile = "runnerquery" + "0".repeat(32);
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
    CloseHandle: ["B", "H"],
  },
  ntdll: QUERY_WITNESS_CUSTODY_SIGNATURES,
})}
${QUERY_WITNESS_CUSTODY_SCRIPT}
function Stop-NativeProfile($Stage, $Status) {
  $failure.stage = $Stage
  $failure.status = $Status
  throw 'Witness is unproved.'
}
$failure = @{ stage = $null; status = $null }
$directory = $Reader.ReadLine()
$text = $Marshal::StringToHGlobalUni($directory)
try { $opened = Invoke-Native CreateFileW $text 0x81 3 $Zero 3 0x2200000 $Zero }
finally { $Marshal::FreeHGlobal($text) }
if ($opened[0] -eq [IntPtr](-1)) { throw 'Fixture parent did not open.' }
try {
  # Stand in for a witness left after the creator was interrupted.
  try { Assert-QueryWitnessAbsent $opened[0] '${witnessProfile}' }
  catch { if ($failure.stage -cne 'profile-witness' -or $failure.status -ne 183) { throw } }
  if ($failure.status -ne 183) { throw 'Retirement accepted an existing witness.' }
  $witness = [IO.Path]::Combine($directory, (Get-QueryWitnessName '${witnessProfile}'))
  if (-not [IO.File]::Exists($witness)) { throw 'Custody removed the witness.' }
  [IO.File]::Delete($witness)
  Assert-QueryWitnessAbsent $opened[0] '${witnessProfile}'
} finally {
  if ((Invoke-Native CloseHandle $opened[0])[0] -eq 0) { throw 'Fixture parent did not close.' }
}
$State.code = 0
`;

    const root = mkdtempSync(
      win32.join(realpathSync.native(tmpdir()), "agent-runner-witness-"),
    );
    let host;
    try {
      writeFileSync(
        win32.join(root, "agent-runner-query-fence-" + witnessProfile),
        "",
      );
      const code = await runFixtureScript(
        (child) => (host = observeNativeHost(child)),
        script,
        win32.toNamespacedPath(root) + "\n",
      );
      assert.equal(code, 0);
    } finally {
      try {
        await host?.ensureClosed();
      } catch (error) {
        t.diagnostic(`Retained fixture with unverified retirement: ${root}`);
        throw error;
      }
      rmSync(win32.toNamespacedPath(root), { recursive: true, force: true });
    }
  },
);

test(
  "the Windows private-state initializer compiles both typed operations",
  { skip: !windowsX64 },
  async () => {
    let payload;
    spawnFilesystemHost({
      privateState: true,
      spawn: () => ({
        stdin: {
          on() {},
          write(line) {
            payload = line;
            return true;
          },
        },
        stdout: {},
      }),
    });
    assert.ok(payload, "Private-state host did not write its script.");

    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
$tokens = $null
$parseErrors = $null
$outer = $Encoding.GetString([Convert]::FromBase64String($Reader.ReadLine()))
$ast = [System.Management.Automation.Language.Parser]::ParseInput($outer, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { $State.code = 3; return }

$State.code = 4
$initializer = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'New-StateTypedOperations'
}, $true)
if ($null -eq $initializer) { return }
$assignment = $initializer.Body.Find({
  param($node)
  $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
    $node.Left.VariablePath.UserPath -ceq 'source'
}, $false)
if ($null -eq $assignment) { return }
$right = $assignment.Right
$literal = $right.Find({
  param($node)
  $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
    $node.StringConstantType -eq 'SingleQuotedHereString'
}, $false)
if ($null -eq $literal -or $literal.Extent.StartOffset -ne $right.Extent.StartOffset -or
    $literal.Extent.EndOffset -ne $right.Extent.EndOffset) { return }

try { $compiled = [ScriptBlock]::Create($literal.Value) }
catch { $State.code = 5; return }
try { $operations = & $compiled }
catch { $State.code = 6; return }
if ($operations -isnot [hashtable] -or $null -eq $operations.operation -or $null -eq $operations.seal -or
    $operations.operation.GetType().Name -cne 'StateFileCreation' -or
    $operations.seal.GetType().Name -cne 'StateEntrySeal') { $State.code = 6; return }
$State.code = 10
`;

    // The bootstrap may exit zero on language-mode refusal.
    assert.equal(
      await runFixtureScript(observeNativeHost, script, payload),
      10,
      "Private-state initializer failed (0 = language-mode refusal, 2 = fixture error, 3 = outer parse, 4 = source extraction, 5 = nested compilation, 6 = construction).",
    );
  },
);
