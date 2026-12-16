// Private Windows filesystem anchor host. It starts the in-memory host script
// on inbox Windows PowerShell through the shared stdin-script bootstrap,
// admits only a native x64 host on a supported build, and exchanges strictly
// validated, bounded LF-delimited JSON frames with it. Requests settle in FIFO
// order, and the session reports whether the host's exit, which releases every
// native handle it holds, was verified. It has no product consumer.
import { spawn as spawnChild } from "node:child_process";
import { addAbortListener } from "node:events";

import {
  BOOT_SEQUENCE_SCRIPT,
  BOOTSTRAP_SCRIPT,
  nativePrelude,
  parseFrame,
  resolveWindowsPowerShell,
  SUPPORTED_BOOT_BUILDS,
} from "./process-facts/index.js";

const FRAME_LIMIT = 256 * 1024;
// Default bounds in milliseconds; `timeouts` may only shorten them.
const BOUNDS = Object.freeze({
  ready: 10_000,
  request: 10_000,
  close: 2_000,
  kill: 5_000,
});
const HOST_REFUSALS = new Set(["language-mode", "architecture", "build"]);

// Reads requests one character at a time, so neither an oversized nor an
// unterminated line is ever buffered whole. A request is one flat JSON object
// whose values are strings, arrays of strings, nonnegative integers or null;
// the parser never calls ConvertFrom-Json. Any read, grammar, key, type or
// sequence violation writes one `failed` frame before any native dispatch,
// releases every held handle and exits with status 2. Replies carry closed
// reasons only, never paths or native messages.
export const FILESYSTEM_HOST_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$RequestLimit = 262144

${nativePrelude({
  kernel32: { IsWow64Process2: ["B", "H", "H", "H"], CloseHandle: ["B", "H"] },
})}
${BOOT_SEQUENCE_SCRIPT}

# The exact property set of each operation's request.
$Operations = [Collections.Generic.Dictionary[string, Collections.Generic.HashSet[string]]]::new([StringComparer]::Ordinal)
$Operations.Add('close', [Collections.Generic.HashSet[string]]::new([string[]]@('id', 'type'), [StringComparer]::Ordinal))
$Escapes = @{ 34 = [char]34; 92 = [char]92; 47 = [char]47; 98 = [char]8; 102 = [char]12; 110 = [char]10; 114 = [char]13; 116 = [char]9 }
$Held = [Collections.Generic.List[IntPtr]]::new()
$Parse = @{ text = ''; length = 0; index = 0 }
$Sequence = @{ next = [long]1 }

function Send-Line([string]$Json) {
  $Writer.WriteLine($Json)
  $Writer.Flush()
}

function Send-Refused([string]$Reason) {
  Send-Line ('{"type":"refused","stage":"host","error":0,"reason":"' + $Reason + '"}')
  $State.code = 0
}

function Close-Held {
  foreach ($handle in $Held) { Close-Native $handle }
  $Held.Clear()
}

# Returns one LF-terminated line without its LF, or $null for EOF at a line
# boundary. The strict decoder throws on invalid UTF-8.
function Read-Request {
  $chars = [Text.StringBuilder]::new()
  $bytes = 0
  while ($true) {
    $c = $Reader.Read()
    if ($c -lt 0) {
      if ($chars.Length -eq 0) { return $null }
      throw 'Unterminated request.'
    }
    if ($c -eq 10) { return $chars.ToString() }
    if ($c -eq 13) { throw 'Carriage return in request.' }
    # UTF-8 bytes: a surrogate pair counts 4 at its high half.
    if ($c -lt 0x80) { $bytes += 1 }
    elseif ($c -lt 0x800) { $bytes += 2 }
    elseif ($c -ge 0xD800 -and $c -le 0xDBFF) { $bytes += 4 }
    elseif ($c -lt 0xDC00 -or $c -gt 0xDFFF) { $bytes += 3 }
    if ($bytes -gt $RequestLimit) { throw 'Request exceeds its limit.' }
    $null = $chars.Append([char]$c)
  }
}

# Skips JSON whitespace (CR and LF never reach the parser) and returns the
# next character code without consuming it, or -1 at the end.
function Read-Next {
  while ($Parse.index -lt $Parse.length) {
    $c = [int]$Parse.text[$Parse.index]
    if ($c -ne 32 -and $c -ne 9) { return $c }
    $Parse.index += 1
  }
  return -1
}

function Read-Expected([int]$Code) {
  if ((Read-Next) -ne $Code) { throw 'Unexpected request token.' }
  $Parse.index += 1
}

function Read-String {
  Read-Expected 34
  $chars = [Text.StringBuilder]::new()
  while ($true) {
    if ($Parse.index -ge $Parse.length) { throw 'Unterminated string.' }
    $c = [int]$Parse.text[$Parse.index]
    $Parse.index += 1
    if ($c -eq 34) { return $chars.ToString() }
    if ($c -lt 32) { throw 'Control character in string.' }
    if ($c -ne 92) { $null = $chars.Append([char]$c); continue }
    if ($Parse.index -ge $Parse.length) { throw 'Unterminated escape.' }
    $e = [int]$Parse.text[$Parse.index]
    $Parse.index += 1
    if ($Escapes.ContainsKey($e)) { $null = $chars.Append($Escapes[$e]); continue }
    if ($e -ne 117 -or $Parse.index + 4 -gt $Parse.length) { throw 'Invalid escape.' }
    $hex = $Parse.text.Substring($Parse.index, 4)
    if ($hex -cnotmatch '^[0-9A-Fa-f]{4}\z') { throw 'Invalid escape.' }
    $null = $chars.Append([char][Convert]::ToInt32($hex, 16))
    $Parse.index += 4
  }
}

# Nonnegative, without a leading zero, fraction or exponent, and within Int64.
function Read-Integer {
  $start = $Parse.index
  while ($Parse.index -lt $Parse.length) {
    $c = [int]$Parse.text[$Parse.index]
    if ($c -lt 48 -or $c -gt 57) { break }
    $Parse.index += 1
  }
  $digits = $Parse.text.Substring($start, $Parse.index - $start)
  if ($digits.Length -gt 19 -or ($digits.Length -gt 1 -and [int]$digits[0] -eq 48)) { throw 'Invalid integer.' }
  return [long]::Parse($digits, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture)
}

function Read-Array {
  Read-Expected 91
  $items = [Collections.Generic.List[string]]::new()
  if ((Read-Next) -eq 93) { $Parse.index += 1; return ,($items.ToArray()) }
  while ($true) {
    $items.Add((Read-String))
    $next = Read-Next
    $Parse.index += 1
    if ($next -eq 93) { return ,($items.ToArray()) }
    if ($next -ne 44) { throw 'Invalid array.' }
  }
}

function Read-Value {
  $next = Read-Next
  if ($next -eq 34) { return (Read-String) }
  if ($next -eq 91) { $items = Read-Array; return ,$items }
  if ($next -ge 48 -and $next -le 57) { return (Read-Integer) }
  if ($next -eq 110 -and $Parse.index + 4 -le $Parse.length -and
    [string]::Equals($Parse.text.Substring($Parse.index, 4), 'null', [StringComparison]::Ordinal)) {
    $Parse.index += 4
    return $null
  }
  throw 'Invalid value.'
}

# A key repeated in any letter case is refused while parsing.
function Read-Object {
  Read-Expected 123
  $members = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
  if ((Read-Next) -eq 125) { $Parse.index += 1; return $members }
  while ($true) {
    $key = Read-String
    if ($members.Contains($key)) { throw 'Duplicate request key.' }
    Read-Expected 58
    $members.Add($key, (Read-Value))
    $next = Read-Next
    $Parse.index += 1
    if ($next -eq 125) { return $members }
    if ($next -ne 44) { throw 'Invalid object.' }
  }
}

function ConvertFrom-RequestJson([string]$Line) {
  $Parse.text = $Line
  $Parse.length = $Line.Length
  $Parse.index = 0
  $request = Read-Object
  if ((Read-Next) -ne -1) { throw 'Trailing request content.' }
  return $request
}

# The keys must equal the operation's exact ordinal set, and the id must be
# the next one in sequence.
function Assert-Request($Request) {
  $operation = $Request['type']
  if ($operation -isnot [string] -or -not $Operations.ContainsKey($operation)) { throw 'Unknown request type.' }
  $fields = $Operations[$operation]
  # Methods, since a request key such as Count or Keys would shadow the
  # dictionary's properties.
  if ($Request.get_Count() -ne $fields.Count) { throw 'Unexpected request fields.' }
  foreach ($key in $Request.get_Keys()) {
    if (-not $fields.Contains($key)) { throw 'Unexpected request field.' }
  }
  $id = $Request['id']
  if ($id -isnot [long] -or $id -ne $Sequence.next) { throw 'Out-of-sequence request.' }
  $Sequence.next += 1
}

try {
  if (-not (Test-NativeX64)) { Send-Refused 'architecture'; return }
  # Null when the shared boot evidence is unavailable or unsupported.
  $boot = Get-BootSequence
  if ($null -eq $boot) { Send-Refused 'build'; return }
  Send-Line ('{"type":"ready","build":' + [string]$boot.build + '}')
  while ($true) {
    try {
      $line = Read-Request
      if ($null -eq $line) { Close-Held; $State.code = 0; return }
      $request = ConvertFrom-RequestJson $line
      Assert-Request $request
    } catch {
      Close-Held
      Send-Line '{"type":"failed","reason":"protocol"}'
      return
    }
    # close is the only operation.
    Close-Held
    Send-Line ('{"id":' + [string]$request['id'] + ',"type":"closed"}')
    $State.code = 0
    return
  }
} finally {
  Close-Held
}
`.trim();

function anchorError(reason, cause) {
  return Object.assign(
    new Error(`Windows filesystem anchor failed: ${reason}.`),
    {
      code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
      reason,
      ...(cause === undefined ? {} : { cause }),
    },
  );
}

function assertAvailable() {
  if (process.platform !== "win32" || process.arch !== "x64")
    throw anchorError("unavailable");
}

function exact(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function hostBounds(timeouts) {
  if (
    timeouts === null ||
    typeof timeouts !== "object" ||
    Array.isArray(timeouts)
  )
    throw new TypeError("timeouts must be an object.");
  const bounds = { ...BOUNDS };
  for (const [name, value] of Object.entries(timeouts)) {
    if (
      !Object.hasOwn(BOUNDS, name) ||
      !Number.isInteger(value) ||
      value < 1 ||
      value > BOUNDS[name]
    )
      throw new TypeError("timeouts may only shorten the host bounds.");
    bounds[name] = value;
  }
  return bounds;
}

// Starts the host and writes its script line. The caller owns the child.
export function spawnFilesystemHost({ spawn = spawnChild } = {}) {
  assertAvailable();
  if (typeof spawn !== "function")
    throw new TypeError("spawn must be a function.");
  let child;
  try {
    const host = resolveWindowsPowerShell();
    child = spawn(
      host.path,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
      ],
      {
        env: host.env,
        shell: false,
        stdio: ["pipe", "pipe", "ignore"],
        windowsHide: true,
      },
    );
  } catch (cause) {
    throw anchorError("host", cause);
  }
  try {
    if (!child.stdin || !child.stdout) throw new Error("Missing host pipes.");
    // Raw callers can still read a refusal if the bootstrap write fails.
    // Sessions also classify stdin errors alongside their reply stream.
    child.stdin.on("error", () => {});
    child.stdin.write(
      `${Buffer.from(FILESYSTEM_HOST_SCRIPT, "utf8").toString("base64")}\n`,
    );
  } catch (cause) {
    // A failed spawn may have missing pipes and emit its error later.
    child.once("error", () => {});
    try {
      child.kill();
    } catch {}
    throw anchorError("host", cause);
  }
  return child;
}

// Resolves with a session once the host reports a validated `ready`. Abort,
// timeout, a protocol violation and an unexpected exit terminate the host
// before rejecting the failing call and every pending call; the session is
// then unusable and later calls reject with `closed`.
export async function startWindowsFilesystemHost({
  signal,
  spawn = spawnChild,
  timeouts = {},
} = {}) {
  assertAvailable();
  if (signal !== undefined && !(signal instanceof AbortSignal))
    throw new TypeError("signal must be an AbortSignal.");
  const bounds = hostBounds(timeouts);
  signal?.throwIfAborted();
  let child;
  try {
    child = spawnFilesystemHost({ spawn });
  } catch (error) {
    signal?.throwIfAborted();
    throw error;
  }
  return superviseHost(child, signal, bounds);
}

function superviseHost(child, signal, bounds) {
  // Preserve a BOM so the JSON parser rejects it as invalid frame syntax.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const queue = [];
  let nextId = 1;
  let buffer;
  let buffered = 0;
  let ready = null;
  let bootstrapWriteFailed = false;
  let accepting = false;
  let ended = false;
  let spawned = false;
  let exited = false;
  let closing = null;
  let abortSubscription;
  let retirementTimer;
  const { promise: retired, resolve: resolveRetired } = Promise.withResolvers();

  // Stops accepting calls and frames without terminating the host.
  function finish() {
    ended = true;
    accepting = false;
    abortSubscription?.[Symbol.dispose]();
  }

  function recordExit() {
    exited = true;
    clearTimeout(retirementTimer);
    resolveRetired(Object.freeze({ verified: true }));
  }

  function retireHost() {
    if (exited || retirementTimer !== undefined) return;
    retirementTimer = setTimeout(
      () => resolveRetired(Object.freeze({ verified: false })),
      bounds.kill,
    );
    try {
      child.kill();
    } catch {}
  }

  function end(error) {
    if (ended) return;
    finish();
    retireHost();
    if (ready !== null) {
      clearTimeout(ready.timer);
      ready.reject(error);
      ready = null;
    }
    for (const entry of queue.splice(0)) {
      clearTimeout(entry.timer);
      entry.reject(error);
    }
  }

  // Each request's bound starts when it reaches the head of the queue.
  function activate() {
    const head = queue[0];
    if (head === undefined || head.timer !== undefined) return;
    head.timer = setTimeout(head.expire, head.bound);
  }

  function shift() {
    const head = queue.shift();
    clearTimeout(head.timer);
    activate();
    return head;
  }

  function enqueue(entry, type, fields) {
    const frame = JSON.stringify({ id: nextId, type, ...fields });
    entry.id = nextId++;
    queue.push(entry);
    activate();
    try {
      child.stdin.write(`${frame}\n`);
    } catch {
      end(anchorError("host"));
    }
  }

  function request(type, fields = {}, expectation = {}) {
    if (!accepting) return Promise.reject(anchorError("closed"));
    const { reply, fields: replyFields = [], refusals = [] } = expectation;
    if (
      typeof type !== "string" ||
      fields === null ||
      typeof fields !== "object" ||
      Array.isArray(fields) ||
      Object.hasOwn(fields, "id") ||
      Object.hasOwn(fields, "type") ||
      typeof reply !== "string" ||
      !Array.isArray(replyFields) ||
      !Array.isArray(refusals)
    )
      throw new TypeError("The filesystem host request is invalid.");
    return new Promise((resolve, reject) => {
      enqueue(
        {
          reply,
          fields: ["id", "type", ...replyFields],
          refusals,
          resolve,
          reject,
          bound: bounds.request,
          expire: () => end(anchorError("timeout")),
        },
        type,
        fields,
      );
    });
  }

  // The reply must answer the queue head with its expected type, or refuse
  // with one of its allowed reasons.
  function handleReply(frame) {
    const head = queue[0];
    if (head === undefined || head.acknowledged || frame?.id !== head.id)
      return end(anchorError("protocol"));
    if (frame.type === "failed") return end(anchorError("protocol"));
    if (frame.type === "refused") {
      if (
        exact(frame, ["id", "type", "reason"]) &&
        typeof frame.reason === "string" &&
        head.refusals.includes(frame.reason)
      )
        return shift().reject(anchorError(frame.reason));
      return end(anchorError("protocol"));
    }
    if (frame.type === head.reply && exact(frame, head.fields)) {
      // Keep close pending under its original bound and failure handlers
      // until exit. A reply alone does not prove retirement.
      if (head.close) {
        head.acknowledged = true;
        return;
      }
      return shift().resolve(frame);
    }
    end(anchorError("protocol"));
  }

  function handleFirst(frame) {
    if (
      exact(frame, ["type", "build"]) &&
      frame.type === "ready" &&
      Number.isInteger(frame.build)
    ) {
      if (bootstrapWriteFailed || !SUPPORTED_BOOT_BUILDS.includes(frame.build))
        return end(anchorError("host"));
      const { resolve, timer } = ready;
      clearTimeout(timer);
      ready = null;
      accepting = true;
      return resolve(
        Object.freeze({ build: frame.build, request, close, retired }),
      );
    }
    if (
      exact(frame, ["type", "stage", "error", "reason"]) &&
      frame.type === "refused" &&
      frame.stage === "host" &&
      frame.error === 0 &&
      HOST_REFUSALS.has(frame.reason)
    )
      return end(anchorError("host"));
    end(anchorError("protocol"));
  }

  function acceptLine(bytes) {
    // The bootstrap's own refusal goes through the console with CRLF.
    const line = bytes.at(-1) === 0x0d ? bytes.subarray(0, -1) : bytes;
    let frame;
    try {
      frame = parseFrame(decoder.decode(line));
    } catch {
      return end(anchorError("protocol"));
    }
    if (ready !== null) handleFirst(frame);
    else handleReply(frame);
  }

  function followRetirement(resolve, reject) {
    retired.then(({ verified }) => {
      if (verified) resolve();
      else reject(anchorError("retirement"));
    });
  }

  function settleClose() {
    const { resolve, reject } = shift();
    finish();
    followRetirement(resolve, reject);
  }

  function forceClose() {
    // An exit verifies retirement but stdout may still contain a failure.
    // Keep the exchange live through child close, within the same kill bound.
    queue[0].timer = setTimeout(
      () => end(anchorError(exited ? "host" : "retirement")),
      bounds.kill,
    );
    retireHost();
  }

  function close() {
    if (closing !== null) return closing;
    const { promise, resolve, reject } = Promise.withResolvers();
    closing = promise;
    if (ended) followRetirement(resolve, reject);
    else {
      accepting = false;
      enqueue(
        {
          reply: "closed",
          fields: ["id", "type"],
          refusals: [],
          resolve,
          reject,
          bound: bounds.close,
          close: true,
          expire: forceClose,
        },
        "close",
        {},
      );
    }
    return closing;
  }

  return new Promise((resolve, reject) => {
    ready = {
      resolve,
      reject,
      timer: setTimeout(
        () => end(anchorError(bootstrapWriteFailed ? "host" : "timeout")),
        bounds.ready,
      ),
    };
    child.once("spawn", () => {
      spawned = true;
    });
    child.on("error", () => {
      // A process that never started holds nothing.
      if (!spawned) recordExit();
      end(anchorError("host"));
    });
    child.once("exit", recordExit);
    // Every stdout byte has been delivered by now. A host that exits while
    // only `close` is outstanding has closed without its reply.
    child.once("close", () => {
      if (ended) return;
      if (exited && queue.length === 1 && queue[0].close) return settleClose();
      end(anchorError("host"));
    });
    child.stdin.on("error", () => {
      // The bootstrap may refuse and close stdin without reading the script.
      // Let the first stdout frame classify that exchange within ready's bound.
      if (ready !== null) bootstrapWriteFailed = true;
      else end(anchorError("host"));
    });
    child.stdout.on("error", () => end(anchorError("host")));
    child.stdout.on("data", (chunk) => {
      let offset = 0;
      while (!ended && offset < chunk.length) {
        const newline = chunk.indexOf(0x0a, offset);
        const part = chunk.subarray(
          offset,
          newline === -1 ? chunk.length : newline,
        );
        if (buffered + part.length > FRAME_LIMIT)
          return end(anchorError("protocol"));
        if (buffered === 0 && newline !== -1) acceptLine(part);
        else {
          buffer ??= Buffer.allocUnsafe(FRAME_LIMIT);
          part.copy(buffer, buffered);
          buffered += part.length;
          if (newline === -1) return;
          acceptLine(buffer.subarray(0, buffered));
          buffered = 0;
        }
        offset = newline + 1;
      }
    });
    child.stdout.once("end", () => {
      if (!ended && buffered > 0) end(anchorError("protocol"));
    });
    if (signal) {
      if (signal.aborted) end(signal.reason);
      else
        abortSubscription = addAbortListener(signal, () => end(signal.reason));
    }
  });
}
