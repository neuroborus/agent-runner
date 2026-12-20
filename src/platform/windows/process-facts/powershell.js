// Standard-library-only inbox Windows PowerShell binding, strict frame parsing,
// boot-evidence mapping and fixed script fragments shared by the process-facts
// reader and Windows hosts. Importing it starts and reads nothing.
import { lstatSync, realpathSync } from "node:fs";
import { win32 } from "node:path";

// `\SystemRoot` is the kernel object-manager link to the installed Windows directory.
const SYSTEM_ROOT_LINK = "\\\\?\\GLOBALROOT\\SystemRoot";
const DRIVE_PATH = /^[A-Za-z]:\\/u;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const WINDOWS_BOOT_ID = /^00000001-([0-9a-f]{4})-0000-0000-([0-9a-f]{12})$/u;
const NATIVE_TYPES = new Set(["H", "D", "B", "U", "V"]);

// Format-1 layout scope for the verified x64 OS build. Extend only with native
// evidence for the additional OS build.
export const SUPPORTED_BOOT_BUILDS = Object.freeze([26300]);

// Ignores SystemRoot, WINDIR and every other environment value.
export function resolveWindowsDirectory() {
  const directory = realpathSync.native(SYSTEM_ROOT_LINK);
  if (!DRIVE_PATH.test(directory) || !lstatSync(directory).isDirectory())
    throw new Error("The Windows directory link is not a drive directory.");
  return directory;
}

// Binds inbox Windows PowerShell under the kernel-resolved Windows directory
// with an environment that sets only SystemRoot.
export function resolveWindowsPowerShell() {
  const windowsDirectory = resolveWindowsDirectory();
  const path = win32.join(
    windowsDirectory,
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
  // A reparse point anywhere on the path changes the final path; letter case
  // alone does not on Windows.
  if (
    realpathSync.native(path).toUpperCase() !== path.toUpperCase() ||
    !lstatSync(path).isFile()
  )
    throw new Error("The Windows PowerShell host path is redirected.");
  return { path, env: { SystemRoot: windowsDirectory } };
}

export function parseFrame(source) {
  const frame = JSON.parse(source);
  // JSON.parse has checked the grammar. Scan complete string tokens and
  // object boundaries to catch keys it would otherwise silently overwrite.
  const keys = [];
  for (const [token, colon] of source.matchAll(
    /"(?:[^"\\]|\\.)*"(\s*:)?|[{}]/gu,
  )) {
    if (token === "{") keys.push(new Set());
    else if (token === "}") keys.pop();
    else if (colon !== undefined) {
      const key = JSON.parse(token.slice(0, -colon.length));
      const current = keys.at(-1);
      if (current.has(key)) throw new SyntaxError("Duplicate frame key.");
      current.add(key);
    }
  }
  return frame;
}

const isNonzeroUint32 = (value) =>
  Number.isInteger(value) && value > 0 && value <= 0xffff_ffff;

// Maps format-1 boot evidence and the GetProcessTimes creation FILETIME to
// the shared `{ bootId, startTicks }` shape. The first group marks format 1,
// and the zero version nibble never matches a random v4 Linux boot_id.
export function windowsProcessIdentity({ build, bootSequence, creationTime }) {
  if (
    !SUPPORTED_BOOT_BUILDS.includes(build) ||
    !isNonzeroUint32(bootSequence) ||
    typeof creationTime !== "string" ||
    !/^[1-9][0-9]{0,19}$/u.test(creationTime) ||
    BigInt(creationTime) > MAX_UINT64
  )
    throw new TypeError("Windows process identity evidence is invalid.");
  const buildHex = build.toString(16).padStart(4, "0");
  const sequenceHex = bootSequence.toString(16).padStart(12, "0");
  return Object.freeze({
    bootId: `00000001-${buildHex}-0000-0000-${sequenceHex}`,
    startTicks: creationTime,
  });
}

// Returns the boot evidence of an in-scope format-1 boot ID, otherwise null.
export function parseWindowsBootId(value) {
  const match = typeof value === "string" ? WINDOWS_BOOT_ID.exec(value) : null;
  if (match === null) return null;
  const build = Number.parseInt(match[1], 16);
  const bootSequence = Number.parseInt(match[2], 16);
  if (!SUPPORTED_BOOT_BUILDS.includes(build) || !isNonzeroUint32(bootSequence))
    return null;
  return { build, bootSequence };
}

// Accepts the exact recorded `{ bootId, startTicks }` owner wire shape. The
// build is structural only: the observation allowlist above does not apply.
export function isWindowsProcessIdentity(value) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    // Both fields are the only own properties, and both are enumerable.
    Reflect.ownKeys(value).length !== 2 ||
    !Object.prototype.propertyIsEnumerable.call(value, "bootId") ||
    !Object.prototype.propertyIsEnumerable.call(value, "startTicks") ||
    typeof value.bootId !== "string" ||
    typeof value.startTicks !== "string" ||
    !/^[1-9][0-9]{0,19}$/u.test(value.startTicks) ||
    BigInt(value.startTicks) > MAX_UINT64
  )
    return false;
  const match = WINDOWS_BOOT_ID.exec(value.bootId);
  return (
    match !== null &&
    Number.parseInt(match[1], 16) !== 0 &&
    isNonzeroUint32(Number.parseInt(match[2], 16))
  );
}

// Allowlisted native libraries and the dynamic type that holds their stubs.
const NATIVE_LIBRARIES = Object.freeze({
  kernel32: Object.freeze({
    dll: "kernel32.dll",
    type: "AgentRunnerJobHost.Kernel32",
  }),
  advapi32: Object.freeze({
    dll: "advapi32.dll",
    type: "AgentRunnerJobHost.Advapi32",
  }),
  kernelbase: Object.freeze({
    dll: "kernelbase.dll",
    type: "AgentRunnerJobHost.Kernelbase",
  }),
  user32: Object.freeze({
    dll: "user32.dll",
    type: "AgentRunnerJobHost.User32",
  }),
  ole32: Object.freeze({ dll: "ole32.dll", type: "AgentRunnerJobHost.Ole32" }),
  userenv: Object.freeze({
    dll: "userenv.dll",
    type: "AgentRunnerJobHost.Userenv",
  }),
  ktmw32: Object.freeze({
    dll: "ktmw32.dll",
    type: "AgentRunnerJobHost.Ktmw32",
    systemDirectory: true,
  }),
  ntdll: Object.freeze({ dll: "ntdll.dll", type: "AgentRunnerJobHost.Ntdll" }),
});

// Emits P/Invoke stubs for each listed library as one type of a dynamic
// assembly, so no C# is compiled and no file is loaded. Each signature lists
// the return type first, then the parameters: H is a handle or pointer, D a
// DWORD, B a BOOL, U a BOOLEAN and V void. A zero-argument stub lists only
// its return type.
// The stubs share a case-insensitive PowerShell method table, so names must
// be unique. The fragment needs `$Marshal`.
export function nativePrelude(libraries) {
  const names = new Set();
  const blocks = Object.entries(libraries).map(([library, signatures]) => {
    if (!Object.hasOwn(NATIVE_LIBRARIES, library))
      throw new TypeError("Native library is not allowlisted.");
    const table = Object.entries(signatures).map(([name, types]) => {
      if (
        !/^[A-Za-z0-9]+$/u.test(name) ||
        !Array.isArray(types) ||
        types.length === 0 ||
        // Visit every slot, so a sparse array cannot skip one; void is
        // only a return type.
        !Array.from(types).every(
          (type, index) =>
            NATIVE_TYPES.has(type) && (index === 0 || type !== "V"),
        )
      )
        throw new TypeError("Native signature is invalid.");
      if (names.has(name.toLowerCase()))
        throw new TypeError("Native signature is repeated.");
      names.add(name.toLowerCase());
      return `    ${name} = @(${types.map((type) => `$${type}`).join(", ")})`;
    });
    const { dll, type, systemDirectory } = NATIVE_LIBRARIES[library];
    const libraryPath = systemDirectory
      ? `[IO.Path]::Combine([Environment]::SystemDirectory, '${dll}')`
      : `'${dll}'`;
    return `  @{ type = '${type}'; dll = ${libraryPath}; signatures = [ordered]@{
${table.join("\n")}
  } }`;
  });
  return String.raw`
$Builder = [AppDomain]::CurrentDomain.DefineDynamicAssembly(
  [Reflection.AssemblyName]::new('AgentRunnerJobHost'),
  [Reflection.Emit.AssemblyBuilderAccess]::Run)
$Module = $Builder.DefineDynamicModule('AgentRunnerJobHost')
$Import = [Runtime.InteropServices.DllImportAttribute]
$ImportConstructor = $Import.GetConstructor([Type[]]@([string]))
$ImportFields = [Reflection.FieldInfo[]]@(
  $Import.GetField('EntryPoint'), $Import.GetField('SetLastError'),
  $Import.GetField('CharSet'), $Import.GetField('ExactSpelling'),
  $Import.GetField('PreserveSig'))
$H = [IntPtr]
$D = [uint32]
$B = [int]
$U = [byte]
$V = [Type]::GetType('System.Void')
# Return type first, then parameters. BOOL is Int32 and DWORD is UInt32.
$Libraries = @(
${blocks.join(",\n")}
)
$Methods = @{}
foreach ($Library in $Libraries) {
  $TypeBuilder = $Module.DefineType($Library.type, 'Public, Abstract, Sealed')
  foreach ($Name in $Library.signatures.Keys) {
    $Types = $Library.signatures[$Name]
    $ParameterTypes = [Type[]]@()
    if ($Types.Count -gt 1) { $ParameterTypes = [Type[]]$Types[1..($Types.Count - 1)] }
    $Stub = $TypeBuilder.DefineMethod($Name, 'Public, Static, PinvokeImpl',
      $Types[0], $ParameterTypes)
    $Stub.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new(
      $ImportConstructor, [object[]]@($Library.dll), $ImportFields,
      [object[]]@($Name, $true, [Runtime.InteropServices.CharSet]::Unicode, $true, $true)))
  }
  $Type = $TypeBuilder.CreateType()
  foreach ($Name in $Library.signatures.Keys) { $Methods[$Name] = $Type.GetMethod($Name) }
}

# Every native call goes through here; the last error is read immediately.
function Invoke-Native([string]$Name) {
  $method = $Methods[$Name]
  $parameters = $method.GetParameters()
  if ($args.Count -ne $parameters.Count) { throw 'Native argument count mismatch.' }
  $values = [object[]]::new($parameters.Count)
  for ($i = 0; $i -lt $parameters.Count; $i++) {
    $values[$i] = [Management.Automation.LanguagePrimitives]::ConvertTo(
      $args[$i], $parameters[$i].ParameterType)
  }
  $value = $method.Invoke($null, $values)
  $lastError = $Marshal::GetLastWin32Error()
  return ,@($value, [uint32]([long]$lastError -band 0xFFFFFFFFL))
}

function Close-Native($Handle) { $null = Invoke-Native CloseHandle $Handle }
`.trim();
}

export function kernel32Prelude(signatures) {
  return nativePrelude({ kernel32: signatures });
}

// Generic stdin-script bootstrap for Windows hosts, passed through
// -EncodedCommand. It reads one base64 host-script line and runs it with the
// strict-UTF-8 reader, writer and encoding and a shared exit-code state. The
// language-mode check runs first and touches no .NET type. Every later error,
// including a .NET method exception, exits with status 2.
export const BOOTSTRAP_SCRIPT = String.raw`
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Write-Output '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}'
  exit 0
}
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$code = 2
try {
  $encoding = [Text.UTF8Encoding]::new($false, $true)
  $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding, $false)
  $writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $encoding)
  $writer.NewLine = [string][char]10
  $source = $reader.ReadLine()
  if ($null -eq $source) { throw 'Missing host script.' }
  $state = @{ code = 2 }
  $hostScript = [ScriptBlock]::Create($encoding.GetString([Convert]::FromBase64String($source)))
  $null = & $hostScript $reader $writer $encoding $state
  $code = $state.code
} catch {
  exit 2
}
exit $code
`.trim();

// Format-1 boot evidence. KUSER_SHARED_DATA is mapped read-only at this fixed
// user-mode address; the WDK ntddk.h layout places NtBuildNumber at 0x260
// (low 16 bits), NtMajorVersion at 0x26C and BootId at 0x2C4. BootId is
// incremented for each boot, so within this scope it is constant for one
// kernel lifetime. Anything outside the scope is unavailable ($null). No
// timing value is read. The fragment needs `$Marshal` and an
// `IsWow64Process2` stub.
export const BOOT_SEQUENCE_SCRIPT = String.raw`
function Test-NativeX64 {
  if (-not [Environment]::Is64BitProcess -or [IntPtr]::Size -ne 8) { return $false }
  $machines = $Marshal::AllocHGlobal(4)
  try {
    $Marshal::WriteInt32($machines, -1)
    $call = Invoke-Native IsWow64Process2 ([IntPtr](-1)) $machines ([IntPtr]::Add($machines, 2))
    # Require IMAGE_FILE_MACHINE_UNKNOWN for the process (no emulation)
    # and IMAGE_FILE_MACHINE_AMD64 for the native machine.
    return ($call[0] -ne 0 -and $Marshal::ReadInt16($machines, 0) -eq 0 -and
      ($Marshal::ReadInt16($machines, 2) -band 0xFFFF) -eq 0x8664)
  } catch {
    return $false
  } finally { $Marshal::FreeHGlobal($machines) }
}

function Get-BootSequence {
  if (-not (Test-NativeX64)) { return $null }
  $shared = [IntPtr]0x7FFE0000
  $build = [uint32]([long]$Marshal::ReadInt32($shared, 0x260) -band 0xFFFFL)
  $major = [uint32]([long]$Marshal::ReadInt32($shared, 0x26C) -band 0xFFFFFFFFL)
  if ($major -ne 10 -or @(${SUPPORTED_BOOT_BUILDS.join(", ")}) -notcontains $build) { return $null }
  $sequence = [uint32]([long]$Marshal::ReadInt32($shared, 0x2C4) -band 0xFFFFFFFFL)
  if ($sequence -eq 0) { return $null }
  return @{ build = $build; bootSequence = $sequence }
}
`.trim();

// Reads one PID line from stdin and writes exactly one frame: the identity
// evidence from one limited-query handle, or the unavailable stage with its
// Win32 error. The language-mode check runs first and touches no .NET type.
// Every other failure exits with status 2.
export const IDENTITY_SCRIPT = String.raw`
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Write-Output '{"type":"unavailable","stage":"host","error":0}'
  exit 0
}
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try {
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${kernel32Prelude({
  IsWow64Process2: ["B", "H", "H", "H"],
  OpenProcess: ["H", "D", "B", "D"],
  GetProcessTimes: ["B", "H", "H", "H", "H", "H"],
  CloseHandle: ["B", "H"],
})}
${BOOT_SEQUENCE_SCRIPT}

function Format-Unavailable([string]$Stage, [uint32]$Code) {
  return '{"type":"unavailable","stage":"' + $Stage + '","error":' + [string]$Code + '}'
}

$encoding = [Text.UTF8Encoding]::new($false, $true)
$line = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding, $false).ReadLine()
if ($null -eq $line -or $line -cnotmatch '^[1-9][0-9]{0,9}$') { throw 'Invalid process ID.' }
$processId = [uint32]::Parse($line, [Globalization.CultureInfo]::InvariantCulture)
$times = $Marshal::AllocHGlobal(32)
try {
  # PROCESS_QUERY_LIMITED_INFORMATION
  $call = Invoke-Native OpenProcess ([uint32]0x1000) 0 $processId
  if ($call[0] -eq $Zero) {
    $frame = Format-Unavailable 'open' $call[1]
  } else {
    $handle = $call[0]
    try {
      $call = Invoke-Native GetProcessTimes $handle $times ([IntPtr]::Add($times, 8)) ([IntPtr]::Add($times, 16)) ([IntPtr]::Add($times, 24))
    } finally { Close-Native $handle }
    if ($call[0] -eq 0) {
      $frame = Format-Unavailable 'times' $call[1]
    } else {
      # The creation FILETIME is unsigned.
      $created = [BitConverter]::ToUInt64([BitConverter]::GetBytes($Marshal::ReadInt64($times, 0)), 0)
      $boot = Get-BootSequence
      if ($created -eq 0) { $frame = Format-Unavailable 'times' 0 }
      elseif ($null -eq $boot) { $frame = Format-Unavailable 'boot' 0 }
      else {
        $frame = '{"type":"identity","build":' + [string]$boot.build + ',"bootSequence":' + [string]$boot.bootSequence + ',"creationTime":"' + [string]$created + '"}'
      }
    }
  }
} finally { $Marshal::FreeHGlobal($times) }
$writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $encoding)
$writer.NewLine = [string][char]10
$writer.WriteLine($frame)
$writer.Flush()
} catch {
  exit 2
}
exit 0
`.trim();
