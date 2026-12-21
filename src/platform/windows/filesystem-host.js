// Private Windows filesystem anchor host. It starts the in-memory host script
// on inbox Windows PowerShell through the shared stdin-script bootstrap,
// admits only a native x64 host on a supported build, and exchanges strictly
// validated, bounded LF-delimited JSON frames with it. Requests settle in FIFO
// order, and the session reports whether the host's exit, which releases every
// native handle it holds, was verified. The private anchor client in
// `filesystem.js` owns the host transport.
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

import { QUERY_CREATION_SCRIPT } from "./query-creation.js";
import {
  PACKAGE_GUARD_SCRIPT,
  PACKAGE_GUARD_SIGNATURES,
} from "./query-package-guards.js";
import { PACKAGE_BATCH_SCRIPT } from "./query-package-batch.js";
import { PACKAGE_SLICE_MS } from "./query-packages.js";
import {
  STOCK_DLL_NAME,
  STOCK_DLL_NAMES_SCRIPT,
} from "./query-stock-directory.js";
import { STOCK_SEAL_SCRIPT } from "./query-stock-seal.js";
import {
  STOCK_SEAL_FIXTURE_SCRIPT,
  STOCK_SEAL_FIXTURE_SIGNATURES,
} from "./query-stock-seal-fixture.js";
import { STOCK_SEAL_SECURITY_SCRIPT } from "./query-stock-seal-security.js";
import {
  IMAGE_SECURITY_ADVAPI32,
  QUERY_IMAGE_SECURITY,
} from "./query-image-security.js";
import { PROVIDER_IMAGE_SCRIPT } from "./provider-image-host.js";

import {
  STATE_ADVAPI32,
  STATE_FILESYSTEM_SCRIPT,
  STATE_KERNEL32,
  STATE_KTMW32,
  STATE_NTDLL,
  STATE_OPERATIONS,
} from "./state-filesystem-host.js";

const FRAME_LIMIT = 256 * 1024;
export const LISTING_LIMIT = 100_000;
export const READ_CHUNK = 65_536;
// The longest a budgeted plain-host verification continuation may keep
// starting units, and the most file anchors in one read recheck.
export const VERIFY_BATCH_MS = 500;
export const RECHECK_BATCH = 128;
// UTF-8 bytes of one request before its LF, shared with the host script.
const REQUEST_LIMIT = 262_144;
// Default bounds in milliseconds; `timeouts` may only shorten them.
const BOUNDS = Object.freeze({
  ready: 10_000,
  request: 10_000,
  close: 2_000,
  kill: 5_000,
});
const PACKAGE_REFUSAL_STAGES = new Map([
  ["package-open", ["query-package-open"]],
  [
    "package-break",
    [
      "query-package-guard-complete",
      "query-package-watch-submit",
      "query-package-watch-fence",
      "query-package-root-path",
      "query-package-link-change",
    ],
  ],
  [
    "stock-seal",
    [
      "query-stock-seal-create",
      "query-stock-seal-reopen",
      "query-stock-seal-watch-open",
      "query-stock-seal-watch-submit",
      "query-stock-seal-watch-complete",
      "query-stock-seal-route",
      "query-stock-seal-route-attributes",
      "query-stock-seal-link-change",
      "query-stock-seal-fence",
      "query-stock-seal-security",
      "query-stock-seal-fixture",
      "query-stock-seal-handle-close",
    ],
  ],
  ["package-path", ["query-package-root-path"]],
  [
    "package-list",
    ["query-package-list-reopen", "query-package-list-enumerate"],
  ],
  ["package-guard", ["query-package-guard-open", "query-package-watch-submit"]],
  [
    "package-retirement",
    [
      "query-package-guard-complete",
      "query-package-guard-close",
      "query-stock-seal-handle-close",
      "query-package-witness-close",
      "query-package-list-close",
      "query-package-bind-close",
    ],
  ],
]);
const QUERY_WORK_FIELDS = [
  "listingPages",
  "listedEntries",
  "listedDirectories",
  "transferredBytes",
  "rereadBytes",
];
const QUERY_WORK_OPERATIONS = [
  "package-list-batch",
  "read",
  "read-next",
  "verify-next",
];
const HOST_REFUSALS = new Set(["language-mode", "architecture", "build"]);
// Return type first, then parameters, in the prelude's type letters.
const KERNEL32_SIGNATURES = {
  IsWow64Process2: ["B", "H", "H", "H"],
  CloseHandle: ["B", "H"],
  GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
  GetFinalPathNameByHandleW: ["D", "H", "H", "D", "D"],
  GetVolumeInformationByHandleW: ["B", "H", "H", "D", "H", "H", "H", "H", "D"],
  ReadFile: ["B", "H", "H", "D", "H", "H"],
  CompareStringOrdinal: ["B", "H", "B", "H", "B", "B"],
};
const NTDLL_SIGNATURES = {
  NtCreateFile: ["D", "H", "D", "H", "H", "H", "D", "D", "D", "D", "H", "D"],
  NtQueryDirectoryFile: [
    "D",
    "H",
    "H",
    "H",
    "H",
    "H",
    "H",
    "D",
    "D",
    "U",
    "H",
    "U",
  ],
};

// Native name queries shared with the injected status fixture.
export const DIRECTORY_NAME_QUERY_SCRIPT = String.raw`
# Decode one FILE_ID_EXTD_BOTH_DIR_INFORMATION record. A nonzero next offset
# cannot establish a unique match, even if the remaining records are valid.
function Read-QueryMatch([IntPtr]$Buffer, [long]$Count, [string]$Name) {
  if ($Count -gt $DirectoryBufferSize) { return $null }
  $entry = Read-DirectoryNameRecord $Buffer $Count
  if ($null -eq $entry -or $entry.next -ne 0) { return $null }
  if (-not (Compare-OrdinalName $entry.name $Name) -and
    ($null -eq $entry.shortName -or -not (Compare-OrdinalName $entry.shortName $Name))) { return $null }
  return Format-NameEntry $Buffer $entry.name $entry.shortName
}

function Read-ShortName([IntPtr]$Buffer, [int]$Length) {
  if ($Length -eq 0) { return $null }
  return $Marshal::PtrToStringUni([IntPtr]::Add($Buffer, $Sizes.BothShortNameOffset), [int]($Length / 2))
}

function Read-DirectoryNameRecord([IntPtr]$Record, [long]$Remaining) {
  $header = $Sizes.BothNameOffset
  if ($Remaining -lt $header) { return $null }
  $next = Read-UInt32 $Record 0
  $length = Read-UInt32 $Record 60
  $shortLength = $Marshal::ReadByte($Record, $Sizes.BothShortLengthOffset)
  $used = $header + $length
  if ($length -lt 2 -or $length -gt 510 -or ($length % 2) -ne 0 -or
    $shortLength -gt 24 -or ($shortLength % 2) -ne 0 -or
    $used -gt $Remaining -or
    ($next -eq 0 -and $Remaining -gt ($used + (8 - $used % 8) % 8)) -or
    ($next -ne 0 -and (($next % 8) -ne 0 -or $next -lt $used -or $next -gt ($Remaining - $header)))) {
    return $null
  }
  return @{
    next = [int]$next
    name = $Marshal::PtrToStringUni([IntPtr]::Add($Record, $header), [int]($length / 2))
    shortName = Read-ShortName $Record $shortLength
  }
}

function Format-NameEntry([IntPtr]$Buffer, [string]$LongName, $ShortName) {
  $shortJson = 'null'
  if ($null -ne $ShortName) { $shortJson = '"' + (Format-ListingName $ShortName) + '"' }
  return ('{"name":"' + (Format-ListingName $LongName) + '","shortName":' + $shortJson +
    ',"kind":"' + (Get-Kind (Read-UInt32 $Buffer 56)) + '","fileId":"' + (Format-FileId $Buffer 72) + '"}')
}

function Query-LiteralName([IntPtr]$Handle, [string]$Name) {
  $fixed = $Sizes.UnicodeString + $Sizes.IoStatusBlock
  $storage = $Marshal::AllocHGlobal($fixed + $DirectoryBufferSize)
  $text = $Zero
  try {
    $text = $Marshal::StringToHGlobalUni($Name)
    $Marshal::Copy([byte[]]::new($fixed), 0, $storage, $fixed)
    $Marshal::WriteInt16($storage, 0, [int16]($Name.Length * 2))
    $Marshal::WriteInt16($storage, 2, [int16]($Name.Length * 2))
    $Marshal::WriteIntPtr($storage, 8, $text)
    $io = [IntPtr]::Add($storage, $Sizes.UnicodeString)
    $buffer = [IntPtr]::Add($storage, $fixed)
    # FileIdExtdBothDirectoryInformation (63), requesting all matches. The
    # expression is captured on the first call for this file object.
    $call = Invoke-Native NtQueryDirectoryFile $Handle $Zero $Zero $Zero $io $buffer $DirectoryBufferSize 63 0 $storage 1
    $count = $Marshal::ReadInt64($io, 8)
    # STATUS_NO_SUCH_FILE is a clean first-call no-match.
    if ($call[0] -eq 0xC000000FL -and $count -eq 0) {
      return @{ status = 'no-such-file'; match = 'null' }
    }
    if ($call[0] -ne 0) { return $null }
    $match = Read-QueryMatch $buffer $count $Name
    if ($null -eq $match) { return $null }

    $Marshal::WriteInt64($io, 8, 0)
    $call = Invoke-Native NtQueryDirectoryFile $Handle $Zero $Zero $Zero $io $buffer $DirectoryBufferSize 63 0 $Zero 0
    # STATUS_NO_MORE_FILES terminates the continuation. A second success
    # (including a zero-byte result), overflow or any error proves nothing.
    if ($call[0] -ne 0x80000006L -or $Marshal::ReadInt64($io, 8) -ne 0) { return $null }
    return @{ status = 'no-more-files'; match = $match }
  } finally {
    $Marshal::FreeHGlobal($text)
    $Marshal::FreeHGlobal($storage)
  }
}

# A volume's literal filter can disagree with the running ordinal comparator.
# Enumerate without an expression and prove the result over both name spellings.
function Query-OrdinalName([IntPtr]$Handle, [string]$Name) {
  $io = $Marshal::AllocHGlobal($Sizes.IoStatusBlock + $DirectoryBufferSize)
  try {
    $buffer = [IntPtr]::Add($io, $Sizes.IoStatusBlock)
    $seen = 0
    $match = $null
    while ($true) {
      $Marshal::WriteInt64($io, 0, 0x103)
      $Marshal::WriteInt64($io, 8, 0)
      $call = Invoke-Native NtQueryDirectoryFile $Handle $Zero $Zero $Zero $io $buffer $DirectoryBufferSize 63 0 $Zero 0
      $count = $Marshal::ReadInt64($io, 8)
      if ($count -eq 0 -and ($call[0] -eq 0x80000006L -or ($seen -eq 0 -and $call[0] -eq 0xC000000FL))) {
        # Reuse the name-query wire statuses for complete absence and presence.
        if ($null -eq $match) { return @{ status = 'no-such-file'; match = 'null' } }
        return @{ status = 'no-more-files'; match = $match }
      }
      if ($call[0] -ne 0 -or $count -lt $Sizes.BothNameOffset -or $count -gt $DirectoryBufferSize) { return $null }
      $offset = 0
      do {
        $record = [IntPtr]::Add($buffer, $offset)
        $entry = Read-DirectoryNameRecord $record ($count - $offset)
        $seen += 1
        if ($null -eq $entry -or $seen -gt $ListingLimit) { return $null }
        if (-not (Test-Same $entry.name '.') -and -not (Test-Same $entry.name '..')) {
          $equal = Compare-OrdinalName $entry.name $Name
          if ($null -eq $equal) { return $null }
          if (-not $equal -and $null -ne $entry.shortName) {
            $equal = Compare-OrdinalName $entry.shortName $Name
            if ($null -eq $equal) { return $null }
          }
          if ($equal) {
            if ($null -ne $match) { return $null }
            $match = Format-NameEntry $record $entry.name $entry.shortName
          }
        }
        $offset += $entry.next
      } while ($entry.next -ne 0)
    }
  } finally { $Marshal::FreeHGlobal($io) }
}

function Test-QueryParent($Before, $After) {
  return ((Test-Same $Before.volume $After.volume) -and (Test-Same $Before.fileId $After.fileId) -and
    (Test-Same $Before.kind $After.kind) -and $Before.links -eq $After.links -and
    $Before.size -eq $After.size -and $Before.creationTime -eq $After.creationTime -and
    $Before.attributes -eq $After.attributes)
}

function Send-NameQuery($Request, [bool]$Routing = $false, [bool]$Ordinal = $false) {
  $id = $Request['id']
  $entry = Get-Leaf (Get-Anchor $Request['parent'] 'directory')
  $initial = Get-HeldObservation $entry
  if ($null -eq $initial) { Send-Refusal $id 'changed'; return }
  $prior = $null
  for ($attempt = 0; $attempt -lt 2; $attempt++) {
    $opened = Open-Native $entry '' $DirectoryAccess $ShareHeld ($OpenOptions -bor 0x1)
    if ($null -eq $opened.handle) {
      if ($null -eq $prior) { Send-Refusal $id 'query' }
      else { Send-Refusal $id 'changed' }
      return
    }
    try {
      $fresh = Get-Observation $opened.handle
      $sameParent = (Test-Identity $entry $fresh) -and
        (-not ($Routing -or $Ordinal) -or (Test-QueryParent $initial $fresh))
      $result = if ($sameParent) {
        if ($Ordinal) { Query-OrdinalName $opened.handle $Request['name'] }
        else { Query-LiteralName $opened.handle $Request['name'] }
      }
    } finally {
      $close = Invoke-Native CloseHandle $opened.handle
      if ($close[0] -eq 0) { throw 'Name query handle did not close.' }
    }
    if (-not $sameParent) { Send-Refusal $id 'changed'; return }
    $terminal = Get-HeldObservation $entry
    if ($null -eq $terminal -or -not (Test-QueryParent $initial $terminal)) {
      Send-Refusal $id 'changed'; return
    }
    $stable = (Test-Same $terminal.json $initial.json) -and
      (-not ($Routing -or $Ordinal) -or (Test-Same $fresh.json $initial.json))
    if ($Ordinal -and -not $stable) { Send-Refusal $id 'changed'; return }
    if ($null -eq $result) {
      if ($stable -and $null -eq $prior) { Send-Refusal $id 'query' }
      else { Send-Refusal $id 'changed' }
      return
    }
    if ($null -ne $prior) {
      if ((-not $Routing -and -not $stable) -or
        -not (Test-Same $result.status $prior.status) -or -not (Test-Same $result.match $prior.match)) {
        Send-Refusal $id 'changed'; return
      }
    }
    if ($null -ne $prior -or ($stable -and (-not $Routing -or $result.status -eq 'no-such-file'))) {
      Send-Line ('{"id":' + [string]$id + ',"type":"name-query","status":"' + $result.status +
        '","match":' + $result.match + ',"observation":' + $terminal.json + '}')
      return
    }

    # Routing hits use a second independent name query in place of a listing.
    # For either mode, a miss across timestamp drift needs a fresh result.
    $prior = $result
    $initial = $terminal
  }
}
`.trim();

// Reads requests one character at a time, so neither an oversized nor an
// unterminated line is ever buffered whole. A request is one flat JSON object
// whose values are strings, arrays of strings, nonnegative integers or null;
// the parser never calls ConvertFrom-Json. Any read, grammar, key, type,
// value or sequence violation writes one `failed` frame before any native
// dispatch, releases every held handle and exits with status 2. So does any
// exception during dispatch, while an ordinary refusal is a reply frame.
// Replies carry closed reasons only, never paths or native messages.
function filesystemHostScript(
  queryScratch,
  measure = false,
  privateState = false,
  stockFixture,
  providerImage = false,
) {
  return String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
$Invariant = [Globalization.CultureInfo]::InvariantCulture
$RequestLimit = ${REQUEST_LIMIT}
$FrameLimit = ${FRAME_LIMIT}
$ListingLimit = ${LISTING_LIMIT}
$ReadChunk = ${READ_CHUNK}
$RecheckBatch = ${RECHECK_BATCH}
$DirectoryBufferSize = 32 * 1024
$StreamBufferSize = 4 * 1024
# UTF-16 units in the host final-path buffer.
$FinalPathCapacity = 1024

# Documented x64 sizes, derived from their field layouts.
$P = [IntPtr]::Size
$Sizes = @{
  ObjectAttributes = 48; UnicodeString = 16; IoStatusBlock = 16
  BasicInfo = 40; StandardInfo = 24; IdInfo = 24; DirectoryNameOffset = 88
  BothShortLengthOffset = 88; BothShortNameOffset = 90; BothNameOffset = 114
  Overlapped = 32; StreamNameOffset = 24
}
# Zero sources that clear native buffers without a managed allocation per call.
$OverlappedZeros = [byte[]]::new($Sizes.Overlapped)
$OpenZeros = [byte[]]::new($Sizes.ObjectAttributes + $Sizes.UnicodeString + $Sizes.IoStatusBlock + $P)
$StreamZeros = [byte[]]::new($StreamBufferSize)

${nativePrelude({
  kernel32: queryScratch
    ? {
        ...KERNEL32_SIGNATURES,
        ...PACKAGE_GUARD_SIGNATURES,
        ...(["sample", "reparse"].includes(stockFixture) &&
          STOCK_SEAL_FIXTURE_SIGNATURES),
        GetProcessTimes: ["B", "H", "H", "H", "H", "H"],
        WaitForSingleObject: ["D", "H", "D"],
        WriteFile: ["B", "H", "H", "D", "H", "H"],
        LocalFree: ["H", "H"],
      }
    : {
        ...KERNEL32_SIGNATURES,
        ...(privateState && STATE_KERNEL32),
        ...(providerImage && { LocalFree: ["H", "H"] }),
      },
  ...((queryScratch || providerImage) && { advapi32: IMAGE_SECURITY_ADVAPI32 }),
  ...(privateState && { advapi32: STATE_ADVAPI32, ktmw32: STATE_KTMW32 }),
  ntdll: { ...NTDLL_SIGNATURES, ...(privateState && STATE_NTDLL) },
})}
${BOOT_SEQUENCE_SCRIPT}
$FileInformationNative = $Methods.GetFileInformationByHandleEx.DeclaringType
$FileOpenNative = $Methods.NtCreateFile.DeclaringType
# Hot guard, read and stream primitives call these typed stubs directly.
$Kernel32Native = $Methods.ReadFile.DeclaringType

# FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
$DirectoryAccess = [uint32]0x1000A1
# FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE. Held handles include
# data access, because Windows skips share checks for attribute-only opens.
$FileAccess = [uint32]0x100081
# FILE_READ_ATTRIBUTES alone, for probes that open and close at once.
$ProbeAccess = [uint32]0x80
# FILE_SHARE_READ | FILE_SHARE_WRITE, without and with FILE_SHARE_DELETE.
$ShareHeld = [uint32]3
$ShareAll = [uint32]7
${
  providerImage
    ? String.raw`# FILE_READ_DATA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, opened
# with FILE_SHARE_READ alone, so no writer or deleter can coexist with it.
$ProviderImageAccess = [uint32]0x1000A1
$ProviderImageShare = [uint32]1
`
    : ""
}# FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT. Held opens add
# FILE_DIRECTORY_FILE (0x1) or FILE_NON_DIRECTORY_FILE (0x40).
$OpenOptions = [uint32]0x200020
# FILE_OPEN_REPARSE_POINT alone, for probes.
$ProbeOptions = [uint32]0x200000
# STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND
$MissingStatuses = @(0xC000000FL, 0xC0000034L, 0xC000003AL)
# STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY
$KindStatuses = @(0xC00000BAL, 0xC0000103L)
$ReservedDevice = [Text.RegularExpressions.Regex]::new(
  '^(?:CON|PRN|AUX|NUL|COM[1-9\u00B9\u00B2\u00B3]|LPT[1-9\u00B9\u00B2\u00B3])\z',
  [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')

# The allowed exact ordinal property sets of each operation's request.
$Operations = [Collections.Generic.Dictionary[string, Collections.Generic.List[Collections.Generic.HashSet[string]]]]::new([StringComparer]::Ordinal)
function Add-Operation([string]$Type, [string[]]$Fields) {
  if (-not $Operations.ContainsKey($Type)) {
    $Operations.Add($Type, [Collections.Generic.List[Collections.Generic.HashSet[string]]]::new())
  }
  $Operations[$Type].Add([Collections.Generic.HashSet[string]]::new([string[]](@('id', 'type') + $Fields), [StringComparer]::Ordinal))
}
Add-Operation 'open' @('kind', 'drive', 'components')
Add-Operation 'open' @('kind', 'drive', 'components', 'testFault')
Add-Operation 'open' @('kind', 'parent', 'name')
Add-Operation 'open' @('kind', 'parent', 'name', 'testFault')
Add-Operation 'metadata' @('parent', 'name')
Add-Operation 'query-name' @('parent', 'name')
Add-Operation 'query-routing-name' @('parent', 'name')
Add-Operation 'compare-control-name' @('name', 'control')
Add-Operation 'stat' @('anchor')
Add-Operation 'list' @('anchor')
Add-Operation 'list-next' @('cursor')
Add-Operation 'read' @('anchor', 'maxBytes', 'links')
Add-Operation 'read' @('anchor', 'maxBytes', 'links', 'expected')
Add-Operation 'read-next' @('cursor')
Add-Operation 'release' @('anchor')
Add-Operation 'verify' @()
Add-Operation 'verify-next' @('cursor')
Add-Operation 'close' @()${
    queryScratch || privateState
      ? ""
      : String.raw`
Add-Operation 'verify-next' @('cursor', 'budget')
Add-Operation 'recheck-reads' @('anchors')`
  }
${providerImage ? "Add-Operation 'provider-image-bind' @('anchor')" : ""}
if (${queryScratch ? "$true" : "$false"}) {
  Add-Operation 'query-generation' @()
  Add-Operation 'bind-owned-package' @('handle', 'path', 'volume', 'fileId', 'creationTime', 'links')
  Add-Operation 'open-owned-package' @('kind', 'parent', 'name')
  Add-Operation 'create-scratch' @('kind', 'parent', 'name')
  Add-Operation 'create-stock-seal' @('kind', 'parent', 'name', 'sid')
  Add-Operation 'reopen-stock-seal' @('kind', 'parent', 'name')
  Add-Operation 'stock-seal-guard' @('budget')
  Add-Operation 'sample-stock-before-release' @()
  Add-Operation 'verify-retired-stock' @()
  Add-Operation 'stock-seal-proof' @()
  Add-Operation 'finish-stock-seal' @('budget')
  Add-Operation 'write-scratch' @('anchor', 'length')
  Add-Operation 'verify-image-source' @('anchor')
  Add-Operation 'package-bind' @('parent', 'members', 'budget')
  Add-Operation 'package-list-batch' @('members', 'budget')
  Add-Operation 'package-held' @('members', 'budget')
  Add-Operation 'cancel-package-listings' @()
  Add-Operation 'skip-package-work' @()
  Add-Operation 'package-root' @('anchor')
  Add-Operation 'package-root' @('anchor', 'owned')
  Add-Operation 'package-guards' @('budget')
  Add-Operation 'complete-package-collection' @('anchor', 'budget')
  Add-Operation 'retire-package-guards' @('budget')
  Add-Operation 'finish-package-guards' @('budget')
}
${
  stockFixture === "sample"
    ? String.raw`
Add-Operation 'prove-stock-read-only-mapping' @('anchor')
Add-Operation 'stock-seal-readback' @('anchor', 'maxBytes', 'links')
`
    : ""
}
${privateState ? STATE_OPERATIONS : ""}
$Escapes = @{ 34 = [char]34; 92 = [char]92; 47 = [char]47; 98 = [char]8; 102 = [char]12; 110 = [char]10; 114 = [char]13; 116 = [char]9 }
# Each anchor id maps to its kind and its chain of handle entries from the
# drive root. An entry is reference-counted by the anchors whose chains hold
# it and records its parent entry, the name opened relative to that parent
# (the drive root's absolute NT name), its DOS path and its identity.
$Anchors = [Collections.Generic.Dictionary[long, object]]::new()
$Entries = [Collections.Generic.List[object]]::new()
$Listings = [Collections.Generic.Dictionary[long, object]]::new()
$Reads = [Collections.Generic.Dictionary[long, object]]::new()
$Verifications = [Collections.Generic.Dictionary[long, object]]::new()
$Parse = @{ text = ''; length = 0; index = 0 }
$Sequence = @{ next = [long]1; anchor = [long]1; listing = [long]1 }
$PackageCustody = @{ handle = $Zero; binding = $null; anchor = $null }
${
  providerImage
    ? String.raw`# Deny-write image handles by anchor id, closed only at session retirement.
$ProviderImages = [Collections.Generic.Dictionary[long, object]]::new()
$ProviderImage = @{ owners = $null }`
    : ""
}

function Assert-Layout {
  # FILE_ID_EXTD_DIR_INFO starts with six DWORDs, six LARGE_INTEGERs and FILE_ID_128.
  $directoryNameOffset = 6 * 4 + 6 * 8 + 16
  if ($P -ne 8 -or
    (6 * $P) -ne $Sizes.ObjectAttributes -or
    (2 * $P) -ne $Sizes.UnicodeString -or
    (2 * $P) -ne $Sizes.IoStatusBlock -or
    (4 * 8 + 8) -ne $Sizes.BasicInfo -or
    (2 * 8 + 8) -ne $Sizes.StandardInfo -or
    (8 + 16) -ne $Sizes.IdInfo -or
    $directoryNameOffset -ne $Sizes.DirectoryNameOffset -or
    $directoryNameOffset -ne $Sizes.BothShortLengthOffset -or
    ($directoryNameOffset + 2) -ne $Sizes.BothShortNameOffset -or
    ($Sizes.BothShortNameOffset + 12 * 2) -ne $Sizes.BothNameOffset -or
    (3 * $P + 2 * 4) -ne $Sizes.Overlapped -or
    (2 * 4 + 2 * 8) -ne $Sizes.StreamNameOffset) {
    throw 'Unexpected x64 structure layout.'
  }
}

# Ordinal, so ignorable code units such as U+0000 never compare equal.
function Test-Same($Left, [string]$Right) {
  return ($Left -is [string] -and [string]::Equals($Left, $Right, [StringComparison]::Ordinal))
}

function Send-Line([string]$Json) {
  ${
    measure
      ? String.raw`
  $QueryWork = $QueryMeasurement.pending
  if ($null -ne $QueryWork) {
    $measurement = '{"id":' + [string]$QueryWork.id + ',"type":"query-work"'
    foreach ($field in @(${QUERY_WORK_FIELDS.map((field) => `'${field}'`).join(", ")})) {
      $measurement += ',"' + $field + '":' + [string]$QueryWork[$field]
    }
    $Writer.WriteLine($measurement + '}')
    $QueryMeasurement.pending = $null
  }`
      : ""
  }
  $Writer.WriteLine($Json)
  $Writer.Flush()
}
${measure ? "$QueryMeasurement = @{ pending = $null }" : ""}

function Send-Refused([string]$Reason) {
  Send-Line ('{"type":"refused","stage":"host","error":0,"reason":"' + $Reason + '"}')
  $State.code = 0
}

# A refused request leaves the host running and its exit code unchanged.
function Send-Refusal($Id, [string]$Reason, $Anchor = $null, $Steps = $null) {
  $binding = if ($null -eq $Anchor) { '' } else { ',"anchor":' + [string]$Anchor }
  if ($null -ne $Steps) { $binding += ',"steps":' + [string]$Steps }
  Send-Line ('{"id":' + [string]$Id + ',"type":"refused","reason":"' + $Reason + '"' + $binding + '}')
}

function Close-Held {
  ${
    queryScratch
      ? String.raw`
  $stockFailure = Close-StockWatches ([Diagnostics.Stopwatch]::StartNew()) 2000
  $failure = Close-PackageResources
  if ($null -ne $stockFailure) { return $stockFailure }
  `
      : "$failure = $null"
  }
  if ($null -ne $failure) { return $failure }
  foreach ($verification in $Verifications.Values) { Reset-VerificationRead $verification }
  $Verifications.Clear()
  ${
    privateState
      ? String.raw`
  foreach ($reread in $SealedRereads.Values) { Reset-VerificationRead $reread }
  $SealedRereads.Clear()`
      : ""
  }
  foreach ($read in $Reads.Values) { $read.hash.Dispose() }
  $Reads.Clear()
  foreach ($cursor in @($Listings.Keys)) {
    if (-not $Listings[$cursor].package) { $null = Close-ListingCursor $cursor $false }
  }
  ${
    queryScratch
      ? String.raw`
  $failure = Close-StockAnchors
  if ($null -ne $failure) { return $failure }
  `
      : ""
  }
  ${
    providerImage
      ? String.raw`
  foreach ($image in $ProviderImages.Values) {
    if ($image.handle -eq $Zero) { continue }
    $call = Invoke-Native CloseHandle $image.handle
    $image.handle = $Zero
    if ($call[0] -eq 0) { $failure = 'provider-image-close' }
  }
  $ProviderImages.Clear()
  `
      : ""
  }
  foreach ($entry in $Entries) {
    if (-not $entry.package -and $entry.handle -ne $Zero) { Close-Native $entry.handle }
  }
  $Entries.Clear()
  $Anchors.Clear()
  return $failure
}

# Returns one LF-terminated line without its LF, or $null for EOF at a line
# boundary. The strict decoder throws on invalid UTF-8.
function Read-Request {
  $chars = [Text.StringBuilder]::new()
  $bytes = 0
  while ($true) {
    $c = ${queryScratch ? "if ($chars.Length -eq 0) { Read-PackageInput } else { $Reader.Read() }" : "$Reader.Read()"}
    ${queryScratch ? "if ($chars.Length -eq 0 -and $c -eq 33) { Complete-LatePackageCancel; continue }" : ""}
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

# The grammar shared with the client's assertComponent.
function Assert-Component($Value) {
  if ($Value -isnot [string] -or $Value.Length -lt 1 -or $Value.Length -gt 255 -or
    (Test-Same $Value '.') -or (Test-Same $Value '..') -or
    $Value -cmatch '[\\/:*?"<>|\x00-\x1F]' -or $Value -cmatch '[. ]\z' -or
    $ReservedDevice.IsMatch($Value.Split([char]46)[0].TrimEnd([char]32))) {
    throw 'Invalid path component.'
  }
}

function Get-Anchor($Id, $Kind) {
  if ($Id -isnot [long] -or -not $Anchors.ContainsKey($Id)) { throw 'Unknown anchor.' }
  $anchor = $Anchors[$Id]
  if ($null -ne $Kind -and -not (Test-Same $anchor.kind $Kind)) { throw 'Unexpected anchor kind.' }
  return $anchor
}

function Get-Leaf($Anchor) {
  return $Anchor.chain[$Anchor.chain.Count - 1]
}

function Get-Listing($Cursor) {
  if ($Cursor -isnot [long] -or -not $Listings.ContainsKey($Cursor)) { throw 'Unknown listing cursor.' }
  return $Listings[$Cursor]
}

function Get-Read($Cursor) {
  if ($Cursor -isnot [long] -or -not $Reads.ContainsKey($Cursor)) { throw 'Unknown read cursor.' }
  return $Reads[$Cursor]
}

function Get-Verification($Cursor) {
  if ($Cursor -isnot [long] -or -not $Verifications.ContainsKey($Cursor)) { throw 'Unknown verification cursor.' }
  return $Verifications[$Cursor]
}

# The keys must equal one of the operation's exact ordinal sets, the id must
# be the next one in sequence, and every value must have its type and range.
function Assert-Request($Request) {
  $operation = $Request['type']
  if ($operation -isnot [string] -or -not $Operations.ContainsKey($operation)) { throw 'Unknown request type.' }
  # Methods, since a request key such as Count or Keys would shadow the
  # dictionary's properties.
  $count = $Request.get_Count()
  $matched = $false
  foreach ($fields in $Operations[$operation]) {
    if ($fields.Count -ne $count) { continue }
    $matched = $true
    foreach ($key in $Request.get_Keys()) {
      if (-not $fields.Contains($key)) { $matched = $false }
    }
    if ($matched) { break }
  }
  if (-not $matched) { throw 'Unexpected request fields.' }
  $id = $Request['id']
  if ($id -isnot [long] -or $id -ne $Sequence.next) { throw 'Out-of-sequence request.' }
  $Sequence.next += 1
  if ($Request.Contains('kind')) {
    $kind = $Request['kind']
    if (-not (Test-Same $kind 'directory') -and -not (Test-Same $kind 'file')) { throw 'Invalid kind.' }
  }
  if ($Request.Contains('drive')) {
    $drive = $Request['drive']
    if ($drive -isnot [string] -or $drive -cnotmatch '^[A-Z]\z') { throw 'Invalid drive.' }
  }
  if ($Request.Contains('components')) {
    $components = $Request['components']
    if ($components -isnot [string[]]) { throw 'Invalid components.' }
    foreach ($component in $components) { Assert-Component $component }
  }
  if ($Request.Contains('name')) { Assert-Component $Request['name'] }
  if ($Request.Contains('control')) { Assert-Component $Request['control'] }
  if ($Request.Contains('parent')) { $null = Get-Anchor $Request['parent'] 'directory' }
  if (Test-Same $operation 'list') {
    $null = Get-Anchor $Request['anchor'] 'directory'
  }
  elseif ($operation -cin @('read', 'stock-seal-readback')) {
    $null = Get-Anchor $Request['anchor'] 'file'
    $maxBytes = $Request['maxBytes']
    if ($maxBytes -isnot [long] -or $maxBytes -gt 9007199254740991L) { throw 'Invalid read limit.' }
    $links = $Request['links']
    if (-not (Test-Same $links 'single') -and -not (Test-Same $links 'any')) { throw 'Invalid link policy.' }
    if ($Request.Contains('expected')) {
      $expected = $Request['expected']
      if ($expected -isnot [string] -or $expected -cnotmatch '^[0-9a-f]{64}\z') {
        throw 'Invalid selecting observation digest.'
      }
    }
  }
  elseif ($Request.Contains('anchor') -and $operation -cne 'state-seal') {
    $null = Get-Anchor $Request['anchor'] $null
  }
  if ($Request.Contains('owned')) { $null = Get-Anchor $Request['owned'] 'directory' }
  if ($operation -cin @('create-stock-seal', 'reopen-stock-seal')) {
    if ($Request['kind'] -cne 'file' -or $Request['name'] -cnotin @(${STOCK_DLL_NAMES_SCRIPT}) -or
        ($operation -ceq 'create-stock-seal' -and ($Request['sid'] -isnot [string] -or
          $Request['sid'] -cnotmatch '^S-1-15-2-(?:[0-9]{1,10}-){6}[0-9]{1,10}\z'))) {
      throw 'Invalid stock seal request.'
    }
  }
  if ($operation -cin @('stock-seal-guard', 'finish-stock-seal') -and
      ($Request['budget'] -isnot [long] -or $Request['budget'] -lt 1 -or $Request['budget'] -gt 10000)) {
    throw 'Invalid stock seal budget.'
  }
  if ($operation -in @('package-guards', 'complete-package-collection', 'retire-package-guards', 'finish-package-guards') -and
      ($Request['budget'] -isnot [long] -or $Request['budget'] -lt 1 -or $Request['budget'] -gt 10000)) {
    throw 'Invalid package guard budget.'
  }
  if ($operation -in @('package-bind', 'package-list-batch', 'package-held') -and
      ($Request['budget'] -isnot [long] -or $Request['budget'] -lt 1 -or $Request['budget'] -gt ${PACKAGE_SLICE_MS})) {
    throw 'Invalid package work budget.'
  }
  if (Test-Same $operation 'list-next') {
    $listing = Get-Listing $Request['cursor']
    if ($listing.package) { throw 'Package listing requires a bound batch continuation.' }
  }
  if (Test-Same $operation 'read-next') { $null = Get-Read $Request['cursor'] }
  if (Test-Same $operation 'verify-next') { $null = Get-Verification $Request['cursor'] }${
    queryScratch || privateState
      ? ""
      : String.raw`
  if ($Request.Contains('budget') -and
      ($Request['budget'] -isnot [long] -or $Request['budget'] -lt 1 -or $Request['budget'] -gt ${VERIFY_BATCH_MS})) {
    throw 'Invalid verification budget.'
  }
  if (Test-Same $operation 'recheck-reads') {
    $ids = $Request['anchors']
    if ($ids -isnot [string[]] -or $ids.Length -lt 1 -or $ids.Length -gt ${RECHECK_BATCH}) { throw 'Invalid read recheck.' }
    $seen = [Collections.Generic.HashSet[long]]::new()
    foreach ($text in $ids) {
      if ($text -cnotmatch '^[1-9][0-9]{0,15}\z') { throw 'Invalid read recheck.' }
      $anchorId = [long]::Parse($text, [Globalization.NumberStyles]::None, $Invariant)
      if (-not $seen.Add($anchorId) -or $null -eq (Get-Leaf (Get-Anchor $anchorId 'file')).readRecord) {
        throw 'Invalid read recheck.'
      }
    }
  }`
  }
  if ($Request.Contains('testFault')) {
    $fault = $Request['testFault']
    if (-not (Test-Same $Request['kind'] 'file') -or
      (-not (Test-Same $fault 'share-delete') -and -not (Test-Same $fault 'rebound-name') -and
        -not (Test-Same $fault 'verify-bytes') -and -not (Test-Same $fault 'verify-growth'))) { throw 'Invalid test fault.' }
  }
}

function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]([long]$Marshal::ReadInt32($Pointer, $Offset) -band 0xFFFFFFFFL)
}

# Opens one name relative to the parent entry's handle, or the drive root's
# absolute NT name without a parent, case-insensitively and without following
# a reparse point. Returns the handle, or null with the NTSTATUS.
function Open-Native($Parent, [string]$Name, [uint32]$Access, [uint32]$Share, [uint32]$Options,
    [uint32]$Disposition = 1, [IntPtr]$Security = [IntPtr]::Zero) {
  ${queryScratch ? "Assert-PackageWork" : ""}
  $size = $OpenZeros.Length
  $buffer = $Marshal::AllocHGlobal($size)
  $text = $Marshal::StringToHGlobalUni($Name)
  try {
    $Marshal::Copy($OpenZeros, 0, $buffer, $size)
    $unicode = [IntPtr]::Add($buffer, $Sizes.ObjectAttributes)
    $status = [IntPtr]::Add($unicode, $Sizes.UnicodeString)
    $handle = [IntPtr]::Add($status, $Sizes.IoStatusBlock)
    $Marshal::WriteInt16($unicode, 0, [int16]($Name.Length * 2))
    $Marshal::WriteInt16($unicode, 2, [int16]($Name.Length * 2))
    $Marshal::WriteIntPtr($unicode, 8, $text)
    $Marshal::WriteInt32($buffer, 0, $Sizes.ObjectAttributes)
    if ($null -ne $Parent) { $Marshal::WriteIntPtr($buffer, 8, $Parent.handle) }
    $Marshal::WriteIntPtr($buffer, 16, $unicode)
    # OBJ_CASE_INSENSITIVE
    $Marshal::WriteInt32($buffer, 24, 0x40)
    $Marshal::WriteIntPtr($buffer, 32, $Security)
    # FILE_OPEN normally, FILE_CREATE for a new projection entry.
    $code = [long]$FileOpenNative::NtCreateFile($handle, $Access, $buffer, $status, $Zero,
      [uint32]0, $Share, $Disposition, $Options, $Zero, [uint32]0)
    # NT_SUCCESS
    if ($code -lt 0x80000000L) {
      $opened = $Marshal::ReadIntPtr($handle)
      # FILE_CREATED is the only success accepted for an exclusive create.
      if ($Disposition -eq 2 -and $Marshal::ReadInt64($status, 8) -ne 2) {
        Close-Native $opened
        throw 'Projection creation receipt mismatch.'
      }
      return @{ handle = $opened; status = $code }
    }
    return @{ handle = $null; status = $code }
  } finally {
    $Marshal::FreeHGlobal($text)
    $Marshal::FreeHGlobal($buffer)
  }
}

function Get-OpenRefusal([long]$Status) {
  if ($MissingStatuses -contains $Status) { return 'missing' }
  if ($KindStatuses -contains $Status) { return 'kind' }
  ${privateState ? "if ($Status -eq 0xC0000035L) { return 'exists' }" : ""}
  ${
    privateState
      ? String.raw`
  if ($Status -eq 0xC0000043L) { return 'sharing' }
  if ($Status -eq 0xC0000056L) { return 'retiring' }
  `
      : ""
  }
  return 'denied'
}

function Read-Information([IntPtr]$Handle, [uint32]$Class, [IntPtr]$Buffer, [uint32]$Size) {
  ${queryScratch ? "Assert-PackageWork" : ""}
  if ($FileInformationNative::GetFileInformationByHandleEx($Handle, $Class, $Buffer, $Size) -eq 0) {
    throw 'File information is unavailable.'
  }
}

function Format-FileId([IntPtr]$Pointer, [int]$Offset) {
  # FILE_ID_128 is a little-endian integer; write its most significant digit first.
  $bytes = [byte[]]::new(16)
  $Marshal::Copy([IntPtr]::Add($Pointer, $Offset), $bytes, 0, 16)
  [Array]::Reverse($bytes)
  return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Get-Kind([uint32]$Attributes) {
  # FILE_ATTRIBUTE_REPARSE_POINT, then FILE_ATTRIBUTE_DIRECTORY.
  if (($Attributes -band 0x400) -ne 0) { return 'reparse' }
  if (($Attributes -band 0x10) -ne 0) { return 'directory' }
  return 'file'
}

# Queries FileBasicInfo, FileStandardInfo and FileIdInfo into the host buffer.
# Returns attributes, volume, fileIdLow, fileIdHigh, links, size, creation,
# last-write, change and last-access time. Signed reads retain every bit of
# the volume serial and FILE_ID_128. A negative signed LARGE_INTEGER among the
# wire fields throws, so dispatch fails.
function Read-RawObservation([IntPtr]$Handle) {
  $basic = $ObservationBuffer
  $standard = [IntPtr]::Add($basic, $Sizes.BasicInfo)
  $identity = [IntPtr]::Add($standard, $Sizes.StandardInfo)
  Read-Information $Handle 0 $basic $Sizes.BasicInfo
  Read-Information $Handle 1 $standard $Sizes.StandardInfo
  Read-Information $Handle 18 $identity $Sizes.IdInfo
  $raw = [long[]]@(
    ([long]$Marshal::ReadInt32($basic, 32) -band 0xFFFFFFFFL), $Marshal::ReadInt64($identity, 0),
    $Marshal::ReadInt64($identity, 8), $Marshal::ReadInt64($identity, 16),
    ([long]$Marshal::ReadInt32($standard, 16) -band 0xFFFFFFFFL), $Marshal::ReadInt64($standard, 8),
    $Marshal::ReadInt64($basic, 0), $Marshal::ReadInt64($basic, 16), $Marshal::ReadInt64($basic, 24),
    $Marshal::ReadInt64($basic, 8))
  if ($raw[5] -lt 0 -or $raw[6] -lt 0 -or $raw[7] -lt 0 -or $raw[8] -lt 0) {
    throw 'Negative file information.'
  }
  return ,$raw
}

function Format-Unsigned([long]$Value) {
  return [BitConverter]::ToUInt64([BitConverter]::GetBytes($Value), 0).ToString('x16', $Invariant)
}

# Builds the wire observation from a raw observation.
function Format-Observation([long[]]$Raw, [switch]$CaptureStateBinding) {
  $attributes = [uint32]$Raw[0]
  $kind = Get-Kind $attributes
  $volume = Format-Unsigned $Raw[1]
  # FILE_ID_128 is a little-endian integer; write its most significant half first.
  $fileId = (Format-Unsigned $Raw[3]) + (Format-Unsigned $Raw[2])
  $links = $Raw[4].ToString($Invariant)
  $creationTime = $Raw[6].ToString($Invariant)
  $json = '{"kind":"' + $kind + '","volume":"' + $volume + '","fileId":"' + $fileId +
    '","links":"' + $links + '","size":"' + $Raw[5].ToString($Invariant) +
    '","creationTime":"' + $creationTime +
    '","lastWriteTime":"' + $Raw[7].ToString($Invariant)
  $changeTime = $Raw[8].ToString($Invariant)
  $attributeJson = '","attributes":' + $attributes.ToString($Invariant) + '}'
  $shared = $json + $attributeJson
  $json += '","changeTime":"' + $changeTime + $attributeJson
  $observation = @{
    kind = $kind; volume = $volume; fileId = $fileId; links = $links; size = $Raw[5]
    creationTime = $creationTime; attributes = $attributes; json = $json; raw = $Raw
    ${queryScratch ? "shared = $shared; changeTime = $changeTime; lastAccessTime = $Raw[9].ToString($Invariant)" : ""}
  }
  if ($CaptureStateBinding) {
    $observation.stateBinding = @{
      volume = $Raw[1]
      fileIdLow = $Raw[2]
      fileIdHigh = $Raw[3]
      kindBits = $attributes -band 0x410 # DIRECTORY and REPARSE_POINT
      creationTime = $Raw[6]
    }
  }
  return $observation
}

# Queries a wire observation.
function Get-Observation([IntPtr]$Handle, [switch]$CaptureStateBinding) {
  return (Format-Observation (Read-RawObservation $Handle) -CaptureStateBinding:$CaptureStateBinding)
}

# The same non-reparse volume and FileId as the Open-Entry entry's raw identity.
function Test-RawIdentity($Entry, [long[]]$Raw) {
  return (($Raw[0] -band 0x400) -eq 0 -and $Raw[1] -eq $Entry.raw[1] -and
    $Raw[2] -eq $Entry.raw[2] -and $Raw[3] -eq $Entry.raw[3])
}

# Compares exactly the fields the wire observation encodes, so last-access
# time stays excluded.
function Test-SameObservation([long[]]$Left, [long[]]$Right) {
  for ($i = 0; $i -lt 9; $i++) {
    if ($Left[$i] -ne $Right[$i]) { return $false }
  }
  return $true
}

function Get-FileSystem([IntPtr]$Handle) {
  # MAX_PATH + 1 characters.
  $buffer = $Marshal::AllocHGlobal(522)
  try {
    $call = Invoke-Native GetVolumeInformationByHandleW $Handle $Zero 0 $Zero $Zero $Zero $buffer 261
    if ($call[0] -eq 0) { throw 'Volume information is unavailable.' }
    return $Marshal::PtrToStringUni($buffer)
  } finally {
    $Marshal::FreeHGlobal($buffer)
  }
}

# The normalized DOS final path must equal the recorded path, comparing only
# the drive letter case-insensitively. The first attempt uses the host buffer;
# a longer path retries once in a temporary buffer.
function Test-FinalPath([IntPtr]$Handle, [string]$Path) {
  $capacity = $FinalPathCapacity
  for ($attempt = 0; $attempt -lt 2; $attempt++) {
    ${queryScratch ? "Assert-PackageWork" : ""}
    $buffer = $FinalPathBuffer
    if ($attempt -gt 0) { $buffer = $Marshal::AllocHGlobal($capacity * 2) }
    try {
      # FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
      $length = [long]$Kernel32Native::GetFinalPathNameByHandleW($Handle, $buffer, [uint32]$capacity, [uint32]0)
      if ($length -eq 0) { throw 'Final path is unavailable.' }
      if ($length -lt $capacity) {
        $final = $Marshal::PtrToStringUni($buffer, [int]$length)
        if (-not $final.StartsWith('\\?\', [StringComparison]::Ordinal)) { return $false }
        $final = $final.Substring(4)
        return ($final.Length -eq $Path.Length -and
          [string]::Equals($final.Substring(0, 1), $Path.Substring(0, 1), [StringComparison]::OrdinalIgnoreCase) -and
          [string]::Equals($final.Substring(1), $Path.Substring(1), [StringComparison]::Ordinal))
      }
      # The required size, including the terminating null.
      $capacity = [int]$length
    } finally {
      if ($attempt -gt 0) { $Marshal::FreeHGlobal($buffer) }
    }
  }
  throw 'Final path is unavailable.'
}

function Test-Identity($Entry, $Observation) {
  return (-not (Test-Same $Observation.kind 'reparse') -and
    (Test-Same $Observation.volume $Entry.volume) -and (Test-Same $Observation.fileId $Entry.fileId))
}

# Opens one held component and adds it to the acquired list at once. Returns
# the entry, or a refusal reason.
function Open-Entry($Parent, [string]$Name, [string]$Path, [bool]$Directory, [bool]$ShareDelete, $Acquired,
    [bool]$Create = $false, [IntPtr]$Security = [IntPtr]::Zero, [bool]$Package = $false,
    [uint32]$WriteAccess = 0, [bool]$ProtectState = $false, [string]$Stock = '') {
  if ($Directory) { $access = $DirectoryAccess; $options = $OpenOptions -bor 0x1 }
  else { $access = $FileAccess; $options = $OpenOptions -bor 0x40 }
  # Foreign package files carry identity evidence only. Attribute and
  # security access do not participate in the ordinary file share checks.
  ${privateState ? "$access = $access -bor 0x20000 # READ_CONTROL" : ""}
  if ($Package -and -not $Directory) { $access = [uint32]0x120080 }
  if ($ShareDelete) { $share = $ShareAll } else { $share = $ShareHeld }
  if ($ProtectState -or ($WriteAccess -band 6) -ne 0) { $share = [uint32]1 } # FILE_SHARE_READ
  $disposition = 1
  if ($Create) {
    $disposition = 2
    if (-not $Directory) { $access = $access -bor 2 } # FILE_WRITE_DATA
  }
  $access = $access -bor $WriteAccess
  if ($Package) { $options = $options -bor 0x100 } # FILE_COMPLETE_IF_OPLOCKED
  if ($Stock -ceq 'writer') { $share = 0; $access = $access -bor 0x20000 }
  if ($Stock -ceq 'reader') { $share = 1; $access = 0x1200a9 }
  $opened = Open-Native $Parent $Name $access $share $options $disposition $Security
  if ($null -eq $opened.handle) {
    if ($Stock.Length -ne 0) { return @{ stockOpenFailure = [uint32]$opened.status } }
    if ($Package) { return @{ nativeOpenFailure = [uint32]$opened.status } }
    return (Get-OpenRefusal $opened.status)
  }
  $entry = @{
    handle = $opened.handle; refs = 0; parent = $Parent; name = $Name; path = $Path
    volume = $null; fileId = $null; links = $null; raw = $null; observation = $null; fault = $null; readRecord = $null
    scratch = $Create; protectedImageSource = $false; providerImageSource = $false
    package = $Package; stockSeal = $Stock.Length -ne 0
  }
  $Acquired.Add($entry)
  if ($Package -and $opened.status -ne 0) { return @{ nativeOpenFailure = [uint32]$opened.status } }
  if ($Stock.Length -ne 0 -and $opened.status -ne 0) { return @{ stockOpenFailure = [uint32]$opened.status } }
  if ($null -eq $Parent -and -not [string]::Equals((Get-FileSystem $entry.handle), 'NTFS', [StringComparison]::Ordinal)) { return 'file-system' }
  $observation = Get-Observation $entry.handle${privateState ? " -CaptureStateBinding" : ""}
  if (Test-Same $observation.kind 'reparse') { return 'reparse-point' }
  if ($null -ne $Parent -and -not (Test-Same $observation.volume $Parent.volume)) { return 'volume' }
  if (-not (Test-FinalPath $entry.handle $Path)) { return 'alias' }
  $entry.kind = $observation.kind
  $entry.volume = $observation.volume
  $entry.fileId = $observation.fileId
  $entry.creationTime = $observation.creationTime
  $entry.links = $observation.links
  $entry.raw = $observation.raw
  $entry.observation = $observation.json
  ${privateState ? "$entry.stateBinding = $observation.stateBinding" : ""}
  return $entry
}

function Join-Component([string]$Path, [string]$Name) {
  if ($Path.EndsWith('\', [StringComparison]::Ordinal)) { return $Path + $Name }
  return $Path + '\' + $Name
}

${
  queryScratch
    ? String.raw`
function Send-QueryGeneration($Request) {
  $times = $Marshal::AllocHGlobal(32)
  try {
    $call = Invoke-Native GetProcessTimes ([IntPtr](-1)) $times ([IntPtr]::Add($times, 8)) ([IntPtr]::Add($times, 16)) ([IntPtr]::Add($times, 24))
    if ($call[0] -eq 0) { throw 'Query filesystem generation is unproved.' }
    $created = [BitConverter]::ToUInt64([BitConverter]::GetBytes($Marshal::ReadInt64($times)), 0)
    Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"query-generation","pid":' + [string]$PID +
      ',"bootSequence":' + [string]$boot.bootSequence + ',"creationTime":"' + [string]$created + '"}')
  } finally { $Marshal::FreeHGlobal($times) }
}

function Test-OwnedPackage($Observed, $Binding) {
  return ((Test-Same $Observed.kind 'directory') -and (Test-Same $Observed.volume $Binding.volume) -and
    (Test-Same $Observed.fileId $Binding.fileId) -and (Test-Same $Observed.creationTime $Binding.creationTime) -and
    (Test-Same $Observed.links $Binding.links))
}

function Bind-OwnedPackage($Request) {
  if ($PackageCustody.handle -ne $Zero -or $null -ne $PackageGuardState.root -or
      $Request['handle'] -isnot [string] -or $Request['handle'] -cnotmatch '^[1-9][0-9]{0,18}\z' -or
      $Request['path'] -isnot [string] -or
      $Request['path'] -cnotmatch '^[A-Za-z]:\\.*\\(?i:packages)\\runnerquery[0-9a-f]{32}\z') {
    throw 'Invalid owned package custody.'
  }
  $handle = [IntPtr][long]::Parse($Request['handle'], $Invariant)
  $binding = @{
    path = $Request['path']; volume = $Request['volume']; fileId = $Request['fileId']
    creationTime = $Request['creationTime']; links = $Request['links']
  }
  if (-not (Test-OwnedPackage (Get-Observation $handle) $binding) -or
      -not (Test-FinalPath $handle $binding.path)) { throw 'Owned package custody changed.' }

  # This is a reduced-access duplicate of the original file object. Only
  # process exit releases it, including on EOF and failed checked closure.
  $PackageCustody.handle = $handle
  $PackageCustody.binding = $binding
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"owned-package-bound"}')
}
`
    : ""
}

# Walks from the drive root, or from a held directory anchor, one component at
# a time. A refused walk closes every handle it acquired before replying.
function Open-Anchor($Request, [bool]$Create = $false) {
  $directory = Test-Same $Request['kind'] 'directory'
  $stock = switch -CaseSensitive ($Request['type']) {
    'create-stock-seal' { 'writer' }
    'reopen-stock-seal' { 'reader' }
    default { '' }
  }
  $fault = $Request['testFault']
  $owned = Test-Same $Request['type'] 'open-owned-package'
  $shareDelete = $owned -or (Test-Same $fault 'share-delete')
  $acquired = [Collections.Generic.List[object]]::new()
  $chain = [Collections.Generic.List[object]]::new()
  $result = $null
  $anchor = $null
  try {
    if ($Request.Contains('drive')) {
      $drive = $Request['drive']
      $names = $Request['components']
      $last = $names.Length
      $result = Open-Entry $null ('\??\' + $drive + ':\') ($drive + ':\') ($last -gt 0 -or $directory) ($last -eq 0 -and $shareDelete) $acquired
      for ($i = 0; $i -lt $last -and $result -isnot [string]; $i++) {
        $chain.Add($result)
        $leaf = $i -eq $last - 1
        $result = Open-Entry $result $names[$i] (Join-Component $result.path $names[$i]) ((-not $leaf) -or $directory) ($leaf -and $shareDelete) $acquired
      }
    } else {
      $parent = Get-Anchor $Request['parent'] 'directory'
      foreach ($held in $parent.chain) { $chain.Add($held) }
      $base = Get-Leaf $parent
      $name = $Request['name']
      $path = Join-Component $base.path $name
      if ($owned -and (-not $directory -or $null -eq $PackageCustody.binding -or
          $null -ne $PackageCustody.anchor -or -not (Test-Same $path $PackageCustody.binding.path))) {
        Send-Refusal $Request['id'] 'changed'
        return
      }
      $security = $Zero
      if ($Create) {
        # Stock creation checks the entire route in Start-StockSeal.
        if ($stock -cne 'writer' -and
            ($null -eq (Get-HeldObservation $base) -or -not (Test-NameBinding $base $base.name))) {
          Send-Refusal $Request['id'] 'changed'
          return
        }
        if (-not $base.scratch) {
          if (-not $directory -or $name -cnotmatch '^agent-runner-query-[0-9a-f]{32}\z') {
            Send-Refusal $Request['id'] 'denied'
            return
          }
        }
        ${
          queryScratch
            ? String.raw`
        if ($stock -ceq 'writer') {
          if ($StockSeal.prepared -or $StockSeal.images.ContainsKey($name)) { throw 'Duplicate or late stock seal.' }
          if ($null -eq $StockSeal.chain) {
            Start-StockSeal $parent $Request['sid']
            ${stockFixture === "reparse" ? "if ($null -eq $StockSeal.coverage) { Invoke-StockReparseControl }" : ""}
          }
          if ($null -ne $StockSeal.coverage) { Send-StockSealRefusal $Request['id']; return }
          if (-not [object]::ReferenceEquals($StockSeal.chain[$StockSeal.chain.Count - 1], $base) -or
              $StockSeal.sid -cne $Request['sid']) { throw 'Invalid stock seal route.' }
          $descriptor = $StockSeal.security
          ${
            stockFixture === "security"
              ? String.raw`
          if ($name -ceq '${STOCK_DLL_NAME}') {
            $descriptor = New-StockSealSecurity $Request['sid']
            $descriptor.DiscretionaryAcl.RemoveAce($descriptor.DiscretionaryAcl.Count - 1)
          }
          `
              : ""
          }
          $bytes = [byte[]]::new($descriptor.BinaryLength)
          $descriptor.GetBinaryForm($bytes, 0)
          $security = $Marshal::AllocHGlobal($bytes.Length)
          $Marshal::Copy($bytes, 0, $security, $bytes.Length)
        } else { $security = New-PrivateSecurity $directory }
        `
            : ""
        }
      }
      try {
        ${
          queryScratch
            ? String.raw`
        if ($stock -ceq 'reader') {
          $image = $StockSeal.images[$name]
          if ($null -eq $image -or -not $image.writerClosed -or $null -ne $image.reader -or
              -not [object]::ReferenceEquals($image.writer.parent, $base)) { throw 'Invalid stock seal reopen.' }
        }
        if ($stock -ceq 'reader' -and -not (Test-StockWriteDenials $image.writer)) {
          Set-StockSealFailure 'query-stock-seal-security' 13
          Send-StockSealRefusal $Request['id']
          return
        }
        `
            : ""
        }
        $result = Open-Entry $base $name $path $directory $shareDelete $acquired $Create $security -Stock $stock
      } finally {
        if ($security -ne $Zero) { $Marshal::FreeHGlobal($security) }
      }
    }
    ${
      queryScratch
        ? String.raw`
    if ($stock.Length -ne 0) {
      $stage = if ($stock -ceq 'writer') { 'query-stock-seal-create' } else { 'query-stock-seal-reopen' }
      if ($result -is [string] -or $result.ContainsKey('stockOpenFailure')) {
        $status = if ($result -is [string]) { 13 } else { $result.stockOpenFailure }
        Set-StockSealFailure $stage $status
        Send-StockSealRefusal $Request['id']
        return
      }
      if ($stock -ceq 'writer') {
        if ($result.kind -cne 'file' -or $result.links -cne '1' -or
            ($result.fileId -cnotmatch '^0000000000000000[0-9a-f]{16}\z' -or $StockSeal.identities.ContainsKey($result.fileId))) {
          Set-StockSealFailure $stage 13
          Send-StockSealRefusal $Request['id']
          return
        }
      } elseif ($null -eq (Get-StockReaderObservation $image $result)) {
        Set-StockSealFailure $stage 13
        Send-StockSealRefusal $Request['id']
        return
      }
    }
    if ($owned -and $result -isnot [string] -and -not (Test-OwnedPackage $result $PackageCustody.binding)) {
      $result = 'changed'
    }`
        : ""
    }
    if ($result -isnot [string]) {
      if (-not $shareDelete) { $result.fault = $fault }
      $chain.Add($result)
      foreach ($held in $chain) { $held.refs += 1 }
      foreach ($entry in $acquired) { $Entries.Add($entry) }
      $anchor = $Sequence.anchor
      $Sequence.anchor += 1
      $Anchors.Add($anchor, @{ kind = $Request['kind']; chain = $chain })
      ${
        queryScratch
          ? String.raw`
      # Provisional handles belong to $acquired until the verified anchor is registered.
      if ($stock -ceq 'writer') {
        $image = @{
          writer = $result; writerClosed = $false; reader = $null; createdSeen = $false
          record = $null; before = $null; terminal = $null
        }
        $StockSeal.images.Add($name, $image)
        $StockSeal.identities.Add($result.fileId, $image)
      } elseif ($stock -ceq 'reader') { $image.reader = $result }
      `
          : ""
      }
      if ($owned) { $PackageCustody.anchor = $anchor }
    }
  } finally {
    if ($null -eq $anchor) {
      foreach ($entry in $acquired) {
        ${
          queryScratch
            ? String.raw`
        if ($stock.Length -ne 0) { $null = Close-StockProbe $entry.handle; continue }
        `
            : ""
        }
        Close-Native $entry.handle
      }
    }
  }
  if ($result -is [string]) { Send-Refusal $Request['id'] $result; return }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"anchor","anchor":' + [string]$anchor + ',"observation":' + $result.observation + '}')
}

# Inspects one name with attribute-only access, full sharing and without
# following a reparse point, then closes it at once.
function Send-Metadata($Request) {
  $parent = Get-Leaf (Get-Anchor $Request['parent'] 'directory')
  $opened = Open-Native $parent $Request['name'] $ProbeAccess $ShareAll $ProbeOptions
  if ($null -ne $opened.handle) {
    try { $observation = (Get-Observation $opened.handle).json }
    finally { Close-Native $opened.handle }
  } elseif (Test-Same (Get-OpenRefusal $opened.status) 'missing') { $observation = 'null' }
  else { Send-Refusal $Request['id'] 'denied'; return }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"metadata","observation":' + $observation + '}')
}

function Get-HeldObservation($Entry) {
  $observation = Get-Observation $Entry.handle
  if (-not (Test-Identity $Entry $observation) -or -not (Test-FinalPath $Entry.handle $Entry.path)) {
    return $null
  }
  return $observation
}

# Get-HeldObservation's raw form, only for Open-Entry entries.
function Get-RawHeldObservation($Entry) {
  $raw = Read-RawObservation $Entry.handle
  if (-not (Test-RawIdentity $Entry $raw) -or -not (Test-FinalPath $Entry.handle $Entry.path)) {
    return $null
  }
  return ,$raw
}

function Send-Stat($Request) {
  $entry = Get-Leaf (Get-Anchor $Request['anchor'] $null)
  $observation = Get-HeldObservation $entry
  if ($null -eq $observation) { Send-Refusal $Request['id'] 'changed'; return }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"stat","observation":' + $observation.json + '}')
}

# Keep a cursor whose checked close failed so teardown can still own it.
function Close-ListingCursor([long]$Cursor, [bool]$Checked) {
  $listing = Get-Listing $Cursor
  if ($listing.package) { $listing.retiring = $true }
  ${queryScratch ? "if ($listing.package -and $listing.pending -ne $Zero) { $status = Stop-PackageListing $listing; if ($null -ne $status) { return $status } }" : ""}
  $result = Invoke-Native CloseHandle $listing.handle
  if ($Checked -and $result[0] -eq 0) { return $result[1] }
  $null = $Listings.Remove($Cursor)
}

function Remove-Listing([long]$Cursor, $Id, [bool]$Checked = ${queryScratch ? "$true" : "$false"}) {
  $status = Close-ListingCursor $Cursor $Checked
  if ($null -ne $status) {
    Send-PackageNativeRefusal $Id 'package-retirement' 'query-package-list-close' $status
    return $false
  }
  return $true
}

# Escape individual UTF-16 units outside safe ASCII, including lone surrogates.
function Format-ListingName([string]$Name) {
  return [Text.RegularExpressions.Regex]::Replace($Name, '[^\x20-\x7E]|["\\]', [Text.RegularExpressions.MatchEvaluator]{
    param($Match)
    return ('\u' + ([int]$Match.Value[0]).ToString('x4', $Invariant))
  })
}

function Send-ListingRefusal($Id, $Batch, [string]$Reason, $Stage = $null, $Status = $null, $CloseStatus = $null) {
  if ($null -ne $Batch) {
    Send-PackageListingRefusal $Id $Reason $Stage $Status $CloseStatus
  } elseif ($null -ne $Stage) {
    Send-PackageNativeRefusal $Id $Reason $Stage $Status $CloseStatus
  } else { Send-Refusal $Id $Reason }
}

function Send-ListingPage($Id, [long]$Cursor, $Page, [string]$Observation, $Batch, $Anchor) {
  if ($null -ne $Batch) {
    ${
      measure
        ? String.raw`
    if ($null -ne $QueryWork) {
      $QueryWork.listingPages += 1
      $QueryWork.listedEntries += $Page.Count
      if ($Observation -cne 'null') { $QueryWork.listedDirectories += 1 }
    }`
        : ""
    }
    $Batch.pages.Add(('{"parent":' + [string]$Anchor + ',"cursor":' + [string]$Cursor +
      ',"entries":[' + ($Page -join ',') + '],"observation":' + $Observation + '}'))
    return
  }
  $json = '{"id":' + [string]$Id + ',"type":"page","cursor":' + [string]$Cursor +
    ',"entries":[' + ($Page -join ',') + '],"observation":' + $Observation + '}'
  # Every unit in this frame is ASCII, so Length is also its UTF-8 byte count.
  if ($json.Length -gt $FrameLimit) { throw 'Listing page exceeds the frame limit.' }
  Send-Line $json
}

function Send-Listing($Id, [long]$Cursor, $Batch = $null) {
  $listing = Get-Listing $Cursor
  $capacity = if ($null -eq $Batch) { $DirectoryBufferSize } else { 4096 }
  $io = $Marshal::AllocHGlobal($Sizes.IoStatusBlock + $capacity)
  try {
    $buffer = [IntPtr]::Add($io, $Sizes.IoStatusBlock)
    $header = $Sizes.BothNameOffset
    do {
      $Marshal::WriteInt64($io, 0, 0x103)
      $Marshal::WriteInt64($io, 8, 0)
      # Use the same full FileId and DOS-name record as the literal query.
      if ($null -ne $Batch -and (Get-PackageTime) -le 0) {
        Send-ListingRefusal $Id $Batch 'package-deadline'
        return
      }
      $call = Invoke-Native NtQueryDirectoryFile $listing.handle $Zero $Zero $Zero $io $buffer $capacity 63 0 $Zero 0
      if ($null -ne $Batch -and $call[0] -eq 0x103) {
        $wait = Wait-PackageListing $listing ([ref]$io)
        if ($io -ne $Zero) {
          $call = @((Read-UInt32 $io 0))
        } else {
          $status = if ($wait[0] -eq 0xFFFFFFFFL) { $wait[1] } elseif ($wait[0] -eq 0) { 0x103 } else { $wait[0] }
          $closeStatus = Close-ListingCursor $Cursor $true
          Send-ListingRefusal $Id $Batch 'package-list' 'query-package-list-enumerate' $status $closeStatus
          return
        }
      }
      ${queryScratch ? "if ($listing.package -and $call[0] -eq 0) { Assert-PackageWork }" : ""}
      $count = $Marshal::ReadInt64($io, 8)
      $ended = $call[0] -eq 0x80000006L -or (-not $listing.started -and $call[0] -eq 0xC000000FL)
      $listing.started = $true
      if ($ended -and $count -eq 0) {
        ${
          privateState
            ? String.raw`
        if ($listing.ContainsKey('expected')) {
          $closeStatus = Close-ListingCursor $Cursor $true
          return ($null -eq $closeStatus -and $listing.expected.Count -eq 0 -and
            (Test-SameObservation $listing.entry.raw (Read-RawObservation $listing.entry.handle)))
        }
        `
            : ""
        }
        $closeStatus = Close-ListingCursor $Cursor ${queryScratch ? "$true" : "$false"}
        if ($null -ne $closeStatus) {
          Send-ListingRefusal $Id $Batch 'package-retirement' 'query-package-list-close' $closeStatus
          return
        }
        $terminal = Get-HeldObservation $listing.entry
        ${
          privateState
            ? String.raw`
        $stable = $null -ne $terminal -and
          (Test-QueryParent $listing.initial $terminal) -and
          (Test-StateChain (Get-Anchor $listing.anchor 'directory'))
        `
            : "$stable = $null -ne $terminal -and (Test-Same $terminal.json $listing.initial)"
        }
        if (-not $stable) {
          Send-ListingRefusal $Id $Batch 'changed'
        } else { Send-ListingPage $Id $Cursor @() $terminal.json $Batch $listing.anchor }
        return
      }
      # A terminal status carrying data is malformed, as is an invalid
      # count on a successful call. Neither is a native refusal.
      if ($listing.package -and -not $ended -and $call[0] -ne 0) {
        $closeStatus = Close-ListingCursor $Cursor $true
        Send-ListingRefusal $Id $Batch 'package-list' 'query-package-list-enumerate' $call[0] $closeStatus
        return
      }
      if ($call[0] -ne 0 -or $count -lt $header -or $count -gt $capacity) {
        throw 'Directory information is unavailable.'
      }

      $page = [Collections.Generic.List[string]]::new()
      $offset = 0
      do {
        $record = [IntPtr]::Add($buffer, $offset)
        $entry = Read-DirectoryNameRecord $record ($count - $offset)
        if ($null -eq $entry) { throw 'Invalid directory record.' }
        if (-not (Test-Same $entry.name '.') -and -not (Test-Same $entry.name '..')) {
          ${
            privateState
              ? String.raw`
          if ($listing.ContainsKey('expected')) {
            $member = $listing.expected[$entry.name]
            if ($null -eq $member -or $member.kind -cne (Get-Kind (Read-UInt32 $record 56)) -or
                $member.fileId -cne (Format-FileId $record 72)) { return $false }
            $null = $listing.expected.Remove($entry.name)
            $offset += $entry.next
            continue
          }
          `
              : ""
          }
          $listing.entryCount += 1
          if ($listing.entryCount -gt $ListingLimit) {
            if ($null -eq $Batch -and -not (Remove-Listing $Cursor $Id)) { return }
            Send-ListingRefusal $Id $Batch 'limit'
            return
          }
          $page.Add((Format-NameEntry $record $entry.name $entry.shortName))
        }
        $offset += $entry.next
      } while ($entry.next -ne 0)
    } while ($page.Count -eq 0)
    Send-ListingPage $Id $Cursor $page 'null' $Batch $listing.anchor
  } finally {
    if ($io -ne $Zero) { $Marshal::FreeHGlobal($io) }
  }
}

function Start-Listing($Request, $Batch = $null) {
  $Package = $null -ne $Batch
  $id = $Request['id']
  $anchor = $Request['anchor']
  $selected = Get-Anchor $anchor 'directory'
  $entry = Get-Leaf $selected
  ${
    privateState
      ? String.raw`
  if (-not (Test-StateChain $selected)) {
    Send-ListingRefusal $id $Batch 'changed'; return
  }
  `
      : ""
  }
  $initial = Get-HeldObservation $entry
  if ($null -eq $initial) { Send-ListingRefusal $id $Batch 'changed'; return }

  # Reopen the held leaf itself with a new enumeration position.
  if ($Package -and (Get-PackageTime) -le 0) { Send-ListingRefusal $id $Batch 'package-deadline'; return }
  $options = if ($Package) { 0x200101 } else { $OpenOptions -bor 0x1 }
  $opened = Open-Native $entry '' $DirectoryAccess $ShareHeld $options
  if ($null -eq $opened.handle -or ($Package -and $opened.status -ne 0)) {
    if ($null -ne $opened.handle) { $closeStatus = Close-PackageHandle $opened.handle }
    else { $closeStatus = $null }
    if (-not $Package) { throw 'Directory reopen failed.' }
    Send-ListingRefusal $id $Batch 'package-list' 'query-package-list-reopen' $opened.status $closeStatus
    return
  }
  $registered = $false
  $reason = 'changed'
  $closeStatus = $null
  $cursor = $Sequence.listing
  $Sequence.listing += 1
  try {
    if (Test-Identity $entry (Get-Observation $opened.handle)) {
      $Listings.Add($cursor, @{
        anchor = $anchor; entry = $entry; handle = $opened.handle; initial = ${privateState ? "$initial" : "$initial.json"}
        started = $false; entryCount = 0; package = $Package; retiring = $false; pending = $Zero
      })
      $registered = $true
    }
  } catch [OperationCanceledException] {
    if (-not $Package) { throw }
    $reason = 'package-deadline'
  } finally {
    if (-not $registered) {
      if ($Package) { $closeStatus = Close-PackageHandle $opened.handle }
      else { Close-Native $opened.handle }
    }
  }
  if (-not $registered) {
    if ($null -ne $closeStatus) {
      Send-PackageListingRefusal $id $reason $null $null $null @{
        stage = 'query-package-list-close'; status = $closeStatus
      }
    } else { Send-ListingRefusal $id $Batch $reason }
    return
  }
  Send-Listing $id $cursor $Batch
}

function Compare-OrdinalName([string]$Left, [string]$Right) {
  $leftText = $Marshal::StringToHGlobalUni($Left)
  $rightText = $Zero
  try {
    $rightText = $Marshal::StringToHGlobalUni($Right)
    $call = Invoke-Native CompareStringOrdinal $leftText $Left.Length $rightText $Right.Length 1
    if ($call[0] -lt 1 -or $call[0] -gt 3) { return $null }
    return ($call[0] -eq 2)
  } finally {
    $Marshal::FreeHGlobal($rightText)
    $Marshal::FreeHGlobal($leftText)
  }
}

# Delimit the comparison domain for absence-based control protection.
function Send-ControlComparison($Request) {
  $id = $Request['id']
  $name = $Request['name']
  $control = $Request['control']
  if ($name -cmatch '[^\x20-\x7E]' -or $control -cmatch '[^\x20-\x7E]') {
    Send-Refusal $id 'comparison'
    return
  }
  $equal = Compare-OrdinalName $name $control
  if ($null -eq $equal) { Send-Refusal $id 'comparison'; return }
  $json = 'false'
  if ($equal) { $json = 'true' }
  Send-Line ('{"id":' + [string]$id + ',"type":"control-comparison","equal":' + $json + '}')
}

${DIRECTORY_NAME_QUERY_SCRIPT}

# The raw mode compares an Open-Entry entry's raw identity.
function Test-NameBinding($Entry, [string]$Name, [switch]$Raw) {
  $opened = Open-Native $Entry.parent $Name $ProbeAccess $ShareAll $ProbeOptions
  if ($null -eq $opened.handle) { return $false }
  $closed = $true
  try {
    if ($Raw) { $bound = Test-RawIdentity $Entry (Read-RawObservation $opened.handle) }
    else { $bound = Test-Identity $Entry (Get-Observation $opened.handle) }
  }
  finally {
    ${
      queryScratch
        ? String.raw`
    if ($Entry['stockSeal']) { $closed = Close-StockProbe $opened.handle }
    else { $null = $Kernel32Native::CloseHandle($opened.handle) }
    `
        : "$null = $Kernel32Native::CloseHandle($opened.handle)"
    }
  }
  return ($bound -and $closed)
}

# A refusable caller receives false for a failed stream query. A malformed
# returned record still throws.
function Test-DefaultStream([IntPtr]$Handle, [switch]$Refusable) {
  $buffer = $StreamBuffer
  $Marshal::Copy($StreamZeros, 0, $buffer, $StreamBufferSize)
  # FileStreamInfo
  $result = $Kernel32Native::GetFileInformationByHandleEx($Handle, [uint32]7, $buffer, [uint32]$StreamBufferSize)
  $lastError = $Marshal::GetLastWin32Error()
  if ($result -eq 0) {
    # ERROR_MORE_DATA: the complete stream set cannot fit.
    if ($lastError -eq 234 -or $Refusable) { return $false }
    throw 'Stream information is unavailable.'
  }

  $header = $Sizes.StreamNameOffset
  $offset = 0
  $defaultOnly = $false
  do {
    $remaining = $StreamBufferSize - $offset
    if ($remaining -lt $header) { throw 'Truncated stream record.' }
    $record = [IntPtr]::Add($buffer, $offset)
    $next = Read-UInt32 $record 0
    $nameLength = Read-UInt32 $record 4
    if ($nameLength -eq 0 -or ($nameLength % 2) -ne 0 -or
      $nameLength -gt ($remaining - $header) -or
      ($next -ne 0 -and (($next % 8) -ne 0 -or $next -lt ($header + $nameLength) -or $next -gt ($remaining - $header)))) {
      throw 'Invalid stream record.'
    }
    if ($offset -eq 0 -and $next -eq 0) {
      $name = $Marshal::PtrToStringUni([IntPtr]::Add($record, $header), [int]($nameLength / 2))
      $defaultOnly = Test-Same $name '::$DATA'
    }
    $offset += [int]$next
  } while ($next -ne 0)
  return $defaultOnly
}

# Returns a refusal reason or the guarded raw observation.
function Get-RawReadGuard($Entry, [string]$Links, [string]$Name) {
  if (-not (Test-NameBinding $Entry $Name -Raw)) { return 'changed' }
  $raw = Get-RawHeldObservation $Entry
  if ($null -eq $raw) { return 'changed' }
  if (-not (Test-DefaultStream $Entry.handle)) { return 'streams' }
  if ((Test-Same $Links 'single') -and $raw[4] -ne 1) { return 'links' }
  return ,$raw
}

function Get-ReadGuard($Entry, [string]$Links, [string]$Name) {
  $guard = Get-RawReadGuard $Entry $Links $Name
  if ($guard -is [string]) { return $guard }
  return (Format-Observation $guard)
}

function Remove-Read([long]$Cursor) {
  $read = Get-Read $Cursor
  $null = $Reads.Remove($Cursor)
  $read.hash.Dispose()
}

function Send-ReadChunk($Id, [long]$Cursor, [byte[]]$Bytes, [string]$Observation, [string]$Digest) {
  ${measure ? "if ($null -ne $QueryWork) { $QueryWork.transferredBytes = $Bytes.Length }" : ""}
  Send-Line ('{"id":' + [string]$Id + ',"type":"chunk","cursor":' + [string]$Cursor +
    ',"data":"' + [Convert]::ToBase64String($Bytes) + '","observation":' + $Observation + ',"digest":' + $Digest + '}')
}

# The two offset DWORDs start at byte 16 and form a little-endian Int64.
function Read-At([IntPtr]$Handle, [IntPtr]$Buffer, [long]$Offset, [int]$Wanted, [IntPtr]$Overlapped, [IntPtr]$ByteCount) {
  $Marshal::Copy($OverlappedZeros, 0, $Overlapped, $Sizes.Overlapped)
  $Marshal::WriteInt64($Overlapped, 16, $Offset)
  $Marshal::WriteInt32($ByteCount, 0)
  $result = $Kernel32Native::ReadFile($Handle, $Buffer, [uint32]$Wanted, $ByteCount, $Overlapped)
  $lastError = $Marshal::GetLastWin32Error()
  if ($result -eq 0) {
    # ERROR_HANDLE_EOF
    if ($lastError -eq 38) { return 0 }
    throw 'File read failed.'
  }
  $count = $Marshal::ReadInt32($ByteCount)
  if ($count -lt 0 -or $count -gt $Wanted) { throw 'Invalid read byte count.' }
  return $count
}

function Complete-Digest($Hash) {
  $null = $Hash.TransformFinalBlock([byte[]]::new(0), 0, 0)
  return [BitConverter]::ToString($Hash.Hash).Replace('-', '').ToLowerInvariant()
}

function Send-Read($Id, [long]$Cursor) {
  $read = Get-Read $Cursor
  # Reads share the host buffer, OVERLAPPED and DWORD byte count; they never
  # nest, and bytes are copied out before any guard. The held handle is
  # synchronous, and the explicit offset belongs to this cursor.
  $buffer = $ReadBuffer
  $overlapped = [IntPtr]::Add($buffer, $ReadChunk)
  $byteCount = [IntPtr]::Add($overlapped, $Sizes.Overlapped)
  $chunkBytes = 0
  $eof = $false
  while ($chunkBytes -lt $ReadChunk) {
    $wanted = [Math]::Min([long]($ReadChunk - $chunkBytes), $read.maxBytes + 1 - $read.consumed)
    $count = Read-At $read.entry.handle ([IntPtr]::Add($buffer, $chunkBytes)) $read.consumed $wanted $overlapped $byteCount
    if ($count -eq 0) { $eof = $true; break }
    $chunkBytes += $count
    $read.consumed += $count
    if ($read.consumed -gt $read.maxBytes) {
      Remove-Read $Cursor
      Send-Refusal $Id 'limit'
      return
    }
  }

  $bytes = [byte[]]::new($chunkBytes)
  if ($chunkBytes -gt 0) {
    $Marshal::Copy($buffer, $bytes, 0, $chunkBytes)
    $null = $read.hash.TransformBlock($bytes, 0, $chunkBytes, $bytes, 0)
  }
  if (-not $eof) { Send-ReadChunk $Id $Cursor $bytes 'null' 'null'; return }

  $name = $read.entry.name
  if (Test-Same $read.entry.fault 'rebound-name') { $name += '.rebound' }
  $terminal = Get-RawReadGuard $read.entry $read.links $name
  if ($terminal -is [string]) {
    Remove-Read $Cursor
    Send-Refusal $Id 'changed'
    return
  }
  if ($read.consumed -ne $read.initial[5] -or -not (Test-SameObservation $terminal $read.initial)) {
    Remove-Read $Cursor
    Send-Refusal $Id 'changed'
    return
  }
  $observation = Format-Observation $terminal
  $digest = Complete-Digest $read.hash
  $record = $read.entry.readRecord
  # Fixture readback must never replace a frozen record after refusal.
  if (-not $read.diagnostic -and $null -eq $record) {
    $read.entry.readRecord = @{
      byteCount = $read.consumed; digest = $digest; observation = $observation.json; raw = $terminal
      links = $read.links
      ${queryScratch ? "shared = $observation.shared; changeTime = $observation.changeTime" : ""}
    }
  } elseif (-not $read.diagnostic -and ($record.byteCount -ne $read.consumed -or
    -not (Test-Same $record.digest $digest) -or -not (Test-SameObservation $record.raw $terminal))) {
    Remove-Read $Cursor
    Send-Refusal $Id 'changed'
    return
  } elseif (-not $read.diagnostic -and (Test-Same $read.links 'single')) {
    $record.links = 'single'
  }
  Remove-Read $Cursor
  Send-ReadChunk $Id $Cursor $bytes $observation.json ('"' + $digest + '"')
}

function Start-Read($Request) {
  $id = $Request['id']
  $anchorId = $Request['anchor']
  $anchor = Get-Anchor $anchorId 'file'
  # Observation bytes are read only through their guarded state operations.
  if ($anchor.ContainsKey('opening')) { throw 'Observation cannot use generic reads.' }
  $entry = Get-Leaf $anchor
  $links = $Request['links']
  $diagnostic = $Request['type'] -ceq 'stock-seal-readback'
  ${queryScratch ? "if ($entry.stockSeal -and $StockSeal.prepared -and -not $diagnostic) { throw 'Stock read record is frozen.' }" : ""}
  ${
    stockFixture === "sample"
      ? String.raw`
  if ($diagnostic -and (-not [object]::ReferenceEquals($StockSeal.images[$entry.name].reader, $entry) -or
      $null -eq $entry.readRecord -or $links -cne 'single')) { throw 'Invalid stock readback.' }
  `
      : ""
  }
  $initial = Get-RawReadGuard $entry $links $entry.name
  if ($initial -is [string]) { Send-Refusal $id $initial; return }
  if ($Request.Contains('expected')) {
    $json = (Format-Observation $initial).json
    $hasher = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
    try {
      $digest = [BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
    if (-not (Test-Same $digest $Request['expected'])) { Send-Refusal $id 'changed'; return }
  }
  $maxBytes = $Request['maxBytes']
  if ($initial[5] -gt $maxBytes) { Send-Refusal $id 'limit'; return }
  $Reads.Add($id, @{
    anchor = $anchorId; entry = $entry; initial = $initial; maxBytes = $maxBytes
    links = $links; consumed = [long]0; diagnostic = $diagnostic
    hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
  })
  Send-Read $id $id
}

# Closes only the entries that no other anchor's chain references.
function Remove-Anchor($Request) {
  $id = $Request['anchor']
  $anchor = Get-Anchor $id $null
  ${queryScratch ? "if ($id -eq $PackageGuardState.root -or $id -eq $PackageGuardState.owned -or $PackageBindings.ContainsKey($id)) { throw 'Package bindings must survive until session close.' }" : ""}
  ${providerImage ? "if ($ProviderImages.ContainsKey($id)) { throw 'Provider image bindings must survive until session close.' }" : ""}
  foreach ($cursor in @($Listings.Keys)) {
    if ($Listings[$cursor].anchor -eq $id -and -not (Remove-Listing $cursor $Request['id'])) { return }
  }
  foreach ($cursor in @($Reads.Keys)) {
    if ($Reads[$cursor].anchor -eq $id) { Remove-Read $cursor }
  }
  ${
    queryScratch
      ? String.raw`
  $leaf = Get-Leaf $anchor
  $image = $StockSeal.images[$leaf.name]
  if (($null -ne $image -and [object]::ReferenceEquals($image.reader, $leaf)) -or
      ($null -ne $StockSeal.chain -and $StockSeal.chain.Contains($leaf))) {
    throw 'Stock seal route and reader must survive until session close.'
  }
  if ($null -ne $image -and [object]::ReferenceEquals($image.writer, $leaf)) {
    if (-not (Test-StockSealSecurity $leaf.handle $StockSeal.security)) {
      Set-StockSealFailure 'query-stock-seal-security' 13
      Send-StockSealRefusal $Request['id']
      return
    }
    $call = Invoke-Native CloseHandle $leaf.handle
    if ($call[0] -eq 0) {
      Set-StockSealFailure 'query-stock-seal-handle-close' $call[1]
      Send-StockSealRefusal $Request['id']
      return
    }
    $leaf.handle = $Zero
    $image.writerClosed = $true
  }
  `
      : ""
  }
  $null = $Anchors.Remove($id)
  foreach ($entry in $anchor.chain) {
    $entry.refs -= 1
    if ($entry.refs -eq 0) {
      $null = $Entries.Remove($entry)
      if ($entry.handle -ne $Zero) { Close-Native $entry.handle }
    }
  }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"released"}')
}

# The held-object step re-queries every held handle; its final path is
# deliberately not compared. The name step then reopens every recorded name
# relative to its held parent and requires the same non-reparse object.
function Test-Held {
  foreach ($entry in $Entries) {
    if ($entry.package) { continue }
    $raw = Read-RawObservation $entry.handle
    if (-not (Test-RawIdentity $entry $raw) -or $raw[4] -ne $entry.raw[4]) { return $false }
  }
  foreach ($entry in $Entries) {
    # Package names are rebound by the budgeted parent-relative inventory.
    if (-not $entry.package -and -not (Test-NameBinding $entry $entry.name -Raw)) { return $false }
    if ($entry.protectedImageSource -and -not (Test-ImageSourceSecurity $entry $false $ImageOwners)) { return $false }
    ${providerImage ? "if ($entry.providerImageSource -and -not (Test-ProviderImageSource $entry)) { return $false }" : ""}
  }
  return $true
}

function Reset-VerificationRead($Verification) {
  if ($null -ne $Verification.hash) { $Verification.hash.Dispose() }
  $Verification.hash = $null
  $Verification.consumed = [long]0
  $Verification.probed = $false
}

# Each cursor owns its read position. Released ids never come back, so the
# snapshot needs only ids and can skip a partly read record without its handle.
function Find-VerificationUnit($Verification) {
  while ($true) {
    while ($Verification.index -lt $Verification.ids.Count) {
      if ($Anchors.ContainsKey($Verification.ids[$Verification.index])) { return $true }
      Reset-VerificationRead $Verification
      $Verification.index += 1
    }
    if ($Verification.recheck) { return $false }
    $Verification.recheck = $true
    $Verification.index = 0
  }
}

function Test-RecordedObservation($Verification, $Entry, $Record, [string]$Stage) {
  ${
    queryScratch
      ? String.raw`
  if ($Verification.postStock -and $Entry.stockSeal) {
    return (Add-StockTerminalObservation $Entry $Record $Stage)
  }
  `
      : ""
  }
  $guard = Get-RawReadGuard $Entry $Record.links $Entry.name
  return ($guard -isnot [string] -and (Test-SameObservation $guard $Record.raw))
}

function Read-VerificationAt($Verification, $Entry, $Record, [IntPtr]$Buffer, [int]$Wanted,
  [IntPtr]$Overlapped, [IntPtr]$ByteCount, [bool]$Probe) {
  if (Test-Same $Entry.fault 'verify-growth') {
    $remaining = $Record.byteCount - $Verification.consumed
    if ($Verification.probed -or $Wanted -lt 1 -or
      ($Probe -and ($remaining -ne 0 -or $Wanted -ne 1)) -or
      (-not $Probe -and $Wanted -gt $remaining)) { throw 'Invalid verification growth read.' }
    $Verification.probed = $Probe
    # Keep the first native read. Every subsequent call sees a source that
    # can fill the request, including the final one-byte probe.
    if ($Verification.consumed -gt 0) {
      $Marshal::Copy([byte[]]::new($Wanted), 0, $Buffer, $Wanted)
      return $Wanted
    }
  }
  ${
    measure
      ? String.raw`
  $count = Read-At $Entry.handle $Buffer $Verification.consumed $Wanted $Overlapped $ByteCount
  if ($null -ne $QueryWork) { $QueryWork.rereadBytes += $count }
  return $count`
      : "return (Read-At $Entry.handle $Buffer $Verification.consumed $Wanted $Overlapped $ByteCount)"
  }
}

function Test-VerificationContent($Verification, $Entry, $Record) {
  if ($null -eq $Verification.hash) {
    if (-not (Test-RecordedObservation $Verification $Entry $Record 'prehash')) { return $false }
    $Verification.hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
  }

  # The host read buffer; bytes are copied out before the post-EOF guard.
  $buffer = $ReadBuffer
  $overlapped = [IntPtr]::Add($buffer, $ReadChunk)
  $byteCount = [IntPtr]::Add($overlapped, $Sizes.Overlapped)
  $first = $Verification.consumed -eq 0
  $stepBytes = 0
  while ($stepBytes -lt $ReadChunk -and $Verification.consumed -lt $Record.byteCount) {
    $wanted = [Math]::Min([long]($ReadChunk - $stepBytes), $Record.byteCount - $Verification.consumed)
    $count = Read-VerificationAt $Verification $Entry $Record ([IntPtr]::Add($buffer, $stepBytes)) $wanted $overlapped $byteCount $false
    if ($count -eq 0) { return $false }
    $stepBytes += $count
    $Verification.consumed += $count
  }
  if ($stepBytes -gt 0) {
    $bytes = [byte[]]::new($stepBytes)
    $Marshal::Copy($buffer, $bytes, 0, $stepBytes)
    if ($first -and (Test-Same $Entry.fault 'verify-bytes')) { $bytes[0] = $bytes[0] -bxor 0xff }
    $null = $Verification.hash.TransformBlock($bytes, 0, $stepBytes, $bytes, 0)
  }
  if ($Verification.consumed -lt $Record.byteCount) { return $true }
  $probe = Read-VerificationAt $Verification $Entry $Record $buffer 1 $overlapped $byteCount $true
  if ((Test-Same $Entry.fault 'verify-growth') -and -not $Verification.probed) { throw 'Missing verification growth probe.' }
  if ($probe -ne 0) { return $false }
  $digest = Complete-Digest $Verification.hash
  $matchesDigest = Test-Same $digest $Record.digest
  $matchesObservation = Test-RecordedObservation $Verification $Entry $Record 'postEof'
  return ($matchesDigest -and $matchesObservation)
}

function Send-Verified($Id, [string]$Cursor, $Steps = $null) {
  $count = if ($null -eq $Steps) { '' } else { ',"steps":' + [string]$Steps }
  Send-Line ('{"id":' + [string]$Id + ',"type":"verified","cursor":' + $Cursor + $count + '}')
}

function Start-Verification($Request) {
  $id = $Request['id']
  if (-not (Test-Held)) { Send-Refusal $id 'changed'; return }
  $ids = [Collections.Generic.List[long]]::new()
  foreach ($anchorId in $Anchors.Keys) {
    ${queryScratch ? "if ($PackageBindings.ContainsKey($anchorId)) { continue }" : ""}
    if ($null -ne (Get-Leaf $Anchors[$anchorId]).readRecord) { $ids.Add($anchorId) }
  }
  $postStock = $Request['type'] -ceq 'verify-retired-stock'
  ${
    queryScratch
      ? String.raw`
  if ($postStock) {
    if (-not $StockSeal.prepared -or $StockSeal.postJob -or $StockSeal.finished -or $ids.Count -eq 0) {
      throw 'Invalid stock verification phase.'
    }
    $StockSeal.postJob = $true
  }
  `
      : ""
  }
  if ($ids.Count -eq 0) { Send-Verified $id 'null'; return }
  $ids.Sort()
  $Verifications.Add($id, @{
    ids = $ids; index = 0; recheck = $false; hash = $null; consumed = [long]0; probed = $false; postStock = $postStock
  })
  Send-Verified $id ([string]$id)
}

# Checks one live unit. Returns the refused anchor id, $true after the unit,
# or $false when no live unit remains.
function Step-Verification($Verification) {
  if (-not (Find-VerificationUnit $Verification)) { return $false }
  $anchorId = $Verification.ids[$Verification.index]
  $entry = Get-Leaf $Anchors[$anchorId]
  $record = $entry.readRecord
  if ($Verification.recheck) { $valid = Test-RecordedObservation $Verification $entry $record 'final' }
  else { $valid = Test-VerificationContent $Verification $entry $record }
  if (-not $valid) { return $anchorId }
  if ($Verification.recheck -or $Verification.consumed -eq $record.byteCount) {
    Reset-VerificationRead $Verification
    $Verification.index += 1
  }
  return $true
}

# Without a budget, a continuation checks one live unit. A budget starts
# further units only while one remains and the slice has not elapsed; it
# never interrupts a unit, and the reply counts the completed units.
function Send-Verification($Id, [long]$Cursor, $Budget = $null) {
  $verification = Get-Verification $Cursor
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $steps = if ($null -eq $Budget) { $null } else { [long]0 }
  while ($true) {
    $step = Step-Verification $verification
    if ($step -is [long]) {
      Reset-VerificationRead $verification
      $null = $Verifications.Remove($Cursor)
      Send-Refusal $Id 'changed' $step $steps
      return
    }
    if (-not $step) { break }
    if ($null -ne $steps) { $steps += 1 }
    if (-not (Find-VerificationUnit $verification)) { break }
    if ($null -eq $Budget -or $clock.ElapsedMilliseconds -ge $Budget) {
      Send-Verified $Id ([string]$Cursor) $steps
      return
    }
  }
  $null = $Verifications.Remove($Cursor)
  if (Test-Held) {
    ${queryScratch ? "if ($verification.postStock) { $StockSeal.verified = $true }" : ""}
    Send-Verified $Id 'null' $steps
  } else { Send-Refusal $Id 'changed' $null $steps }
}${
    queryScratch || privateState
      ? ""
      : String.raw`

# Compares each held file with its read record in request order and stops at
# the first mismatch, so a later anchor never hides an earlier refusal.
function Send-ReadRecheck($Request) {
  foreach ($text in $Request['anchors']) {
    $anchorId = [long]::Parse($text, [Globalization.NumberStyles]::None, $Invariant)
    $entry = Get-Leaf $Anchors[$anchorId]
    $raw = Get-RawHeldObservation $entry
    if ($null -eq $raw -or -not (Test-SameObservation $raw $entry.readRecord.raw)) {
      Send-Refusal $Request['id'] 'changed' $anchorId
      return
    }
  }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"reads-rechecked"}')
}`
  }

${queryScratch ? PACKAGE_GUARD_SCRIPT : ""}
${queryScratch ? PACKAGE_BATCH_SCRIPT : ""}
${queryScratch ? QUERY_CREATION_SCRIPT : ""}
${queryScratch || providerImage ? QUERY_IMAGE_SECURITY : ""}
${providerImage ? PROVIDER_IMAGE_SCRIPT : ""}
${queryScratch ? STOCK_SEAL_SECURITY_SCRIPT : ""}
${queryScratch ? STOCK_SEAL_SCRIPT : ""}
${["sample", "reparse"].includes(stockFixture) ? STOCK_SEAL_FIXTURE_SCRIPT : ""}

${privateState ? STATE_FILESYSTEM_SCRIPT : ""}

function Invoke-Operation($Request) {
  $operation = $Request['type']
  if (Test-Same $operation 'open') { Open-Anchor $Request }
  elseif (Test-Same $operation 'query-generation') { Send-QueryGeneration $Request }
  elseif (Test-Same $operation 'bind-owned-package') { Bind-OwnedPackage $Request }
  elseif (Test-Same $operation 'open-owned-package') { Open-Anchor $Request }
  elseif ($operation -cin @('package-bind', 'package-list-batch', 'package-held')) {
    Invoke-PackageWork $Request
  }
  elseif (Test-Same $operation 'cancel-package-listings') { Cancel-PackageListings $Request['id'] }
  elseif (Test-Same $operation 'skip-package-work') { Send-Refusal $Request['id'] 'package-deadline' }
  elseif (Test-Same $operation 'package-root') { Send-PackageRoot $Request }
  elseif (Test-Same $operation 'package-guards') { Send-PackageGuardState $Request }
  elseif (Test-Same $operation 'complete-package-collection') { Send-PackageGuardState $Request $true }
  elseif ($operation -in @('retire-package-guards', 'finish-package-guards')) {
    Complete-PackageGuards $Request (Test-Same $operation 'finish-package-guards')
  }
  elseif ($operation -cin @('create-scratch', 'create-stock-seal')) { Open-Anchor $Request $true }
  elseif ($operation -ceq 'reopen-stock-seal') { Open-Anchor $Request }
  elseif ($operation -cin @('stock-seal-guard', 'finish-stock-seal')) {
    Send-StockGuard $Request ($operation -ceq 'finish-stock-seal')
  }
  elseif (Test-Same $operation 'write-scratch') { Write-Scratch $Request }
  elseif (Test-Same $operation 'verify-image-source') { Confirm-ImageSourceSecurity $Request }
  ${providerImage ? "elseif ($operation -ceq 'provider-image-bind') { Bind-ProviderImage $Request }" : ""}
  ${
    privateState
      ? String.raw`
  elseif ($operation -cin @('state-parent', 'state-root', 'state-open')) { Open-State $Request }
  elseif ($operation -ceq 'state-chain') { Send-StateChain $Request }
  elseif ($operation -ceq 'state-flush-parents') { Sync-StateParents $Request }
  elseif ($operation -cin @('state-check', 'state-stat', 'state-flush', 'state-flush-ancestry')) { Confirm-State $Request }
  elseif ($operation -ceq 'state-content') { Confirm-State $Request }
  elseif ($operation -cin @('state-read', 'state-write', 'state-truncate', 'state-flush-file')) {
    if ($operation -ceq 'state-write') { Read-StateWriteBody $Request }
    Invoke-StateFile $Request
  }
  elseif ($operation -ceq 'state-create-file') {
    Read-StateWriteBody $Request
    New-StateFile $Request
  }
  elseif ($operation -cin @('state-rename', 'state-remove')) { Set-StateName $Request }
  elseif ($operation -ceq 'state-replace') { Replace-StateName $Request }
  elseif ($operation -ceq 'state-observe') { Open-StateObservation $Request }
  elseif ($operation -cin @('state-observe-retired', 'state-observe-read', 'state-observe-retired-read')) {
    Send-StateObservation $Request
  }
  elseif ($operation -ceq 'state-seal') { Seal-StateEntry $Request }
  elseif ($operation -ceq 'state-publish-payload') { Publish-StatePayload $Request }
  elseif ($operation -ceq 'state-reread') { Start-SealedReread $Request }
  elseif ($operation -ceq 'state-reread-next') { Send-SealedReread $Request }
  `
      : ""
  }
  elseif (Test-Same $operation 'metadata') { Send-Metadata $Request }
  elseif (Test-Same $operation 'query-name') { Send-NameQuery $Request $false ${providerImage ? "$true" : "$false"} }
  elseif (Test-Same $operation 'query-routing-name') { Send-NameQuery $Request $true ${providerImage ? "$true" : "$false"} }
  elseif (Test-Same $operation 'compare-control-name') { Send-ControlComparison $Request }
  elseif (Test-Same $operation 'stat') { Send-Stat $Request }
  elseif (Test-Same $operation 'list') { Start-Listing $Request }
  elseif (Test-Same $operation 'list-next') { Send-Listing $Request['id'] $Request['cursor'] }
  ${stockFixture === "sample" ? "elseif ($operation -ceq 'prove-stock-read-only-mapping') { Confirm-StockReadOnlyMapping $Request }" : ""}
  elseif ($operation -cin @('read', 'stock-seal-readback')) { Start-Read $Request }
  elseif (Test-Same $operation 'read-next') { Send-Read $Request['id'] $Request['cursor'] }
  elseif (Test-Same $operation 'release') { Remove-Anchor $Request }
  elseif ($operation -cin @('verify', 'verify-retired-stock')) { Start-Verification $Request }
  ${queryScratch ? "elseif ($operation -ceq 'sample-stock-before-release') { Save-StockReleaseSamples $Request }" : ""}
  ${queryScratch ? "elseif ($operation -ceq 'stock-seal-proof') { Send-StockTerminalProof $Request }" : ""}
  ${queryScratch || privateState ? "" : "elseif ($operation -ceq 'recheck-reads') { Send-ReadRecheck $Request }"}
  else { Send-Verification $Request['id'] $Request['cursor'] $Request['budget'] }
}

# Hot native buffers live for the host and are allocated only after admission.
$ObservationBuffer = $Zero
$FinalPathBuffer = $Zero
$StreamBuffer = $Zero
$ReadBuffer = $Zero${privateState ? "\n$StateSecurityBuffer = $Zero" : ""}
try {
  if (-not (Test-NativeX64)) { Send-Refused 'architecture'; return }
  Assert-Layout
  # Null when the shared boot evidence is unavailable or unsupported.
  $boot = Get-BootSequence
  if ($null -eq $boot) { Send-Refused 'build'; return }
  $ObservationBuffer = $Marshal::AllocHGlobal($Sizes.BasicInfo + $Sizes.StandardInfo + $Sizes.IdInfo)
  $FinalPathBuffer = $Marshal::AllocHGlobal($FinalPathCapacity * 2)
  $StreamBuffer = $Marshal::AllocHGlobal($StreamBufferSize${privateState ? " + $Sizes.IoStatusBlock" : ""})
  $ReadBuffer = $Marshal::AllocHGlobal($ReadChunk + $Sizes.Overlapped + 4)${
    privateState
      ? "\n  $StateSecurityBuffer = $Marshal::AllocHGlobal(16 + 128)"
      : ""
  }
  Send-Line ('{"type":"ready","build":' + [string]$boot.build + '}')
  while ($true) {
    try {
      $line = Read-Request
      if ($null -eq $line) {
        if ($null -eq (Close-Held)) { $State.code = 0 }
        return
      }
      $request = ConvertFrom-RequestJson $line
      Assert-Request $request
    } catch {
      $null = Close-Held
      Send-Line '{"type":"failed","reason":"protocol"}'
      return
    }
    if (Test-Same $request['type'] 'close') {
      $failure = Close-Held
      if ($null -ne $failure) {
        ${
          queryScratch
            ? "Send-PackageNativeRefusal $request['id'] 'package-retirement' $failure.stage $failure.status"
            : ""
        }
        return
      }
      Send-Line ('{"id":' + [string]$request['id'] + ',"type":"closed"}')
      $State.code = 0
      return
    }
    # Refusals are replies. Any exception, including invalid native data, is
    # fatal and leaves the exit code at 2.
    try {
      ${
        measure
          ? String.raw`
      $QueryWork = $null
      if ($request['type'] -cin @(${QUERY_WORK_OPERATIONS.map((type) => `'${type}'`).join(", ")})) {
        $QueryWork = @{ id = $request['id']; ${QUERY_WORK_FIELDS.map((field) => `${field} = 0`).join("; ")} }
      }
      $QueryMeasurement.pending = $QueryWork`
          : ""
      }
      Invoke-Operation $request
    } catch {
      $null = Close-Held
      Send-Line '{"type":"failed","reason":"protocol"}'
      return
    }
  }
} finally {
  $null = Close-Held
  if ($ObservationBuffer -ne $Zero) { $Marshal::FreeHGlobal($ObservationBuffer); $ObservationBuffer = $Zero }
  if ($FinalPathBuffer -ne $Zero) { $Marshal::FreeHGlobal($FinalPathBuffer); $FinalPathBuffer = $Zero }
  if ($StreamBuffer -ne $Zero) { $Marshal::FreeHGlobal($StreamBuffer); $StreamBuffer = $Zero }
  if ($ReadBuffer -ne $Zero) { $Marshal::FreeHGlobal($ReadBuffer); $ReadBuffer = $Zero }${
    privateState
      ? "\n  if ($StateSecurityBuffer -ne $Zero) { $Marshal::FreeHGlobal($StateSecurityBuffer); $StateSecurityBuffer = $Zero }" +
        "\n  if ($null -ne $StateDaclHash.hash) { $StateDaclHash.hash.Dispose(); $StateDaclHash.hash = $null }"
      : ""
  }
}
`.trim();
}

export const FILESYSTEM_HOST_SCRIPT = filesystemHostScript(false);

export function anchorError(reason, cause) {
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

function isUint32(value) {
  return Number.isInteger(value) && value >= 0 && value <= 0xffff_ffff;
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
export function spawnFilesystemHost({
  spawn = spawnChild,
  queryScratch = false,
  measure = false,
  stockFixture,
  privateState = false,
  providerImage = false,
} = {}) {
  assertAvailable();
  if (typeof spawn !== "function")
    throw new TypeError("spawn must be a function.");
  if ([queryScratch, privateState, providerImage].filter(Boolean).length > 1)
    throw new TypeError(
      "Query, private-state and provider-image filesystem modes are exclusive.",
    );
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
    const script =
      queryScratch || privateState || providerImage
        ? filesystemHostScript(
            queryScratch,
            measure,
            privateState,
            queryScratch ? stockFixture : undefined,
            providerImage,
          )
        : FILESYSTEM_HOST_SCRIPT;
    child.stdin.write(`${Buffer.from(script, "utf8").toString("base64")}\n`);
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
  queryScratch = false,
  onQueryWork,
  stockFixture,
  privateState = false,
  providerImage = false,
} = {}) {
  assertAvailable();
  if (
    stockFixture !== undefined &&
    (!queryScratch || !["sample", "reparse", "security"].includes(stockFixture))
  )
    throw new TypeError("Invalid stock seal fixture.");
  if (
    onQueryWork !== undefined &&
    (!queryScratch || typeof onQueryWork !== "function")
  )
    throw new TypeError("Query measurements require a query filesystem host.");
  if (signal !== undefined && !(signal instanceof AbortSignal))
    throw new TypeError("signal must be an AbortSignal.");
  const bounds = hostBounds(timeouts);
  signal?.throwIfAborted();
  let child;
  try {
    child = spawnFilesystemHost({
      spawn,
      queryScratch,
      measure: onQueryWork !== undefined,
      stockFixture,
      privateState,
      providerImage,
    });
  } catch (error) {
    signal?.throwIfAborted();
    throw error;
  }
  return superviseHost(
    child,
    signal,
    bounds,
    queryScratch,
    onQueryWork,
    privateState,
    providerImage,
  );
}

function superviseHost(
  child,
  signal,
  bounds,
  queryScratch,
  onQueryWork,
  privateState,
  providerImage,
) {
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
    retirementTimer = setTimeout(() => {
      resolveRetired(Object.freeze({ verified: false }));
      if (queryScratch || privateState || providerImage) {
        // The abandoned host still owns its native work. Release the parent
        // transport so an unproved exit cannot hold the caller open.
        child.stdin.destroy();
        child.stdout.destroy();
        child.unref();
      }
    }, bounds.kill);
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
      const { reject } = ready;
      ready = null;
      retired.then(({ verified }) =>
        reject(verified ? error : anchorError("retirement")),
      );
    }
    for (const entry of queue.splice(0)) {
      clearTimeout(entry.timer);
      entry.abort?.[Symbol.dispose]();
      entry.reject(error);
    }
  }

  // Each request's bound starts when it reaches the head of the queue.
  function activate() {
    const head = queue[0];
    if (head === undefined || (queryScratch && head.dispatched)) return;
    head.timer ??= setTimeout(head.expire, head.bound);
    if (queryScratch) writeRequest(head);
  }

  function shift() {
    const head = queue.shift();
    clearTimeout(head.timer);
    head.abort?.[Symbol.dispose]();
    activate();
    return head;
  }

  // The payload was serialized with the next id.
  function enqueue(entry, payload) {
    entry.id = nextId++;
    entry.payload = `${payload}\n`;
    if (onQueryWork && QUERY_WORK_OPERATIONS.includes(entry.type)) {
      try {
        entry.reportWork = onQueryWork();
      } catch {
        // A diagnostic consumer cannot change the query result.
      }
    }
    queue.push(entry);
    activate();
    if (!queryScratch) writeRequest(entry);
  }

  function writeRequest(entry) {
    entry.dispatched = true;
    try {
      const payload =
        entry.abandoned && entry.cancellable
          ? `${JSON.stringify({ id: entry.id, type: "skip-package-work" })}\n`
          : entry.payload;
      entry.payload = undefined;
      child.stdin.write(payload);
    } catch {
      end(anchorError("host"));
    }
  }

  // Bound the control frame separately from a native write data chunk.
  // An oversized control frame consumes no id and writes nothing.
  function request(type, fields = {}, expectation = {}) {
    if (!accepting) return Promise.reject(anchorError("closed"));
    const {
      reply,
      fields: replyFields = [],
      refusals = [],
      decodeRefusal,
      decode,
      body,
      timeout,
      signal: requestSignal,
      batched = false,
      anchorRequired = false,
    } = expectation;
    if (
      typeof type !== "string" ||
      fields === null ||
      typeof fields !== "object" ||
      Array.isArray(fields) ||
      Object.hasOwn(fields, "id") ||
      Object.hasOwn(fields, "type") ||
      (timeout !== undefined &&
        (!Number.isSafeInteger(timeout) || timeout < 1)) ||
      typeof reply !== "string" ||
      !Array.isArray(replyFields) ||
      !Array.isArray(refusals) ||
      (decodeRefusal !== undefined && typeof decodeRefusal !== "function") ||
      typeof batched !== "boolean" ||
      typeof anchorRequired !== "boolean" ||
      ((batched || anchorRequired) &&
        (batched === anchorRequired || decodeRefusal === undefined)) ||
      (decode !== undefined && typeof decode !== "function") ||
      (type === "write-scratch" ||
        (privateState &&
          (type === "state-write" || type === "state-create-file"))) !==
        (body !== undefined) ||
      (body !== undefined &&
        (typeof body !== "string" ||
          body.length !== fields.length ||
          body.length % 4 !== 0 ||
          body.length > 4 * Math.ceil(READ_CHUNK / 3) ||
          !/^[A-Za-z0-9+/]+={0,2}$/u.test(body)))
    )
      throw new TypeError("The filesystem host request is invalid.");
    if (requestSignal?.aborted) return Promise.reject(requestSignal.reason);
    const payload = JSON.stringify({ id: nextId, type, ...fields });
    if (Buffer.byteLength(payload) > REQUEST_LIMIT)
      return Promise.reject(anchorError("path"));
    return new Promise((resolve, reject) => {
      const entry = {
        type,
        cancellable:
          type === "package-bind" ||
          type === "package-list-batch" ||
          type === "package-held",
        reply,
        fields: ["id", "type", ...replyFields],
        refusals,
        decodeRefusal,
        batched,
        anchorRequired,
        decode,
        resolve,
        reject,
        bound: Math.min(timeout ?? bounds.request, bounds.request),
        expire() {
          const cause = anchorError("timeout");
          if (timeout === undefined) return end(cause);
          entry.abandon(cause);
        },
        abandon(cause) {
          if (entry.abandoned) return;
          entry.abandoned = true;
          entry.failure = cause;
          clearTimeout(entry.timer);
          // Keep the FIFO channel alive briefly for checked retirement.
          reject(cause);
          entry.timer = setTimeout(() => end(cause), bounds.close);
          if (entry.cancellable && entry.dispatched) {
            try {
              child.stdin.write("!");
            } catch {
              end(cause);
            }
          }
        },
      };
      if (requestSignal)
        entry.abort = addAbortListener(requestSignal, () =>
          entry.abandon(requestSignal.reason),
        );
      enqueue(entry, body === undefined ? payload : `${payload}\n${body}`);
    });
  }

  // The reply must answer the queue head with its expected type, or refuse
  // with one of its allowed reasons. A decoder runs before settlement, and
  // its failure is fatal for the head and every queued call.
  function handleReply(frame) {
    const head = queue[0];
    if (head === undefined || head.acknowledged || frame?.id !== head.id)
      return end(anchorError("protocol"));
    if (frame.type === "query-work") {
      if (
        onQueryWork === undefined ||
        head.measured ||
        !QUERY_WORK_OPERATIONS.includes(head.type) ||
        !exact(frame, ["id", "type", ...QUERY_WORK_FIELDS]) ||
        !QUERY_WORK_FIELDS.every((field) => isUint32(frame[field]))
      )
        return end(anchorError("protocol"));
      head.measured = true;
      try {
        head.reportWork?.(
          Object.fromEntries(
            QUERY_WORK_FIELDS.map((field) => [field, frame[field]]),
          ),
        );
      } catch {
        // A diagnostic consumer cannot change the query result.
      }
      return;
    }
    if (frame.type === "failed") return end(anchorError("protocol"));
    if (frame.type === "refused") {
      if (!head.refusals.includes(frame.reason))
        return end(anchorError("protocol"));
      const cause = anchorError(frame.reason);
      const refusalFields = ["id", "type", "reason"];
      // A batched continuation reports its completed units, with an anchor
      // only for a unit refusal; a required anchor names a requested file.
      if (head.batched || head.anchorRequired) {
        const attributed = exact(frame, [
          ...refusalFields,
          "anchor",
          ...(head.batched ? ["steps"] : []),
        ]);
        if (
          (!attributed &&
            (head.anchorRequired ||
              !exact(frame, [...refusalFields, "steps"]))) ||
          (head.batched &&
            (!Number.isSafeInteger(frame.steps) || frame.steps < 0))
        )
          return end(anchorError("protocol"));
        try {
          head.decodeRefusal(
            head.batched
              ? { attributed, anchor: frame.anchor, steps: frame.steps }
              : frame.anchor,
            cause,
          );
        } catch {
          return end(anchorError("protocol"));
        }
        return shift().reject(cause);
      }
      const nativeFields = [...refusalFields, "stage", "nativeStatus"];
      const retirementFields = ["retirementStage", "retirementStatus"];
      const hasNative =
        exact(frame, nativeFields) ||
        exact(frame, [...nativeFields, "closeStatus"]) ||
        exact(frame, [...nativeFields, ...retirementFields]) ||
        exact(frame, [...nativeFields, "closeStatus", ...retirementFields]);
      const hasRetirement = Object.hasOwn(frame, "retirementStage");
      if (hasRetirement) {
        if (
          (!hasNative &&
            !exact(frame, [...refusalFields, ...retirementFields])) ||
          (head.type !== "package-bind" &&
            head.type !== "package-list-batch" &&
            (head.type !== "finish-package-guards" ||
              frame.reason !== "package-break" ||
              !hasNative)) ||
          !PACKAGE_REFUSAL_STAGES.get("package-retirement").includes(
            frame.retirementStage,
          ) ||
          !isUint32(frame.retirementStatus)
        )
          return end(anchorError("protocol"));
        cause.packageCleanup = {
          stage: frame.retirementStage,
          nativeStatus: frame.retirementStatus,
        };
      }
      if (hasNative) {
        if (
          !PACKAGE_REFUSAL_STAGES.get(frame.reason)?.includes(frame.stage) ||
          !isUint32(frame.nativeStatus)
        )
          return end(anchorError("protocol"));
        cause.stage = frame.stage;
        cause.nativeStatus = frame.nativeStatus;
        if (Object.hasOwn(frame, "closeStatus")) {
          if (frame.reason !== "package-list" || !isUint32(frame.closeStatus))
            return end(anchorError("protocol"));
          cause.packageCleanup ??= {
            stage: "query-package-list-close",
            nativeStatus: frame.closeStatus,
          };
          if (hasRetirement)
            cause.packageListingClose = {
              stage: "query-package-list-close",
              nativeStatus: frame.closeStatus,
            };
        }
      } else if (
        frame.reason === "stock-seal" ||
        frame.reason === "package-open" ||
        frame.reason === "package-list"
      ) {
        return end(anchorError("protocol"));
      } else if (!hasRetirement && !exact(frame, refusalFields)) {
        if (!head.decodeRefusal || !exact(frame, [...refusalFields, "anchor"]))
          return end(anchorError("protocol"));
        try {
          head.decodeRefusal(frame.anchor, cause);
        } catch {
          return end(anchorError("protocol"));
        }
      }
      if (
        head.abandoned &&
        head.failure instanceof Error &&
        Object.isExtensible(head.failure) &&
        (cause.stage !== undefined || cause.packageCleanup !== undefined)
      ) {
        head.failure.latePackageFailure = {
          ...(cause.stage !== undefined && {
            stage: cause.stage,
            nativeStatus: cause.nativeStatus,
          }),
          ...(cause.packageCleanup && { cleanup: cause.packageCleanup }),
          ...(cause.packageListingClose && {
            listingClose: cause.packageListingClose,
          }),
        };
      }
      if (head.close) {
        if (cause.stage === undefined) return end(anchorError("protocol"));
        head.acknowledged = true;
        head.closeFailure = cause;
        return;
      }
      return shift().reject(cause);
    }
    if (frame.type === head.reply && exact(frame, head.fields)) {
      // Keep close pending under its original bound and failure handlers
      // until exit. A reply alone does not prove retirement.
      if (head.close) {
        head.acknowledged = true;
        return;
      }
      if (head.abandoned && head.cancellable) {
        shift();
        return;
      }
      let value = frame;
      if (head.decode !== undefined) {
        try {
          value = head.decode(frame);
        } catch {
          return end(anchorError("protocol"));
        }
        // A decoder may abort the session, which already settled the queue.
        if (ended) return;
      }
      return shift().resolve(value);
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
        Object.freeze({
          build: frame.build,
          pid: child.pid,
          accepting: () => accepting,
          request,
          requestBound: bounds.request,
          close,
          retired,
        }),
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
    const { resolve, reject, closeFailure } = shift();
    finish();
    if (closeFailure !== undefined) reject(closeFailure);
    else followRetirement(resolve, reject);
  }

  function forceClose() {
    // An exit verifies retirement but stdout may still contain a failure.
    // Keep the exchange live through child close, within the same kill bound.
    queue[0].timer = setTimeout(
      () =>
        end(
          queue[0]?.closeFailure ?? anchorError(exited ? "host" : "retirement"),
        ),
      bounds.kill,
    );
    retireHost();
  }

  function close() {
    if (closing !== null) return closing;
    const { promise, resolve, reject } = Promise.withResolvers();
    // A forced stop can reject the exchange before the child exits. Keep
    // projection teardown pending through the bounded exit observation.
    // Checked query and provider image cleanup also requires the close reply.
    const checkedClose = queryScratch || providerImage;
    closing = checkedClose
      ? promise.catch(async (cause) => {
          const { verified } = await retired;
          if (cause instanceof Error && Object.isExtensible(cause))
            cause.hostCleanupDiagnostic = verified
              ? "Windows filesystem host exited without verified native cleanup."
              : "Windows filesystem host exit was unproved.";
          throw cause;
        })
      : promise;
    if (ended) {
      if (checkedClose) reject(anchorError("retirement"));
      else followRetirement(resolve, reject);
    } else {
      accepting = false;
      enqueue(
        {
          reply: "closed",
          fields: ["id", "type"],
          refusals: queryScratch ? ["package-retirement"] : [],
          resolve,
          reject,
          bound: bounds.close,
          close: true,
          expire: forceClose,
        },
        JSON.stringify({ id: nextId, type: "close" }),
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
    child.once("close", (code) => {
      if (ended) return;
      if (
        exited &&
        queue.length === 1 &&
        queue[0].close &&
        // A provider image session closes its deny-write handles checked.
        (!(queryScratch || privateState || providerImage) ||
          (queue[0].acknowledged &&
            (code === 0 || queue[0].closeFailure !== undefined)))
      )
        return settleClose();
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
