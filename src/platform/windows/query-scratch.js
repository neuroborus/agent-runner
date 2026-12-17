import { lstat } from "node:fs/promises";

import { kernel32Prelude } from "./process-facts/index.js";
import {
  queryEntryBinding,
  PROJECTION_BINDING_SCRIPT,
  PROJECTION_SIGNATURES,
} from "./query-file-binding.js";
import { runQueryHostScript } from "./query-host-script.js";

// Open for DELETE without following a reparse leaf or sharing DELETE. Bind
// the full NTFS identity and literal name on that handle, then dispose that
// same handle. No pathname deletion is available to this script.
const REMOVE_SCRATCH = String.raw`
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 2 }
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${kernel32Prelude({
  ...PROJECTION_SIGNATURES,
  SetFileInformationByHandle: ["B", "H", "D", "H", "D"],
  CloseHandle: ["B", "H"],
})}
${PROJECTION_BINDING_SCRIPT}
$entries = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::ReadLine())))
$buffer = $Marshal::AllocHGlobal(1)
try {
  $Marshal::WriteByte($buffer, 0, 1)
  foreach ($entry in $entries) {
    $opened = Open-BoundProjectionEntry $entry 0x10080
    if ($opened[0] -eq $Zero) { exit 2 }
    $handle = $opened[0]
    try {
      # FileDispositionInfo: mark this handle for deletion on close.
      if ((Invoke-Native SetFileInformationByHandle $handle 4 $buffer 1)[0] -eq 0) { exit 2 }
    } finally {
      if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { exit 2 }
    }
  }
} finally { $Marshal::FreeHGlobal($buffer) }
`;

export async function removeQueryScratch(entries) {
  if (entries.length === 0) return;
  await runQueryHostScript(
    REMOVE_SCRATCH,
    [...entries].reverse().map(queryEntryBinding),
  );
  const remains = await lstat(entries[0].path).catch((cause) => {
    if (cause?.code !== "ENOENT") throw cause;
    return null;
  });
  if (remains !== null)
    throw new Error("Windows query scratch retirement could not be verified.");
}
