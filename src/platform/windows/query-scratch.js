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
function removalScript(ignoreReadOnly) {
  // Git can mark pack files read-only. The qualification fixture can remove
  // those bound entries directly without changing their attributes first.
  const infoClass = ignoreReadOnly ? 21 : 4;
  const access = ignoreReadOnly ? "0x10180" : "0x10080";
  const bufferSize = ignoreReadOnly ? 4 : 1;
  const disposition = ignoreReadOnly
    ? "$Marshal::WriteInt32($buffer, 0, 0x11)" // DELETE | IGNORE_READONLY_ATTRIBUTE
    : "$Marshal::WriteByte($buffer, 0, 1)";
  return String.raw`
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
$buffer = $Marshal::AllocHGlobal(${bufferSize})
try {
  ${disposition}
  foreach ($entry in $entries) {
    $opened = Open-BoundProjectionEntry $entry ${access}
    if ($opened[0] -eq $Zero) { exit 2 }
    $handle = $opened[0]
    try {
      # Mark this verified handle for deletion on close.
      if ((Invoke-Native SetFileInformationByHandle $handle ${infoClass} $buffer ${bufferSize})[0] -eq 0) { exit 2 }
    } finally {
      if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { exit 2 }
    }
  }
} finally { $Marshal::FreeHGlobal($buffer) }
`;
}

export async function removeQueryScratch(
  entries,
  { ignoreReadOnly = false } = {},
) {
  if (entries.length === 0) return;
  await runQueryHostScript(
    removalScript(ignoreReadOnly),
    [...entries].reverse().map(queryEntryBinding),
  );
  const remains = await lstat(entries[0].path).catch((cause) => {
    if (cause?.code !== "ENOENT") throw cause;
    return null;
  });
  if (remains !== null)
    throw new Error("Windows query scratch retirement could not be verified.");
}
