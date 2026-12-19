export const STOCK_GIT_BIN = "ucrt64/bin";
export const STOCK_GIT_PROJECTION = `distribution/${STOCK_GIT_BIN}/git.exe`;
export const STOCK_DLL_NAME = "libiconv-2.dll";
export const STOCK_DLL_NAMES = Object.freeze([
  STOCK_DLL_NAME,
  "libintl-8.dll",
  "libpcre2-8-0.dll",
  "libz-1.dll",
]);
export const STOCK_DLL_PARENT = `distribution/${STOCK_GIT_BIN}`;
export const STOCK_DLL_NAMES_SCRIPT = STOCK_DLL_NAMES.map(
  (name) => `'${name}'`,
).join(", ");

export const STOCK_DLL_DENIALS = Object.freeze([2, 4, 16, 256, 262144, 524288]);
export const STOCK_DIRECTORY_DENIALS = Object.freeze([
  2, 4, 16, 64, 256, 65536, 262144, 524288,
]);

export const STOCK_DIRECTORY_SCRIPT = String.raw`
function Test-StockDirectoryDenials($Entry) {
  $Policy.stage = 'query-stock-directory'
  $rights = [uint32[]]@(1, ${STOCK_DIRECTORY_DENIALS.join(", ")})
  return (Test-QueryFileDenials ('\??\' + $Entry.path) $Methods.NtOpenFile.DeclaringType $false $rights $Entry)
}
`.trim();
