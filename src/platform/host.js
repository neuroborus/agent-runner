// Standard-library-only explicit host selection, shared with pre-import
// startup. This is the only place that decides which adapter is selected.
export function selectPlatformHost(platform = process.platform) {
  return platform === "win32" ? "windows" : "linux";
}
