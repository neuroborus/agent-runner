import { isAbsolute } from "node:path";

export function safeRelativePath(path) {
  return (
    typeof path === "string" &&
    path.length > 0 &&
    !isAbsolute(path) &&
    !path.includes("\0") &&
    path !== ".git" &&
    !path.startsWith(".git/") &&
    path
      .split("/")
      .every((part) => part.length > 0 && ![".", ".."].includes(part))
  );
}
