import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { listValidationFiles } from "./validation-files.js";

const MODES = new Set(["--check", "--write"]);

async function run() {
  const [mode, ...extraArguments] = process.argv.slice(2);
  if (!MODES.has(mode) || extraArguments.length !== 0) {
    throw new Error("Usage: node scripts/format.js --check|--write");
  }

  const repositoryPath = process.cwd();
  const { files: paths } = await listValidationFiles(repositoryPath);
  if (paths.length === 0) {
    return 0;
  }

  const prettierPath = fileURLToPath(
    import.meta.resolve("prettier/bin/prettier.cjs"),
  );
  const formatted = spawnSync(
    process.execPath,
    [prettierPath, mode, "--ignore-unknown", "--", ...paths],
    { cwd: repositoryPath, stdio: "inherit" },
  );
  if (formatted.status === null) {
    throw formatted.error ?? new Error("Prettier did not complete.");
  }
  return formatted.status;
}

process.exitCode = await run();
