import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import test from "node:test";

import {
  admitWindowsReadEnvironment,
  buildWindowsReadEnvironment,
} from "./claude-windows-read-fixture.js";
import { guardedHostArguments } from "./claude-windows-read-source.js";

test("the Windows Claude fixture admits only its complete bound loopback environment", () => {
  const root = "C:\\fixture\\scratch";
  const binding = {
    systemRoot: "C:\\Windows",
    scratch: {
      root,
      ...Object.fromEntries(
        ["home", "config", "appdata", "localAppdata", "temp"].map((name) => [
          name,
          win32.join(root, name),
        ]),
      ),
    },
    stubPort: 16001,
    proxyPort: 16002,
  };
  const admitted = buildWindowsReadEnvironment(binding);
  admitWindowsReadEnvironment(admitted, binding);
  for (const [name, replacement] of [
    ["ANTHROPIC_BASE_URL", "http://example.test:16001"],
    ["ANTHROPIC_BASE_URL", "http://127.0.0.1:16001/v1"],
    ["ANTHROPIC_BASE_URL", "http://127.0.0.1:16002"],
    ["ALL_PROXY", "http://example.test:16002"],
    ["ANTHROPIC_AUTH_TOKEN", "ambient"],
    ["anthropic_api_key", admitted.ANTHROPIC_API_KEY],
    ["ANTHROPIC_API_KEY", "another-synthetic-key"],
    ["CLAUDE_CONFIG_DIR", "C:\\outside"],
    ["APPDATA", "C:\\fixture\\scratch\\substitution"],
    ["NO_PROXY", "*"],
    ["HTTPS_PROXY", undefined],
    ["ENABLE_TOOL_SEARCH", undefined],
  ]) {
    const environment = { ...admitted, [name]: replacement };
    if (replacement === undefined) delete environment[name];
    assert.throws(
      () => admitWindowsReadEnvironment(environment, binding),
      /launch-route-unadmitted/u,
      name,
    );
  }
});

test("the guarded Node preload refuses a redirected host entry before evaluation", async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), "claude-read-entry-"));
  t.after(() => rm(scratch, { recursive: true }));
  const root = await realpath(scratch);
  const directory = join(root, "test");
  const entry = join(directory, "entry.js");
  const marker = join(root, "evaluated");
  const source = Buffer.from(
    `import { appendFileSync } from "node:fs"; appendFileSync(${JSON.stringify(marker)}, "evaluated\\n");`,
  );
  const oid = createHash("sha1")
    .update(`blob ${source.length}\0`)
    .update(source)
    .digest("hex");
  const bytes = Buffer.from(
    JSON.stringify([["test/entry.js", { mode: "100644", oid }]]),
  );
  await mkdir(directory);
  await writeFile(entry, source);
  const preload = async (name) => {
    const manifest = join(root, name);
    await writeFile(manifest, bytes);
    const [, moduleURL] = guardedHostArguments(root, manifest, bytes, entry);
    return import(moduleURL);
  };
  await preload("source.json");
  assert.equal(await readFile(marker, "utf8"), "evaluated\n");

  // The target has the same bytes. Its location alone must prevent evaluation.
  const replacement = join(root, "replacement");
  await rename(directory, replacement);
  await symlink(replacement, directory, "junction");
  await assert.rejects(
    preload("redirected.json"),
    /Read host entry was redirected\./u,
  );
  assert.equal(await readFile(marker, "utf8"), "evaluated\n");
});
