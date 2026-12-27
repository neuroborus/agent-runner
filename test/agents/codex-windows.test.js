import assert from "node:assert/strict";
import test from "node:test";

import { createCodexAdapter } from "../../src/agents/codex/index.js";
import {
  directoryWorkspace,
  isolatedConfiguration,
  request,
} from "./codex-fixture.js";
import {
  appServer,
  HELP,
  INVALID_OPTIONS,
  PROFILE_ARGS,
} from "./codex-windows-fixture.js";

if (process.platform === "linux") {
  test("A null executable resolver keeps Codex launches and permissions on the Linux route", async (t) => {
    const { cwd, workspacePolicy, permissions } = await directoryWorkspace(t);
    const calls = [];
    const adapter = createCodexAdapter({
      resolveExecutable: () => null,
      async execute(file, args) {
        assert.equal(file, "codex");
        if (args[0] === "--version")
          return { stdout: "codex-cli 0.179.0", stderr: "" };
        if (args.includes("mcp"))
          return {
            stdout: '[{"name":"configured-server","enabled":true}]',
            stderr: "",
          };
        return { stdout: HELP, stderr: "" };
      },
      spawnProcess(file, args, options) {
        assert.equal(file, "codex");
        assert.equal(options.executableBinding, undefined);
        assert.ok(args.every((arg) => !arg.startsWith("windows.sandbox=")));
        return appServer(options, calls, {
          respond({ method }, result) {
            if (method !== "config/read") return;
            delete result.config.windows;
            result.config.shell_environment_policy =
              isolatedConfiguration().shell_environment_policy;
            Object.assign(result.config, permissions("read-only"));
            return { result };
          },
        });
      },
    });
    const result = await adapter.run(
      request({ cwd, workspacePolicy, onProcess() {} }),
    );
    assert.equal(result.output, "done");
  });

  test("a null executable resolver keeps Codex probes on the bare CLI route", async (t) => {
    const { workspacePolicy, input } = await directoryWorkspace(t);
    const calls = [];
    const adapter = createCodexAdapter({
      resolveExecutable: () => null,
      async execute(file, args) {
        calls.push([file, ...args]);
        return { stdout: args[0] === "--version" ? "codex-cli 0.164.0" : HELP };
      },
      executeOwnedDiscovery() {
        assert.fail("Linux capability probes must keep the existing executor.");
      },
    });
    const options = { access: "read-only", workspacePolicy };
    for (const access of [undefined, "local-commit"]) {
      assert.throws(
        () => adapter.probe({ access, workspacePolicy }),
        INVALID_OPTIONS,
      );
      await assert.rejects(
        adapter.canReadFiles({ access, workspacePolicy, paths: [input] }),
        INVALID_OPTIONS,
      );
    }
    assert.equal(
      (await adapter.probe({ ...options, profile: "lab" })).readOnly,
      true,
    );
    assert.equal(
      await adapter.canReadFiles({ ...options, paths: [input] }),
      true,
    );
    assert.deepEqual(calls, [
      ["codex", "--version"],
      ["codex", "app-server", "--help"],
      ["codex", "--profile", "lab", ...PROFILE_ARGS],
    ]);
  });
}
