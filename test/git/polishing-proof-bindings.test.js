import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import filesystem from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  bindExternalAttributes,
  bindGlobalExcludes,
  bindMembership,
  createProofBindings,
} from "../../src/git/proof-bindings.js";
import { createWindowsGitFixture, windowsX64 } from "./windows-fixture.js";

test(
  "Windows Git rejects retained index and ref byte drift",
  { skip: !windowsX64 },
  async (t) => {
    const { repositoryPath, observe, service } =
      await createWindowsGitFixture(t);
    const paths = ["index", "refs/heads/main"].map((name) =>
      join(repositoryPath, ".git", name),
    );
    for (const path of paths) {
      const original = await filesystem.readFile(path);
      const changed = Buffer.from(original);
      changed[0] = original[0] === 0x61 ? 0x62 : 0x61;
      let branchQueries = 0;
      await assert.rejects(
        observe(
          () => service.inspectHead({ projectPath: repositoryPath }),
          ({ type, name }) => {
            if (
              type === "query-routing-name" &&
              name === "main" &&
              ++branchQueries === 2
            )
              writeFileSync(path, changed, { flag: "r+" });
          },
        ),
        { code: "ERR_GIT_SNAPSHOT_RACE" },
      );
      assert.equal(branchQueries, 2);
      assert.deepEqual(await filesystem.readFile(path), changed);
      await filesystem.writeFile(path, original);
    }
  },
);

test("the retained proof rereads index and worktree bytes even when metadata matches", async (t) => {
  const root = await filesystem.mkdtemp(join(tmpdir(), "agent-runner-proof-"));
  t.after(() => filesystem.rm(root, { force: true, recursive: true }));
  const index = join(root, "index");
  const source = join(root, "source.txt");
  await filesystem.writeFile(index, "original index\n");
  await filesystem.writeFile(source, "original bytes\n");
  const bindings = createProofBindings();
  await bindings.bind(index, { bytes: true });
  await bindings.bind(source, { bytes: true });
  assert.equal(await bindings.verify(), true);

  const nativeOpen = filesystem.open;
  let changed = index;
  const mock = t.mock.method(filesystem, "open", async (path, ...args) => {
    const handle = await nativeOpen(path, ...args);
    if (path === changed)
      handle.readFile = async () => Buffer.from("modified bytes\n");
    return handle;
  });
  syncBuiltinESMExports();
  try {
    assert.equal(await bindings.verify(), false);
    changed = source;
    assert.equal(await bindings.verify(), false);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
});

test("unsupported first observations and changed retained paths have distinct dispositions", async (t) => {
  const root = await filesystem.mkdtemp(
    join(tmpdir(), "agent-runner-binding-"),
  );
  t.after(() => filesystem.rm(root, { force: true, recursive: true }));
  const link = join(root, "config-link");
  const input = join(root, "config");
  await filesystem.writeFile(input, "config\n");
  await filesystem.symlink(input, link);
  const bindings = createProofBindings("ERR_POLISHING_COMPLETION_DRIFT");

  await assert.rejects(bindings.bind(link), {
    code: "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
  });
  await bindings.bind(input);
  await filesystem.rm(input);
  await filesystem.symlink("missing", input);
  await assert.rejects(bindings.bind(input), {
    code: "ERR_POLISHING_COMPLETION_DRIFT",
  });
});

test("saved-effect leaf digests stream beyond the buffered proof limit", async (t) => {
  const root = await filesystem.mkdtemp(join(tmpdir(), "agent-runner-digest-"));
  t.after(() => filesystem.rm(root, { force: true, recursive: true }));
  const path = join(root, "large.bin");
  await filesystem.writeFile(path, "original");
  await filesystem.truncate(path, 64 * 1024 * 1024 + 1);
  const bindings = createProofBindings();
  await assert.rejects(bindings.bind(path, { bytes: true }), {
    code: "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
  });
  const retained = await bindings.bind(path, { digest: true });
  assert.equal(retained.content, undefined);
  assert.match(retained.hash, /^[a-f0-9]{64}$/u);
  assert.equal(await bindings.verify(), true);
  const file = await filesystem.open(path, "r+");
  try {
    await file.write("changed!", 0);
  } finally {
    await file.close();
  }
  assert.equal(await bindings.verify(), false);
});

test("saved membership guards empty directories and the effective global excludes file", async (t) => {
  const parent = await filesystem.mkdtemp(
    join(tmpdir(), "agent-runner-membership-"),
  );
  t.after(() => filesystem.rm(parent, { force: true, recursive: true }));
  const root = join(parent, "worktree");
  const empty = join(root, "empty");
  const excludes = join(parent, "ignore");
  await filesystem.mkdir(empty, { recursive: true });
  await filesystem.writeFile(excludes, "late.txt\n");
  const context = {
    env: {},
    async runGit(path, args, options) {
      assert.equal(path, root);
      if (args[0] === "config") {
        assert.deepEqual(args, [
          "config",
          "--path",
          "--get",
          "core.excludesFile",
        ]);
        return { exitCode: 0, stdout: Buffer.from(excludes + "\n") };
      }
      assert.deepEqual(args, ["check-ignore", "--no-index", "-z", "--stdin"]);
      assert.equal(options.stdin.toString(), "empty/\0");
      return { exitCode: 1, stdout: Buffer.alloc(0) };
    },
  };

  const emptyDirectory = createProofBindings();
  await bindMembership(context, root, emptyDirectory, []);
  assert.equal(await emptyDirectory.verify(), true);
  await filesystem.writeFile(join(empty, "late.txt"), "new content\n");
  assert.equal(await emptyDirectory.verify(), false);

  const globalIgnore = createProofBindings();
  const verifySelection = await bindGlobalExcludes(context, root, globalIgnore);
  assert.equal(await globalIgnore.verify(), true);
  await filesystem.writeFile(excludes, "# exposed\n");
  assert.equal(await verifySelection(), true);
  assert.equal(await globalIgnore.verify(), false);
});

test("external attribute bindings retain bytes and absent files", async (t) => {
  const root = await filesystem.mkdtemp(
    join(tmpdir(), "agent-runner-attributes-"),
  );
  t.after(() => filesystem.rm(root, { force: true, recursive: true }));
  const global = join(root, "global");
  const system = join(root, "system");
  await filesystem.writeFile(global, "*.txt -whitespace\n");
  const runGit = async (_root, [command, variable]) => {
    assert.equal(command, "var");
    const path = { GIT_ATTR_SYSTEM: system, GIT_ATTR_GLOBAL: global }[variable];
    assert.ok(path);
    return { exitCode: 0, stdout: Buffer.from(path + "\n") };
  };

  const current = createProofBindings();
  await bindExternalAttributes(runGit, root, current);
  assert.equal(await current.verify(), true);
  await filesystem.writeFile(global, "*.txt whitespace\n");
  assert.equal(await current.verify(), false);

  const absent = createProofBindings();
  await bindExternalAttributes(runGit, root, absent);
  assert.equal(await absent.verify(), true);
  await filesystem.writeFile(system, "*.txt -whitespace\n");
  assert.equal(await absent.verify(), false);
});
