import * as fs from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  after,
  executeFile,
  raceGit,
  raceOn,
  rebind,
  runRouteCase,
} from "./inspection-route-support.js";

const raceMetadata = raceOn((f) => f.metadata);

const ROUTE_CASES = [
  {
    name: "a clean linked worktree retries a metadata listing race",
    layout: "linked",
    hooks: raceMetadata,
    expect: "retry",
  },
  {
    name: "a substituted linked pointer before its read",
    layout: "linked-with-alternate",
    hooks: after(
      (f, path, count, raw) => path === join(f.linked, ".git") && raw !== path,
      async (f) => {
        const pointer = join(f.linked, ".git");
        const target = join(f.git, "worktrees", "other");
        await fs.writeFile(`${pointer}.new`, `gitdir: ${target}\n`);
        await fs.rename(`${pointer}.new`, pointer);
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "a substituted commondir before its read",
    layout: "linked",
    setup: (f) => executeFile("git", ["init", "-q", join(f.root, "spare")]),
    hooks: after(
      (f, path, count, raw) =>
        path === join(f.metadata, "commondir") && raw !== path,
      async (f) => {
        const pointer = join(f.metadata, "commondir");
        await fs.writeFile(
          `${pointer}.new`,
          `${join(f.root, "spare", ".git")}\n`,
        );
        await fs.rename(`${pointer}.new`, pointer);
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced gitdir target before directory inspection",
    layout: "linked",
    hooks: after(
      (f, path, count) => path === f.metadata && count === 2,
      (f) => rebind(f.metadata),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced shared directory before its open",
    layout: "linked",
    hooks: (f) => {
      let done = false;
      return {
        async close(path) {
          if (done || path !== f.metadata) return;
          done = true;
          await rebind(f.git);
        },
      };
    },
    expect: "binding_changed",
  },
  {
    name: "a replaced provider listing root before its open",
    layout: "rooted",
    setup: (f) => fs.mkdir(join(f.workspacePath, ".claude")),
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", "HEAD"),
      (f) => rebind(join(f.workspacePath, ".claude")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced nested control reached through its parent listing",
    layout: "rooted",
    setup: (f) =>
      fs.mkdir(join(f.workspacePath, ".claude", ".codex"), { recursive: true }),
    // The next sibling probe follows selection and precedes the open.
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", ".agents"),
      (f) => rebind(join(f.workspacePath, ".claude", ".codex")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a pointer to a replaced directory found after its visit",
    // `.git` and its worktree metadata are visited before `.claude/wt/.git`.
    layout: "nested",
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", "wt", ".git"),
      (f) => rebind(join(f.git, "worktrees", "wt")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced internal alias target before inspection",
    layout: "rooted",
    alias: true,
    hooks: (f) => {
      let done = false;
      return {
        async realpath(path) {
          if (done || path !== join(f.workspacePath, ".codex")) return;
          done = true;
          await rebind(join(f.workspacePath, "shared", "provider"));
        },
      };
    },
    expect: "binding_changed",
  },
  {
    name: "a replaced alias before its first resolution hop",
    layout: "rooted",
    alias: true,
    hooks: after(
      (f, path, count) =>
        path === join(f.workspacePath, ".codex") && count === 2,
      async (f) => {
        await fs.rm(join(f.workspacePath, ".codex"));
        await fs.symlink("shared/provider", join(f.workspacePath, ".codex"));
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "a swapped routing ancestor between attempts",
    layout: "linked",
    hooks: raceMetadata,
    between: (f) => rebind(join(f.git, "worktrees")),
    expect: "retry",
  },
  {
    name: "a replaced transcript parent between attempts",
    layout: "rooted",
    transcript: true,
    hooks: raceGit,
    between: (f) => rebind(dirname(f.transcript)),
    expect: "retry",
  },
  {
    name: "a new commondir between attempts",
    layout: "rooted",
    hooks: raceGit,
    between: (f) => fs.writeFile(join(f.git, "commondir"), ".\n"),
    expect: "retry",
  },
  {
    name: "a commondir seen only by the listing",
    layout: "rooted",
    hooks: (f) => ({
      async beforeList(path) {
        if (path === f.git) await fs.writeFile(join(f.git, "commondir"), ".\n");
      },
      afterList: (path) =>
        path === f.git && fs.rm(join(f.git, "commondir"), { force: true }),
    }),
    expect: "binding_changed",
  },
  {
    name: "an ignored sibling write",
    layout: "rooted",
    hooks: (f) => ({
      async beforeList(path) {
        if (path === f.git)
          await fs.writeFile(join(f.workspacePath, "ignored.log"), "");
      },
    }),
    expect: "pass",
  },
];

test("controls-only reacquisition retries only timestamp-only listing races of a bound route", async (t) => {
  for (const scenario of ROUTE_CASES)
    await t.test(scenario.name, (t) => runRouteCase(t, scenario));
});
