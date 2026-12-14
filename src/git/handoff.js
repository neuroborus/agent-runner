import { lstat } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { decodeNullList, GitSafetyError } from "./command.js";
import { createProofBindings, proofError } from "./proof-bindings.js";

const CONTROL_FIELDS = Object.freeze([
  ["projectPath", "project-path"],
  ["head", "head"],
  ["branch", "branch"],
  ["detached", "detached-head"],
  ["refsFingerprint", "refs"],
  ["remoteConfigurationFingerprint", "remote-configuration"],
  ["identityAvailable", "identity"],
  ["identityFingerprint", "identity"],
]);
const SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const HANDOFF_GIT_PREFIX = Object.freeze(["-c", "core.hooksPath=/dev/null"]);
// Git sets bit 2 of a diff exit status when --check finds a problem.
const CHECK_EXIT_CODES = Object.freeze([0, 1, 2, 3]);
const MAX_HYGIENE_PATHS = 30;

function unique(values) {
  return [...new Set(values)];
}

function controlChanges(current, expected) {
  return CONTROL_FIELDS.filter(
    ([field]) => current[field] !== expected[field],
  ).map(([, name]) => name);
}

function contaminated(message, changes) {
  return new GitSafetyError(message, {
    changes: unique(changes),
    code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
  });
}

async function isRegularFile(path) {
  try {
    return (await lstat(path)).isFile();
  } catch (cause) {
    if (cause?.code === "ENOENT" || cause?.code === "ENOTDIR") return false;
    throw cause;
  }
}

export function createGitHandoffService({
  assertSnapshot,
  bindHandoffInspection,
  proveWitness,
  proofGit,
  stagedContentMatches,
  runGit,
  snapshot,
}) {
  function assertHandoffOptions(options) {
    if (
      options === null ||
      typeof options !== "object" ||
      Array.isArray(options) ||
      Object.keys(options).some(
        (field) =>
          ![
            "expectedSnapshot",
            "finalizedFingerprint",
            "reviewedFingerprint",
            "gitModeFingerprint",
          ].includes(field),
      )
    ) {
      throw new GitSafetyError("Polishing handoff options are invalid.", {
        code: "ERR_INVALID_POLISHING_HANDOFF",
      });
    }
    const expectedSnapshot = assertSnapshot(options.expectedSnapshot);
    if (
      typeof options.finalizedFingerprint !== "string" ||
      !SHA256_PATTERN.test(options.finalizedFingerprint) ||
      options.reviewedFingerprint !== options.finalizedFingerprint ||
      (options.gitModeFingerprint !== undefined &&
        (typeof options.gitModeFingerprint !== "string" ||
          !SHA256_PATTERN.test(options.gitModeFingerprint))) ||
      expectedSnapshot.contentFingerprint !== options.finalizedFingerprint
    ) {
      throw new GitSafetyError("Polishing handoff fingerprints are invalid.", {
        code: "ERR_INVALID_POLISHING_HANDOFF",
      });
    }
    return Object.freeze({
      expectedSnapshot,
      finalizedFingerprint: options.finalizedFingerprint,
      gitModeFingerprint: options.gitModeFingerprint,
    });
  }

  async function inspectComplete({
    expectedSnapshot,
    finalizedFingerprint,
    gitModeFingerprint,
  }) {
    async function bindForInspection(bind) {
      try {
        return await bind();
      } catch (cause) {
        if (cause?.code === "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE")
          throw uncertain();
        if (
          ["ERR_POLISHING_COMPLETION_DRIFT", "ERR_GIT_SNAPSHOT_RACE"].includes(
            cause?.code,
          )
        )
          throw contaminated(
            "Repository changed while polishing handoff was verified.",
            ["content-or-controls"],
          );
        throw cause;
      }
    }
    const bindings = await bindForInspection(() =>
      bindHandoffInspection(expectedSnapshot),
    );
    const { verify } = bindings;
    const observePaths = (paths) =>
      bindForInspection(() => bindings.observePaths(paths));
    let selection;
    const current = await snapshot(
      {
        allowedPaths: expectedSnapshot.allowedPaths,
        projectPath: expectedSnapshot.projectPath,
      },
      (entries) => {
        selection = entries;
      },
      observePaths,
    );
    const changes = CONTROL_FIELDS.filter(
      ([field]) => current[field] !== expectedSnapshot[field],
    ).map(([, name]) => name);
    if (
      current.contentFingerprint !== finalizedFingerprint ||
      (gitModeFingerprint !== undefined &&
        selection?.gitModeFingerprint !== gitModeFingerprint)
    ) {
      changes.push("content");
    }
    if (changes.length > 0) {
      throw new GitSafetyError(
        "Repository controls or content changed before polishing handoff.",
        {
          changes: unique(changes),
          code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
        },
      );
    }
    const [staged, unstaged, untracked, stagedContentMatchesExpected] =
      await Promise.all([
        runGit(
          current.projectPath,
          [
            ...HANDOFF_GIT_PREFIX,
            "diff",
            "--cached",
            "--quiet",
            "--exit-code",
            "--ignore-submodules=all",
            "--no-ext-diff",
            "--no-textconv",
          ],
          { allowedExitCodes: [0, 1] },
        ),
        runGit(
          current.projectPath,
          [
            ...HANDOFF_GIT_PREFIX,
            "diff",
            "--quiet",
            "--exit-code",
            "--ignore-submodules=all",
            "--no-ext-diff",
            "--no-textconv",
          ],
          { allowedExitCodes: [0, 1] },
        ),
        runGit(current.projectPath, [
          ...HANDOFF_GIT_PREFIX,
          "ls-files",
          "--others",
          "--exclude-standard",
          "-z",
        ]),
        stagedContentMatches(
          current.projectPath,
          current.allowedPaths,
          finalizedFingerprint,
          gitModeFingerprint,
        ),
      ]);
    const complete =
      staged.exitCode === 1 &&
      unstaged.exitCode === 0 &&
      untracked.stdout.length === 0 &&
      !selection.hasHiddenGitModeChanges &&
      stagedContentMatchesExpected;
    if (!complete) {
      await assertInspectionUnchanged(verify);
      return Object.freeze({
        complete: false,
        snapshot: current,
        selection,
        verify,
      });
    }
    const whitespace = await runGit(
      current.projectPath,
      [...HANDOFF_GIT_PREFIX, "diff", "--cached", "--check"],
      { allowedExitCodes: [0, 1, 2] },
    );
    let verifiedSelection;
    const verified = await snapshot(
      {
        allowedPaths: current.allowedPaths,
        projectPath: current.projectPath,
      },
      (entries) => {
        verifiedSelection = entries;
      },
      observePaths,
    );
    const postChanges = CONTROL_FIELDS.filter(
      ([field]) => verified[field] !== expectedSnapshot[field],
    ).map(([, name]) => name);
    if (
      verified.contentFingerprint !== finalizedFingerprint ||
      verified.indexFingerprint !== current.indexFingerprint ||
      !isDeepStrictEqual(selection, verifiedSelection)
    ) {
      postChanges.push("content-or-index");
    }
    if (postChanges.length > 0) {
      throw new GitSafetyError(
        "Repository changed while polishing handoff was verified.",
        {
          changes: unique(postChanges),
          code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
        },
      );
    }
    await assertInspectionUnchanged(verify);
    return Object.freeze({
      complete: true,
      snapshot: verified,
      selection: verifiedSelection,
      whitespace: whitespace.exitCode !== 0,
      verify,
    });
  }

  async function assertInspectionUnchanged(verify) {
    if (!(await verify()))
      throw contaminated(
        "Repository changed while polishing handoff was verified.",
        ["content-or-controls"],
      );
  }

  // Staging-independent whitespace hygiene of the bound content. It never
  // writes the index or objects; new files are checked against /dev/null so
  // repository whitespace configuration and attributes apply to each operand.
  async function checkContentHygiene(current) {
    const root = current.projectPath;
    const excluded = new Set(current.allowedPaths);
    let tracked = false;
    if (current.head !== null) {
      // Literal pathspecs also match directory descendants, so exact
      // allowed-path membership is applied to the changed-path list as
      // content.js does. A retained path replaced by (or replacing) a directory
      // could select an excluded descendant, so those descendants are excluded
      // explicitly; changed leaves nest at most one level across HEAD and the
      // worktree, so such an exclude never drops a retained path.
      const changed = decodeNullList(
        (
          await runGit(root, [
            ...HANDOFF_GIT_PREFIX,
            "diff",
            "--name-only",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=all",
            "-z",
            current.head,
            "--",
          ])
        ).stdout,
        "Tracked Git paths",
      );
      const checked = changed.filter((path) => !excluded.has(path));
      const shadowed = changed.filter(
        (path) =>
          excluded.has(path) &&
          checked.some((retained) => path.startsWith(`${retained}/`)),
      );
      if (checked.length > 0) {
        const result = await runGit(
          root,
          [
            ...HANDOFF_GIT_PREFIX,
            "diff",
            "--check",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=all",
            current.head,
            "--",
            ...(checked.length === changed.length
              ? []
              : [
                  ...checked.map((path) => `:(top,literal)${path}`),
                  ...shadowed.map((path) => `:(top,literal,exclude)${path}`),
                ]),
          ],
          { allowedExitCodes: CHECK_EXIT_CODES },
        );
        tracked = result.exitCode >= 2;
      }
    }
    const candidates = decodeNullList(
      (
        await runGit(root, [
          ...HANDOFF_GIT_PREFIX,
          "ls-files",
          "--others",
          "--exclude-standard",
          "-z",
        ])
      ).stdout,
      "Untracked Git paths",
    );
    if (current.head === null) {
      candidates.push(
        ...decodeNullList(
          (
            await runGit(root, [
              ...HANDOFF_GIT_PREFIX,
              "ls-files",
              "--cached",
              "-z",
            ])
          ).stdout,
          "Git index paths",
        ),
      );
    }
    const failed = [];
    for (const path of [...new Set(candidates)].sort()) {
      if (excluded.has(path) || !(await isRegularFile(join(root, path)))) {
        continue;
      }
      const result = await runGit(
        root,
        [
          ...HANDOFF_GIT_PREFIX,
          "diff",
          "--no-index",
          "--check",
          "--no-ext-diff",
          "--no-textconv",
          "--",
          "/dev/null",
          // Git reads a bare "-" operand as stdin even after "--".
          path === "-" ? "./-" : path,
        ],
        { allowedExitCodes: CHECK_EXIT_CODES },
      );
      if (result.exitCode >= 2) failed.push(path);
    }
    if (!tracked && failed.length === 0) {
      return Object.freeze({ status: "clean" });
    }
    return Object.freeze({
      status: "whitespace",
      tracked,
      paths: Object.freeze(failed.slice(0, MAX_HYGIENE_PATHS)),
      omitted: Math.max(0, failed.length - MAX_HYGIENE_PATHS),
    });
  }

  async function inspectContentHygiene(options) {
    if (
      options === null ||
      typeof options !== "object" ||
      Array.isArray(options) ||
      Object.keys(options).some(
        (field) =>
          ![
            "expectedSnapshot",
            "contentFingerprint",
            "gitModeFingerprint",
          ].includes(field),
      ) ||
      typeof options.contentFingerprint !== "string" ||
      !SHA256_PATTERN.test(options.contentFingerprint) ||
      (options.gitModeFingerprint !== undefined &&
        (typeof options.gitModeFingerprint !== "string" ||
          !SHA256_PATTERN.test(options.gitModeFingerprint)))
    ) {
      throw new GitSafetyError("Content hygiene options are invalid.", {
        code: "ERR_INVALID_POLISHING_HANDOFF",
      });
    }
    const expectedSnapshot = assertSnapshot(options.expectedSnapshot);
    const snapshotOptions = {
      allowedPaths: expectedSnapshot.allowedPaths,
      projectPath: expectedSnapshot.projectPath,
    };
    let modeFingerprint;
    const observeMode =
      options.gitModeFingerprint === undefined
        ? undefined
        : (selection) => {
            modeFingerprint = selection.gitModeFingerprint;
          };
    const before = await snapshot(snapshotOptions, observeMode);
    const changes = controlChanges(before, expectedSnapshot);
    if (
      before.contentFingerprint !== options.contentFingerprint ||
      modeFingerprint !== options.gitModeFingerprint
    ) {
      changes.push("content");
    }
    if (before.indexFingerprint !== expectedSnapshot.indexFingerprint) {
      changes.push("index");
    }
    if (changes.length > 0) {
      throw contaminated(
        "Repository controls or content changed before hygiene inspection.",
        changes,
      );
    }
    const inspected = await checkContentHygiene(before);
    modeFingerprint = undefined;
    const after = await snapshot(snapshotOptions, observeMode);
    const postChanges = controlChanges(after, before);
    if (
      after.contentFingerprint !== before.contentFingerprint ||
      modeFingerprint !== options.gitModeFingerprint
    ) {
      postChanges.push("content");
    }
    if (after.indexFingerprint !== before.indexFingerprint) {
      postChanges.push("index");
    }
    if (postChanges.length > 0) {
      throw contaminated(
        "Repository changed during hygiene inspection.",
        postChanges,
      );
    }
    return inspected;
  }

  function uncertain() {
    return proofError("ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN");
  }

  function assertStagedHygiene(inspected) {
    if (!inspected.whitespace) return;
    const error = new GitSafetyError(
      "Verified staged polishing content has whitespace errors.",
      { code: "ERR_POLISHING_HANDOFF_WHITESPACE" },
    );
    error.inspection = Object.freeze({
      snapshot: inspected.snapshot,
      indexChanged: inspected.indexChanged,
    });
    throw error;
  }

  async function inspectHandoff(
    options,
    { requireWitness = false, scopePaths } = {},
  ) {
    const binding = assertHandoffOptions(options);
    const { expectedSnapshot } = binding;
    const inspected = await inspectComplete(binding);
    const indexChanged =
      inspected.snapshot.indexFingerprint !== expectedSnapshot.indexFingerprint;
    if (!inspected.complete && indexChanged) {
      throw contaminated(
        "Polishing handoff found an incomplete or contaminated index.",
        ["index"],
      );
    }
    let witness = null;
    if (!indexChanged && (inspected.complete || requireWitness)) {
      try {
        witness = await proveWitness(
          expectedSnapshot,
          inspected.selection,
          scopePaths,
        );
      } catch (cause) {
        if (
          !["ERR_POLISHING_COMPLETION_DRIFT", "ERR_GIT_SNAPSHOT_RACE"].includes(
            cause?.code,
          )
        )
          throw cause;
      }
      if (!witness) throw uncertain();
    }
    await assertInspectionUnchanged(inspected.verify);
    if (inspected.complete) assertStagedHygiene({ ...inspected, indexChanged });
    return {
      status: inspected.complete ? "complete" : "untouched",
      snapshot: inspected.snapshot,
      witness,
      verify: inspected.verify,
    };
  }

  async function inspectPolishingHandoff(options, settings) {
    const { status, snapshot, witness } = await inspectHandoff(
      options,
      settings,
    );
    return Object.freeze({
      status,
      snapshot,
      ...(settings?.requireWitness ? { witness } : {}),
    });
  }

  async function stagePolishingHandoff(
    options,
    acceptedWitness,
    { scopePaths, discover, checkConfiguration, beforeAdd, stopSignal } = {},
  ) {
    const inspected = await inspectHandoff(options, {
      requireWitness: true,
      scopePaths,
    });
    if (inspected.status === "complete") return inspected.snapshot;
    await checkConfiguration?.(proofGit.inspectPath);
    const scope = await discover?.(proofGit, createProofBindings);
    function rejectScopeDrift(drift) {
      if (!drift) return;
      const cause = proofError("ERR_POLISHING_COMPLETION_DRIFT");
      cause.proofDrift = drift;
      throw cause;
    }
    rejectScopeDrift(scope?.drift);
    if (scope?.unavailable) throw uncertain();
    const binding = assertHandoffOptions(options);
    const { expectedSnapshot, finalizedFingerprint, gitModeFingerprint } =
      binding;
    let hygiene;
    try {
      hygiene = await inspectContentHygiene({
        expectedSnapshot,
        contentFingerprint: finalizedFingerprint,
        gitModeFingerprint,
      });
    } catch (cause) {
      rejectScopeDrift(await scope?.verify());
      throw cause;
    }
    if (hygiene.status === "clean") await beforeAdd?.();
    rejectScopeDrift(await scope?.verify());
    if (hygiene.status !== "clean") {
      throw new GitSafetyError(
        "Polishing handoff content has whitespace errors; nothing was staged.",
        { code: "ERR_POLISHING_HANDOFF_UNSTAGED_WHITESPACE" },
      );
    }
    if (
      (acceptedWitness && !(await acceptedWitness.verify())) ||
      !(await inspected.witness.verify()) ||
      !(await inspected.verify())
    )
      throw uncertain();
    // Honor stops observed during these reads without canceling a started add.
    stopSignal?.throwIfAborted();
    await runGit(expectedSnapshot.projectPath, [
      ...HANDOFF_GIT_PREFIX,
      "add",
      "-A",
    ]);
    const completed = await inspectComplete(binding);
    if (!completed.complete) {
      throw new GitSafetyError("Polishing handoff is incomplete.", {
        code: "ERR_POLISHING_HANDOFF_INCOMPLETE",
      });
    }
    assertStagedHygiene({
      ...completed,
      indexChanged:
        completed.snapshot.indexFingerprint !==
        expectedSnapshot.indexFingerprint,
    });
    return completed.snapshot;
  }

  return Object.freeze({
    inspectContentHygiene,
    inspectPolishingHandoff,
    stagePolishingHandoff,
  });
}
