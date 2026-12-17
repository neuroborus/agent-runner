import { win32 } from "node:path";

const GIT_PATHS = {
  HOME: "",
  USERPROFILE: "",
  XDG_CONFIG_HOME: "",
  GIT_DIR: "git",
  GIT_COMMON_DIR: "git",
  GIT_WORK_TREE: "worktree",
  GIT_OBJECT_DIRECTORY: "git/objects",
  GIT_CONFIG_GLOBAL: "global",
};
const GIT_CONTROLS = {
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_ATTR_NOSYSTEM: "1",
  GIT_TERMINAL_PROMPT: "0",
  GIT_OPTIONAL_LOCKS: "0",
  GIT_NO_REPLACE_OBJECTS: "1",
  GIT_NO_LAZY_FETCH: "1",
  GIT_ALLOW_PROTOCOL: "",
};

export function queryEnvironment(
  env,
  { probe, projected, profile, windowsDirectory, system32 },
) {
  const root = projected("");
  const startup = {
    SystemRoot: windowsDirectory,
    PATH: system32,
    TEMP: root,
    TMP: root,
    APPDATA: profile.roaming,
    LOCALAPPDATA: profile.local,
  };
  const expected = probe
    ? {}
    : {
        ...Object.fromEntries(
          Object.entries(GIT_PATHS).map(([name, path]) => [
            name,
            projected(path),
          ]),
        ),
        ...GIT_CONTROLS,
      };
  const supplied = new Map();
  const reserved = new Set(
    Object.keys(startup).map((name) => name.toUpperCase()),
  );
  for (const [name, value] of Object.entries(env)) {
    const key = name.toUpperCase();
    if (reserved.has(key) || supplied.has(key) || !Object.hasOwn(expected, key))
      throw new Error("Windows sealed query environment is not confined.");
    supplied.set(key, value);
  }
  for (const [name, value] of Object.entries(expected)) {
    if (supplied.get(name) !== value)
      throw new Error(
        "Windows sealed query environment changed its projected settings.",
      );
  }
  return {
    ...startup,
    ...(probe
      ? { HOME: root, USERPROFILE: root, XDG_CONFIG_HOME: root }
      : expected),
  };
}

export function queryLiveConfigPaths(profile) {
  return [
    win32.join(profile.userProfile, ".gitconfig"),
    win32.join(profile.userProfile, ".config", "git", "config"),
    win32.join(profile.roaming, "Git", "config"),
    win32.join(profile.local, "Git", "config"),
  ];
}
