import { decodeUtf8 } from "./command.js";
import { unsupportedWindowsRepository } from "./windows-bindings.js";

const CONFIG_LIMIT = 1024 * 1024;
const MAX_CONFIG_FILES = 32;

function invalidConfig() {
  return unsupportedWindowsRepository(
    "Windows Git configuration is unsupported or ambiguous.",
  );
}

function parseValue(source) {
  source = source.replace(/^[ \t]+/u, "");
  let quoted = false;
  let value = "";
  let whitespace = "";
  for (let index = 0; index < source.length; index++) {
    const character = source[index];
    if (!quoted && (character === "#" || character === ";")) break;
    if (!quoted && /[ \t]/u.test(character)) {
      whitespace += character;
      continue;
    }
    value += whitespace;
    whitespace = "";
    if (character === '"') quoted = !quoted;
    else if (character === "\\") {
      const next = source[++index];
      const escape = { '"': '"', "\\": "\\", n: "\n", t: "\t", b: "\b" };
      if (!Object.hasOwn(escape, next)) throw invalidConfig();
      value += escape[next];
    } else value += character;
  }
  if (quoted) throw invalidConfig();
  return value;
}

function* configEntries(bytes) {
  const text = decodeUtf8(bytes, "Git config").replace(/^\uFEFF/u, "");
  let section;
  let subsection;
  for (const raw of text.split(/\r?\n/u)) {
    if (/[\x00-\x08\x0b-\x1f\x7f]/u.test(raw)) throw invalidConfig();
    const line = raw.replace(/^[ \t]+/u, "");
    if (line === "" || /^[#;]/u.test(line)) continue;
    if (line.startsWith("[")) {
      const header =
        /^\[([a-z0-9-]+)(\.[a-z0-9.-]+|[ \t]+"(?:[^"\\]|\\["\\])*")?\][ \t]*(?:[#;].*)?$/iu.exec(
          line,
        );
      if (header === null) throw invalidConfig();
      section = header[1].toLowerCase();
      subsection = header[2] !== undefined;
      if (
        section === "includeif" ||
        section === "extensions" ||
        (subsection && (section === "core" || section === "include"))
      )
        throw invalidConfig();
      continue;
    }
    const pair = /^([a-z][a-z0-9-]*)[ \t]*(?:=(.*)|[#;].*)?$/iu.exec(line);
    if (section === undefined || pair === null) throw invalidConfig();
    if (!subsection)
      yield [
        `${section}.${pair[1].toLowerCase()}`,
        pair[2] === undefined ? null : parseValue(pair[2]),
      ];
    else if (pair[2] !== undefined) parseValue(pair[2]);
  }
}

function gitBoolean(value) {
  if (value === undefined) return false;
  if (value === null || /^(true|yes|on|1)$/iu.test(value)) return true;
  if (/^(false|no|off|0|)$/iu.test(value)) return false;
  throw invalidConfig();
}

function absoluteChild(base, suffix) {
  if (!/^[a-z]:[\\/]/iu.test(base)) throw invalidConfig();
  return `${base.replace(/[\\/]$/u, "")}/${suffix}`;
}

export function windowsGitConfigEnvironment(env) {
  const config = new Map();
  for (const [key, value] of Object.entries(env)) {
    const name = key.toUpperCase();
    if (
      !/^(?:GIT_CONFIG(?:_|$)|GIT_ATTR_NOSYSTEM$|HOME$|XDG_CONFIG_HOME$)/u.test(
        name,
      ) ||
      value === undefined
    )
      continue;
    if (config.has(name) || typeof value !== "string") throw invalidConfig();
    config.set(name, value);
  }
  if (
    config.get("GIT_CONFIG") ||
    config.get("GIT_CONFIG_PARAMETERS") ||
    (config.has("GIT_CONFIG_COUNT") && config.get("GIT_CONFIG_COUNT") !== "0")
  )
    throw invalidConfig();
  return config;
}

export async function observeWindowsGitConfig(
  bindings,
  env,
  root,
  gitDir,
  commonDir,
) {
  const { child, parent, read, route } = bindings;
  const settings = new Map();
  const localSettings = new Map();
  const home = env.get("HOME");
  const xdg =
    env.get("XDG_CONFIG_HOME") || (home && absoluteChild(home, ".config"));
  let configCount = 0;

  async function readConfig(node, depth = 0, directLocal = false) {
    if (node === null) return;
    if (++configCount > MAX_CONFIG_FILES || depth > 10) throw invalidConfig();
    for (const [key, value] of configEntries(await read(node, CONFIG_LIMIT))) {
      if (key === "include.path") {
        if (!value) throw invalidConfig();
        await readConfig(await configuredFile(value, parent(node)), depth + 1);
      } else {
        if (directLocal) localSettings.set(key, value);
        settings.set(key, value);
      }
    }
  }

  function expand(value) {
    if (
      !value ||
      value.startsWith("%(") ||
      (value.startsWith("~") && (!home || !/^~[\\/]/u.test(value)))
    )
      throw invalidConfig();
    return value.startsWith("~") ? absoluteChild(home, value.slice(2)) : value;
  }

  async function configuredFile(value, base) {
    return route(expand(value), base, "file", true);
  }

  // Environment overrides are literal and have no base for relative paths.
  if (!gitBoolean(env.get("GIT_CONFIG_NOSYSTEM"))) {
    const system = env.get("GIT_CONFIG_SYSTEM");
    if (!system) throw invalidConfig();
    await readConfig(await route(system, undefined, "file", true));
  }
  if (env.has("GIT_CONFIG_GLOBAL")) {
    await readConfig(
      await route(env.get("GIT_CONFIG_GLOBAL"), undefined, "file", true),
    );
  } else {
    if (!home || !xdg) throw invalidConfig();
    await readConfig(await configuredFile(absoluteChild(xdg, "git/config")));
    await readConfig(await configuredFile(absoluteChild(home, ".gitconfig")));
  }
  const local = await child(commonDir, "config", "file");
  await readConfig(local, 0, true);
  if ((await child(gitDir, "config.worktree", "file")) !== null)
    throw invalidConfig();

  // Both early repository settings and the fully expanded configuration
  // must establish the same worktree. Includes cannot hide a local redirect.
  for (const source of [localSettings, settings]) {
    if (
      (source.has("core.repositoryformatversion") &&
        source.get("core.repositoryformatversion") !== "0") ||
      gitBoolean(source.get("core.bare"))
    )
      throw invalidConfig();
    if (
      source.has("core.worktree") &&
      (await route(source.get("core.worktree"), gitDir, "directory")) !== root
    )
      throw unsupportedWindowsRepository(
        "The effective Git worktree could not be proved.",
      );
  }

  // No executable-derived system attributes path is assumed.
  async function bindGlobalRule(key, fallback) {
    if (!settings.has(key) && !fallback) throw invalidConfig();
    const file = await configuredFile(
      settings.has(key) ? settings.get(key) : fallback,
      root,
    );
    if (file !== null) await read(file, CONFIG_LIMIT, true);
  }

  return async function bindGlobalRules() {
    if (!gitBoolean(env.get("GIT_ATTR_NOSYSTEM"))) throw invalidConfig();
    for (const [key, name] of [
      ["core.attributesfile", "attributes"],
      ["core.excludesfile", "ignore"],
    ])
      await bindGlobalRule(key, xdg && absoluteChild(xdg, `git/${name}`));
  };
}
