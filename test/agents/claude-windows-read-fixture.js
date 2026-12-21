import { createServer } from "node:net";
import { win32 } from "node:path";

import { NativeWitnessError } from "./claude-native-fixture.js";

export const SCENARIO = "windows-claude-restricted-read";
export const SYNTHETIC_KEY = "sk-ant-synthetic-restricted-stdio-fixture";
export const CLAUDE_VERSION = "2.1.353";
export const CLAUDE_SHA256 =
  "133e0a0bcd1da2ce0184474e050d8976e76b8697e499b46b537adb4af905c9db";

export function windowsSystemEnvironment(systemRoot) {
  return {
    SystemRoot: systemRoot,
    SystemDrive: win32.parse(systemRoot).root.slice(0, 2),
    WINDIR: systemRoot,
    ComSpec: win32.join(systemRoot, "System32", "cmd.exe"),
    PATHEXT: ".COM;.EXE;.BAT;.CMD",
    PATH: win32.join(systemRoot, "System32"),
  };
}

export function buildWindowsReadEnvironment({
  systemRoot,
  scratch,
  stubPort,
  proxyPort,
}) {
  const proxy = `http://127.0.0.1:${proxyPort}`;
  return {
    ...windowsSystemEnvironment(systemRoot),
    HOME: scratch.home,
    USERPROFILE: scratch.home,
    APPDATA: scratch.appdata,
    LOCALAPPDATA: scratch.localAppdata,
    TEMP: scratch.temp,
    TMP: scratch.temp,
    CLAUDE_CONFIG_DIR: scratch.config,
    ANTHROPIC_API_KEY: SYNTHETIC_KEY,
    ANTHROPIC_BASE_URL: `http://127.0.0.1:${stubPort}`,
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    ALL_PROXY: proxy,
    NO_PROXY: "127.0.0.1",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    DISABLE_AUTOUPDATER: "1",
    CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "1",
    ENABLE_CLAUDEAI_MCP_SERVERS: "false",
    ENABLE_TOOL_SEARCH: "false",
    MCP_TIMEOUT: "15000",
  };
}

export function isDrivePath(path) {
  return (
    typeof path === "string" &&
    /^[a-z]:\\/iu.test(path) &&
    !/[:*?"<>|\p{Cc}]/u.test(path.slice(2)) &&
    win32.normalize(path) === path
  );
}

export function admitWindowsReadEnvironment(environment, binding) {
  const { systemRoot, scratch, stubPort, proxyPort } = binding;
  const expected = buildWindowsReadEnvironment(binding);
  const isPort = (port) => Number.isInteger(port) && port > 0 && port <= 65535;
  const directories = ["home", "appdata", "localAppdata", "temp", "config"];
  if (
    !isDrivePath(systemRoot) ||
    !isDrivePath(scratch.root) ||
    !directories.every(
      (name) =>
        isDrivePath(scratch[name]) &&
        win32.relative(scratch.root, win32.dirname(scratch[name])) === "",
    ) ||
    !isPort(stubPort) ||
    !isPort(proxyPort) ||
    stubPort === proxyPort ||
    Object.keys(environment).length !== Object.keys(expected).length ||
    !Object.entries(expected).every(
      ([name, value]) =>
        Object.hasOwn(environment, name) && environment[name] === value,
    )
  )
    throw new NativeWitnessError(SCENARIO, "launch-route-unadmitted");
}

export function createRefusingProxy() {
  let attempts = 0;
  const server = createServer((socket) => {
    attempts += 1;
    socket.destroy();
  });
  return { server, attempts: () => attempts };
}
