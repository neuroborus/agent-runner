import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";

export const gitPathProbe = Object.freeze({
  realpath(path) {
    return realpath(path);
  },
  lstat(...args) {
    return lstat(...args);
  },
  async hasCanonicalName(path) {
    return (await realpath(path)) === path;
  },
  openDirectory(path) {
    return open(
      path,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
  },
  directoryPath(handle) {
    return `/proc/self/fd/${handle.fd}`;
  },
  isNullDevice(path, stat) {
    return path === "/dev/null" && stat.isCharacterDevice();
  },
  legacyObjectDenialPath() {
    // fdinfo contains descriptor metadata and has no Git object fanout.
    return "/proc/self/fdinfo";
  },
});
