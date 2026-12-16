import * as filesystem from "node:fs";
import { join } from "node:path";

const { constants } = filesystem;
// Node does not expose Linux O_PATH, which pins an entry without opening it
// for I/O.
const O_PATH = 0x200000;
const descriptorPath = (fd) => `/proc/self/fd/${fd}`;
const directoryAnchor = (handle) => descriptorPath(handle.fd);
const entryPath = (path, parent) =>
  parent === undefined ? path : join(directoryAnchor(parent), path);
const directoryFlags = ({ O_RDONLY, O_DIRECTORY, O_NOFOLLOW }) =>
  O_RDONLY | O_DIRECTORY | O_NOFOLLOW;

const rawDirectoryOptions = () => ({
  withFileTypes: true,
  encoding: "buffer",
});
const rawLinkOptions = () => ({ encoding: "buffer" });

function directoryEntries(entries) {
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  return entries
    .map((entry) => ({
      name: decoder.decode(entry.name),
      directory: entry.isDirectory(),
    }))
    .sort((left, right) =>
      left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
    );
}

function syncReads(fs = filesystem) {
  function withPinned(path, flags, read) {
    const fd = fs.openSync(path, flags);
    try {
      const stat = fs.fstatSync(fd, { bigint: true });
      const anchor = descriptorPath(fd);
      read(stat, anchor, () => fs.readlinkSync(anchor));
    } finally {
      fs.closeSync(fd);
    }
  }

  return {
    metadata(path) {
      try {
        return fs.lstatSync(path, { bigint: true });
      } catch (cause) {
        if (cause.code === "ENOENT") return null;
        throw cause;
      }
    },
    realpath: (path) => fs.realpathSync(path),
    readLink: (path) => fs.readlinkSync(path, rawLinkOptions()),
    withDirectory: (path, read) =>
      withPinned(path, directoryFlags(fs.constants), read),
    withFile: (path, read) =>
      withPinned(path, O_PATH | fs.constants.O_NOFOLLOW, read),
    readDirectory: (anchor) =>
      directoryEntries(fs.readdirSync(anchor, rawDirectoryOptions())),
    readPinnedFile(anchor, limit, verify) {
      const bytes = Buffer.alloc(limit);
      let offset = 0;
      // Follow the procfs descriptor link to read the selected inode.
      const reader = fs.openSync(anchor, fs.constants.O_RDONLY);
      try {
        verify(fs.fstatSync(reader, { bigint: true }));
        while (offset < bytes.length) {
          const length = fs.readSync(
            reader,
            bytes,
            offset,
            bytes.length - offset,
          );
          if (length === 0) break;
          offset += length;
        }
      } finally {
        fs.closeSync(reader);
      }
      return bytes.subarray(0, offset);
    },
  };
}

export const workspaceInspection = Object.freeze({
  openDirectory: (fs, path, parent) =>
    fs.open(entryPath(path, parent), directoryFlags(constants)),
  directoryAnchor,
  resolveDirectory: (fs, handle) => fs.realpath(directoryAnchor(handle)),
  lstat: (fs, path, parent) =>
    fs.lstat(entryPath(path, parent), { bigint: true }),
  openFile: (fs, name, parent) =>
    fs.open(
      entryPath(name, parent),
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    ),
  pinFile: (fs, name, parent) =>
    fs.open(entryPath(name, parent), O_PATH | constants.O_NOFOLLOW),
  reopenFile: (fs, pin) => fs.open(descriptorPath(pin.fd), constants.O_RDONLY),
  async readDirectory(fs, handle) {
    return directoryEntries(
      await fs.readdir(directoryAnchor(handle), rawDirectoryOptions()),
    );
  },
  readLink: (fs, path, parent) =>
    fs.readlink(entryPath(path, parent), rawLinkOptions()),
  syncReads,
});
