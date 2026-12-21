// Comparison of held anchor observations and directory listings.
const OBSERVATION = [
  "dev",
  "ino",
  "mode",
  "nlink",
  "size",
  "birthtimeNs",
  "mtimeNs",
  "ctimeNs",
];

export const sameObservation = (before, after) =>
  after.isDirectory() === before.isDirectory() &&
  after.isFile() === before.isFile() &&
  OBSERVATION.every((field) => before[field] === after[field]);

export function sameListing(before, after) {
  if (
    !sameObservation(before.stats, after.stats) ||
    before.entries.length !== after.entries.length
  )
    return false;
  const names = new Map(after.entries.map((entry) => [entry.name, entry]));
  return before.entries.every(({ name, kind, ino }) => {
    const entry = names.get(name);
    return entry?.kind === kind && entry.ino === ino;
  });
}
export function sameIdentity(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.birthtimeNs === right.birthtimeNs
  );
}
