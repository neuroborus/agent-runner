import { compose } from "node:stream";
import { run } from "node:test";
import { dot } from "node:test/reporters";

const [concurrencyFlag] = process.execArgv;
const concurrency = Number(concurrencyFlag?.split("=")[1]);
const controller = new AbortController();
const tests = run({
  concurrency,
  files: process.argv.slice(2),
  isolation: "process",
  signal: controller.signal,
});
tests.on("test:summary", ({ success }) => {
  if (!success) process.exitCode = 1;
});
const reporter = compose(tests, dot);
reporter.pipe(process.stdout);

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    if (controller.signal.aborted) return;
    // Stop reporting as the CLI does and let workers handle cancellation.
    reporter.unpipe(process.stdout);
    reporter.resume();
    process.exitCode = 1;
    controller.abort();
    // A worker can handle SIGTERM and keep running. Preserve the CLI's exit.
    setTimeout(() => process.exit(1), 1_000).unref();
  });
}
