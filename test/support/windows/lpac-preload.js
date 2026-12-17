import { registerHooks } from "node:module";

import {
  requestLpacQualification,
  selectLpacLauncher,
} from "./lpac-qualification.js";

export {
  provedNoLpacPayload as provedNoJobPayload,
  launchLpacQuery as launchJobProcess,
} from "./lpac-qualification.js";

const sealedQuery = new URL(
  "../../../src/platform/windows/sealed-query.js",
  import.meta.url,
).href;

requestLpacQualification();

// The Node test controller also loads --import. Only its test execution
// contexts install the substitution. Other consumers retain the real Job.
if (
  process.platform === "win32" &&
  process.env.NODE_TEST_CONTEXT === "child-v8"
) {
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (
        context.parentURL === sealedQuery &&
        specifier === "./job-launch.js"
      ) {
        selectLpacLauncher();
        return nextResolve(import.meta.url, context);
      }
      return nextResolve(specifier, context);
    },
  });
}
