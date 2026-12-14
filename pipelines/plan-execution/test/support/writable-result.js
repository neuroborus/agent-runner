import {
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
} from "../../src/schemas.js";
import { implementationCompleted } from "./runtime.js";

export const malformed = () => ({
  ...implementationCompleted(),
  reason: "PRIVATE_REJECTED_VALUE",
});
export const resultCalls = (fixture, schema = IMPLEMENTATION_SCHEMA) =>
  fixture.calls.worker.filter(
    (request) =>
      request.schema === schema ||
      (schema === FINDING_RESOLUTION_SCHEMA &&
        request.schema === FINDING_RECOVERY_SCHEMA),
  );
