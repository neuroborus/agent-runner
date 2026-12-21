const RUNTIME_TOOLS = new Set([
  "runtime_admit",
  "runtime_activate",
  "runtime_release",
]);

const ORDINARY_TOOLS = new Set([
  "run_start",
  "run_respond",
  "run_resume",
  "run_pause",
  "run_cancel",
  "unexpected_issue_report",
  "issues_update",
  "guidance_update",
  "update_prepare",
  "update_activate",
  "update_apply",
]);

export const isRuntimeTool = (tool) => RUNTIME_TOOLS.has(tool);
export const isOrdinaryTool = (tool) => ORDINARY_TOOLS.has(tool);
