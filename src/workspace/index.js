export { WorkspaceSafetyError } from "./paths.js";
export { createWorkspaceService } from "./service.js";
export {
  describeSnapshotRace,
  describeSnapshotRaceDetail,
  markSnapshotRaceTurnResult,
  normalizeSnapshotRace,
  observeSnapshotRace,
  projectSnapshotPause,
  SNAPSHOT_RACE_CODE,
  SNAPSHOT_RACE_SCOPES,
  SNAPSHOT_RACE_WORKSPACE_GUARDS,
  workspaceChangePause,
} from "./snapshot-race.js";
