import { ConfigurationError, CURRENT } from "./parsing.js";

export function selectedProfile(configuration, selection, path) {
  if (selection === CURRENT) {
    return null;
  }
  if (!Object.hasOwn(configuration.profiles, selection)) {
    throw new ConfigurationError(
      `${path} selects unknown profile: ${selection}.`,
      { code: "ERR_UNKNOWN_PROFILE" },
    );
  }
  return configuration.profiles[selection];
}

export function profileImplementation(profile, providers) {
  return profile === null ? CURRENT : providers.resolveTrustedProfile(profile);
}
