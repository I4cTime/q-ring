import { getEnvelope, type KeyringOptions } from "./keyring.js";
import { checkKeyReadPolicy, loadPolicy } from "./policy.js";

/**
 * Key visibility for an MCP caller, judged the way list_secrets judges it:
 * the key policy (deniedKeys, readableKeys, deniedTags) must let the caller
 * read the key. Audit events and anomaly findings carry no tags, so when the
 * policy has deniedTags the stored envelope is consulted through getEnvelope
 * with source "mcp", which throws on a tag denial and writes no audit entry.
 * A key with no stored envelope is judged by name alone. Any error hides the
 * key (fail closed). Results are cached per instance; build one per request.
 */
export interface KeyVisibility {
  isKeyVisible: (key: string) => boolean;
}

export function mcpKeyVisibility(keyringOpts: KeyringOptions): KeyVisibility {
  const cache = new Map<string, boolean>();
  const judge = (key: string): boolean => {
    try {
      if (!checkKeyReadPolicy(key, undefined, keyringOpts.projectPath).allowed) return false;
      if (!loadPolicy(keyringOpts.projectPath).mcp?.deniedTags?.length) return true;
      getEnvelope(key, { ...keyringOpts, source: "mcp" });
      return true;
    } catch {
      return false;
    }
  };
  return {
    isKeyVisible: (key) => {
      let visible = cache.get(key);
      if (visible === undefined) {
        visible = judge(key);
        cache.set(key, visible);
      }
      return visible;
    },
  };
}
