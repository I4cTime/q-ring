import { getEnvelope, type KeyringOptions } from "./keyring.js";
import { checkKeyReadPolicy, loadPolicy } from "./policy.js";

/**
 * Key visibility for an MCP caller, judged the way list_secrets judges it:
 * the key policy (deniedKeys, readableKeys, deniedTags) must let the caller
 * read the key. Audit events and anomaly findings carry no tags, so when the
 * policy has deniedTags the stored envelope is consulted through getEnvelope
 * with source "mcp", which throws on a tag denial and writes no audit entry.
 * A key with no stored envelope is judged by name alone when the policy has
 * no deniedTags, and hidden otherwise. Any error hides the key (fail closed). Results are cached per instance; build one per request.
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
      // Resolve across scopes (project, team, org, global), not only the
      // caller's scope: a prod-tagged global key must stay hidden from a
      // project-scoped health_check. Under a deniedTags policy a key that
      // cannot be found is hidden too (fail closed), since its tags are
      // unknowable.
      const { scope: _scope, ...acrossScopes } = keyringOpts;
      void _scope;
      return getEnvelope(key, { ...acrossScopes, source: "mcp" }) !== null;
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
