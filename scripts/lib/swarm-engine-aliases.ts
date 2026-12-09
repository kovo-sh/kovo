/**
 * Short coding-swarm engine aliases shared by the arena CLIs (`scripts/arena-race.ts --engines`,
 * `scripts/recall-canary.mjs --engine / --engines`): `minimal`, `high-coord`, `accelerated` and `coord-v2` resolve to
 * their `coding-swarm-<alias>` arena engine ids. Any other selector (a full id, `default`) passes through unchanged and
 * is resolved — or rejected — by the experiment registry itself.
 */
const ENGINE_PREFIX = 'coding-swarm-'

/** Every coding-swarm arena engine id that has a short alias. */
export const SWARM_ENGINE_IDS: readonly string[] = Object.freeze([
  'coding-swarm-minimal',
  'coding-swarm-high-coord',
  'coding-swarm-accelerated',
  'coding-swarm-coord-v2',
])

/** Short alias -> arena engine id. */
export const ENGINE_ALIASES: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(SWARM_ENGINE_IDS.map(id => [id.slice(ENGINE_PREFIX.length), id])),
)

export function resolveEngineAlias(selector: string): string {
  return Object.hasOwn(ENGINE_ALIASES, selector) ? ENGINE_ALIASES[selector]! : selector
}
