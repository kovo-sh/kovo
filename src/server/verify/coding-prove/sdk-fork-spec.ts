/**
 * `kovo.fork` / `kovo.raceFork` SDK surface (`layer: verify`, documentation only): the member docs and types rendered
 * into `kovo.d.ts` for the live lab fork universe primitives (`prove-fork-universe.ts`). Registered unconditionally: a
 * run without a lab fork universe answers both with the typed catchable `fork_unavailable` rejection.
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

export const FORK_MEMBER: SdkMemberSpec = {
  type: '<T>(fn: () => Promise<T> | T) => Promise<T>',
  doc: [
    "Run `fn`'s `fetch` / `kovo.sync` hops on a fresh copy of the booted target (always disposed), URLs unchanged:",
    'wrap the whole round (no request before it, none after it). Chain decoys run on their own replayed sibling',
    'copy. `kovo.ws` / `kovo.browser`, nesting, or a run without a lab copy reject (`fork_unavailable`).',
  ],
  optional: false,
}

export const RACE_FORK_MEMBER: SdkMemberSpec = {
  type: "(fn: (twin: 'parallel' | 'serial') => Promise<void> | void) => Promise<void>",
  doc: [
    "Race twins on two fresh target copies: `fn('serial')` then `fn('parallel')`. Each call binds its own",
    '`freshState` setup, then fires the race as one `kovo.sync` (parallel) or awaited one by one (serial).',
    'Like `kovo.fork`, it wraps the whole round.',
  ],
  optional: false,
}
