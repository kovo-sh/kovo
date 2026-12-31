/**
 * `kovo.fork` / `kovo.coldRestart` SDK surface (`layer: verify`, documentation only): the member docs and types rendered
 * into `kovo.d.ts` for the lab fork primitives (`prove-fork-universe.ts`, `prove-cold-restart.ts`). Registered unconditionally: a run without a lab fork
 * universe answers it with the typed catchable `fork_unavailable` rejection. Race twins on fresh forks are a `kovo.probe`
 * that calls `kovo.sync` (`prove-twin-race.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

export const FORK_MEMBER: SdkMemberSpec = {
  type: '<T>(fn: () => Promise<T> | T) => Promise<T>',
  doc: [
    'Run `fn` (`fetch`, `kovo.sync`, `kovo.ws`, pages, `loginAs`) on a fresh copy of the booted target (always',
    'disposed), URLs unchanged.',
    'A `kovo.probe` round on a forkable lab already runs on its own copy, and this call reuses it. In an explore round',
    'wrap the whole script (no request before it, none after it).',
    'A second approved origin inside it (`fork_scope_unsupported`), or a run without a lab copy (`fork_unavailable`),',
    'rejects.',
  ],
  optional: false,
}

export const COLD_RESTART_MEMBER: SdkMemberSpec = {
  type: '() => Promise<void>',
  doc: [
    "Stop and start the app of this proof's own copy of the target; its databases keep their rows. Once per round, in a",
    'proof that names no oracle (or `temporal_revocation` `same_surface_reuse`): does a revoked credential the app refused',
    'work again after a restart? Bind the slots with `kovo.control`, and the revocation or last replay with `kovo.probe`.',
    'After it no user is signed in again, so every read shows what the restarted app does with the credential it',
    'already had. Rejects with `fork_unavailable` on the live target or a copy that cannot restart.',
  ],
  optional: false,
}
