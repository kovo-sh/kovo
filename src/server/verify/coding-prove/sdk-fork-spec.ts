/**
 * `kovo.fork` SDK surface (`layer: verify`, documentation only): the member doc and type rendered into `kovo.d.ts` for
 * the live lab fork universe primitive (`prove-fork-universe.ts`). Registered unconditionally: a run without a lab fork
 * universe answers it with the typed catchable `fork_unavailable` rejection. Race / prerequisite twins on fresh forks
 * are `kovo.prove({ twins })` (`prove-twin-race.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

export const FORK_MEMBER: SdkMemberSpec = {
  type: '<T>(fn: () => Promise<T> | T) => Promise<T>',
  doc: [
    'Run `fn` (`fetch`, `kovo.sync`, `kovo.ws`, pages, `loginAs`) on a fresh copy of the booted target (always',
    'disposed), URLs unchanged.',
    'A `kovo.prove` round on a forkable lab already runs on its own copy, and this call reuses it. In an explore round',
    'wrap the whole script (no request before it, none after it).',
    'A second approved origin inside it (`fork_scope_unsupported`), or a run without a lab copy (`fork_unavailable`),',
    'rejects.',
  ],
  optional: false,
}
