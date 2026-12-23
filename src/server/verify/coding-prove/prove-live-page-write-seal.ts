/**
 * The live principal-write seal of one scoped browser page (`layer: verify`): the ONE request guard `kovo.browser`
 * visits and sessions, `user.newPage()` pages and sealed arm renders open with. Every request the page sends is judged
 * by `assertNoLivePrincipalWrite` before the broker or the page's proxy may dial the target.
 *
 * A withheld write would read as "the target changed nothing", which is what a negative control must prove, so a
 * refusal is never silent: it fails the `kovo.diff` phase that opened the page closed, and `refused` hands it to a
 * caller that reads the page itself as evidence.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { BrowserRequestGuard } from '../../boundary/browser/wire-tap-request-guard.ts'
import { noteDiffArmUnrecordedPageHop } from './prove-diff.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { assertNoLivePrincipalWrite } from './prove-live-principal-seal.ts'
import type { RoundState } from './prove-round-state.ts'

export interface LivePageWriteSeal {
  readonly requestGuard: BrowserRequestGuard
  /** The page's first refused request (`null`: none so far). */
  readonly refused: () => Error | null
}

/** Open the seal of one page about to load; call it in the async context (`kovo.diff` phase) that opens the page. */
export function openLivePageWriteSeal(core: ProveHostCore, state: RoundState): LivePageWriteSeal {
  const inOpener = AsyncLocalStorage.snapshot()
  let first: Error | null = null
  return Object.freeze({
    requestGuard: Object.freeze({
      kind: 'admitted' as const,
      admit: async ({ method, url }: { readonly method: string; readonly url: string }) => {
        try {
          // A scoped page always dials the canonical target; a forked round's page is refused by its quiesce admission.
          const dial = { kind: 'canonical' } as const
          await assertNoLivePrincipalWrite(core, state, { dial, method, url: new URL(url) })
        } catch (err) {
          first ??= err instanceof Error ? err : new Error(String(err))
          inOpener(noteDiffArmUnrecordedPageHop)
          throw err
        }
      },
    }),
    refused: () => first,
  })
}
