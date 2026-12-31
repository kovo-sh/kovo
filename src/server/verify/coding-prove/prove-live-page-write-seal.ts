/**
 * The live principal-write seal of one scoped browser page (`layer: verify`): the ONE request guard `kovo.browser`
 * visits and sessions, `user.newPage()` pages, sealed arm renders and the reflected inert control open with. Every request
 * the page sends (a redirect that repeats a write included) is judged by `assertNoLivePrincipalWrite`, every WebSocket
 * message by `assertNoUnprovenLiveMessage`, and every CONNECT tunnel the host cannot read by `assertNoOpaqueLiveTunnel`,
 * before the target sees it.
 *
 * A withheld write would read as "the target changed nothing", which is what a negative control must prove, so a
 * refusal is never silent: it fails the `kovo.diff` phase that opened the page closed, `refused` hands it to a caller
 * that reads the page itself as evidence, and `withheldPageWriteOf` voids the proof round whatever its script caught.
 */
import type {
  BrowserRequestGuard,
  PageClientMessage,
} from '../../boundary/browser/wire-tap-request-guard.ts'
import { bindContractSnapshot } from '../../core/contracts/index.ts'
import { noteDiffArmUnrecordedPageHop } from './prove-diff.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  assertNoLivePrincipalWrite,
  assertNoOpaqueLiveTunnel,
  assertNoUnprovenLiveMessage,
} from './prove-live-principal-seal.ts'
import type { RoundState } from './prove-round-state.ts'

export interface LivePageWriteSeal {
  readonly requestGuard: Extract<BrowserRequestGuard, { readonly kind: 'admitted' }>
  /** The page's first refused request (`null`: none so far). */
  readonly refused: () => Error | null
}

/** The first page request the host withheld in each round (an entry dies with its round's state). */
const withheldWrites = new WeakMap<Pick<RoundState, 'fork'>, Error>()

/** Why the host withheld a page request of the round (`null`: it withheld none). */
export const withheldPageWriteOf = (state: Pick<RoundState, 'fork'>): Error | null =>
  withheldWrites.get(state) ?? null

/** Throw the round's withheld page hop, if any, before its pages are read as evidence. */
export function assertNoWithheldPageHop(state: Pick<RoundState, 'fork'>): void {
  const withheld = withheldPageWriteOf(state)
  if (withheld !== null) throw withheld
}

/** Run one admission of a page's hop; its refusal is kept as the round's before it reaches the page. */
export async function admitPageHop(
  state: Pick<RoundState, 'fork'>,
  admission: () => Promise<void>,
): Promise<void> {
  try {
    await admission()
  } catch (err) {
    const refusal = err instanceof Error ? err : new Error(String(err))
    if (!withheldWrites.has(state)) withheldWrites.set(state, refusal)
    throw refusal
  }
}

/** Open the seal of one page about to load; call it in the async context (`kovo.diff` phase) that opens the page. */
export function openLivePageWriteSeal(core: ProveHostCore, state: RoundState): LivePageWriteSeal {
  const noteUnrecordedHop = bindContractSnapshot(noteDiffArmUnrecordedPageHop)
  let first: Error | null = null
  const judged = (admission: () => Promise<void>): Promise<void> =>
    admitPageHop(state, admission).catch((err: Error) => {
      first ??= err
      noteUnrecordedHop({ cause: 'withheld' })
      throw err
    })
  // Judges the live target alone: a page inside the round's fork answers to `forkPageGuard` (`prove-round-browser.ts`).
  const dial = { kind: 'canonical' } as const
  return Object.freeze({
    requestGuard: Object.freeze({
      kind: 'admitted' as const,
      admit: ({ method, url }: { readonly method: string; readonly url: string }) =>
        judged(() => assertNoLivePrincipalWrite(core, state, { dial, method, url: new URL(url) })),
      admitTunnel: (url: URL) =>
        judged(() => assertNoOpaqueLiveTunnel(core, state, url, 'forkable')),
      admitClientMessage: (message: PageClientMessage) =>
        judged(() => assertNoUnprovenLiveMessage(core, state, message, 'forkable')),
    }),
    refused: () => first,
  })
}
