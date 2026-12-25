/**
 * The ONE opener of every page a round reads (`layer: verify`): `kovo.browser` visits and sessions, `user.newPage()`,
 * the settlement's render sweep and inert control, and sealed arm renders. A page lives in one universe from open to
 * close, the round's own: its fork on a forkable lab, else the live target (`openPageDialOf`). Everything the page
 * touches reads that one dial: its proxy and broker jar (`forRound`), its quiesce lane, its round tap and its guard.
 *
 * On the live target a page answers to the caller's live-write seal. A fork takes any write, since it is discarded with
 * its round, so there the seal has nothing to judge; what a page sends is still noted on an explore fork's lease (a
 * written fork is never handed to a later round), and a hop of a page whose fork the round left is refused.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { BrowserRequestGuard } from '../../boundary/browser/wire-tap-request-guard.ts'
import type {
  ScopedBrowserLivePageOptions,
  ScopedBrowserRuntime,
  ScopedBrowserVisitOptions,
} from '../../boundary/browser/scoped-browser-grant.ts'
import type { HostScopedLivePage } from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../boundary/browser/wire-tap.ts'
import type { ForkHopDial, HopDial } from './prove-fork-round-ledger.ts'
import { hopLoginUniverseOf, openPageDialOf, pageHopDialOf } from './prove-fork-universe.ts'
import { dispatchPersonaOf, type ProveHostCore } from './prove-host-core.ts'
import { openPlaywrightRoundRecorder } from './prove-playwright-round-recorder.ts'
import { roundBrowserQuiesceOf } from './prove-round-quiesce.ts'
import type { RoundState } from './prove-round-state.ts'

/** A live page's options as a round's caller states them: its universe, admission and round tap are the opener's. */
export type RoundLivePageOptions = Omit<
  ScopedBrowserLivePageOptions,
  'universe' | 'quiesceOf' | 'jar'
> & {
  /** `round`: the round's own jar and exchange ledger; `lease`: a jar of the page's own. */
  readonly jar: 'round' | 'lease'
}

export interface RoundBrowserPort extends Pick<ScopedBrowserRuntime, 'visitPage' | 'runSession'> {
  readonly openLivePage: (
    persona: string,
    opts: RoundLivePageOptions,
  ) => Promise<HostScopedLivePage>
}

/** The round's browser; `unavailable`: the run has none, so every page fails closed. */
export type RoundBrowser =
  | { readonly kind: 'bound'; readonly port: RoundBrowserPort }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The guard of a page inside `page`'s fork (module doc): nothing to judge, every hop noted before it is sent. */
export function forkPageGuard(
  core: ProveHostCore,
  state: RoundState,
  page: ForkHopDial,
): Extract<BrowserRequestGuard, { readonly kind: 'admitted' }> {
  const note = async (method: string): Promise<void> => {
    await pageHopDialOf(core, state, page, page.fork.canonicalOrigin)
    core.warmExploreForks.noteHop(page.fork.forkId, method)
  }
  return Object.freeze({
    kind: 'admitted' as const,
    admit: ({ method }: { readonly method: string }) => note(method),
    admitTunnel: () => note('CONNECT'),
    admitClientMessage: () => note('WS'),
  })
}

/**
 * The persona a page on `dial` opens as: a page an explore round opens on the shared live target keeps the recon lane,
 * exactly as its `kovo.http` hops do there (a persona reserved for proof rounds fails closed).
 */
export function assertPagePersona(
  core: ProveHostCore,
  state: RoundState,
  dial: HopDial,
  persona: string,
): void {
  if (state.explore && dial.kind === 'canonical')
    dispatchPersonaOf(core, state, persona, 'canonical_only')
}

/** The round's browser over the run's binding. */
export function roundBrowserOf(core: ProveHostCore, state: RoundState): RoundBrowser {
  const binding = core.browser
  switch (binding.kind) {
    case 'unavailable':
      return binding
    case 'bound':
      break
    default:
      return assertNever(binding, 'ProveBrowserBinding')
  }
  const pageOf = async (persona: string) => {
    const dial = await openPageDialOf(core, state)
    assertPagePersona(core, state, dial, persona)
    const guarded = (guard: BrowserRequestGuard): BrowserRequestGuard =>
      dial.kind === 'fork' && guard.kind === 'admitted' ? forkPageGuard(core, state, dial) : guard
    const universe = hopLoginUniverseOf(dial)
    const runtime = binding.forRound(roundBrowserQuiesceOf(core, state, dial), universe)
    return { dial, universe, runtime, guarded }
  }
  const visitOptions = (
    page: Awaited<ReturnType<typeof pageOf>>,
    opts: ScopedBrowserVisitOptions,
  ): ScopedBrowserVisitOptions => ({ ...opts, requestGuard: page.guarded(opts.requestGuard) })
  return {
    kind: 'bound',
    port: Object.freeze<RoundBrowserPort>({
      visitPage: async (persona, url, opts) => {
        const page = await pageOf(persona)
        return page.runtime.visitPage(persona, url, visitOptions(page, opts))
      },
      runSession: async (persona, url, steps, opts) => {
        const page = await pageOf(persona)
        return page.runtime.runSession(persona, url, steps, visitOptions(page, opts))
      },
      openLivePage: async (persona, opts) => {
        const { dial, universe, runtime, guarded } = await pageOf(persona)
        return runtime.openLivePage(persona, {
          ...opts,
          universe,
          // Replaced by the round's own admission (`forRound` -> `withBrowserQuiesce`).
          quiesceOf: HOP_LEASE_ONLY,
          requestGuard: guarded(opts.requestGuard),
          jar:
            opts.jar === 'round'
              ? { jar: 'round', tap: openPlaywrightRoundRecorder(core, state, dial) }
              : { jar: 'lease' },
        })
      },
    }),
  }
}
