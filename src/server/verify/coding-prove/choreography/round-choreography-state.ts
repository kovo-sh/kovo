/**
 * What the host's own sends remember about one round (`layer: verify`; `RoundState.choreography`), as fields of the round
 * instead of module maps keyed on its identity. It lives and dies with its round. A sub-round opens its own
 * (`subRoundOf`): it demands its own arms, and a memo of the parent never answers for it (`measuredLimits` alone is shared).
 */
import type { Result } from '../../../core/fx/result.ts'
import type { ArmSendFailure } from '../prove-transport-error.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { WindowRace } from '../prove-window-race.ts'
import type { CsrfSurfaceOutcome, UnansweredPages } from './csrf-surface-custody.ts'
import { CandidateTranscriptOverlay } from './transcript-overlay.ts'

/** The page a made-up read asked for: its path carries no query, so the run log stays free of secrets. */
export interface MadeUpTwinPage {
  readonly origin: string
  readonly method: string
  readonly path: string
}

/**
 * What came back instead of a usable answer: a `429` / `5xx`, nothing (`reason`: why), or a refusal that may be of the form
 * token alone, because the pages `missing` names, one of which may hand out the real one, gave no answer.
 */
export type UnusableTwinAnswer =
  | { readonly kind: 'http_status'; readonly status: number }
  | { readonly kind: 'no_response'; readonly reason: string }
  | {
      readonly kind: 'token_in_doubt'
      readonly status: number
      readonly missing: UnansweredPages
    }

/** Whether the made-up read of `page` let the host judge `claim`, reported once per round, page and claim. */
export interface MadeUpTwinReport {
  readonly claim: string
  readonly page: MadeUpTwinPage
  readonly outcome:
    | { readonly kind: 'judged' }
    | { readonly kind: 'not_judged'; readonly answer: UnusableTwinAnswer }
}

/**
 * What the round learned from asking for a probe's page as somebody without an account. `visitor`: without any
 * credentials (`anon-control.ts`). `page_twin`: once a visitor was answered, with made-up credentials, and then, where
 * those did not open it, with the cookies the start page hands a visitor. `settled`: the target answered; the kernel
 * reads a visitor's answer itself, and a twin's `isPublic` says that it was served the owner's planted value, so the page
 * is public. `unobserved`: the send failed, or the target answered it `429` / `5xx` (a visitor's `500` is an answer), so
 * whether the page is public is unknown (`answer`: what came back).
 */
export type MadeUpTwinOutcome =
  | {
      readonly kind: 'settled'
      readonly asked: 'visitor'
      readonly page: MadeUpTwinPage
      readonly exchangeId: string
    }
  | {
      readonly kind: 'settled'
      readonly asked: 'page_twin'
      readonly page: MadeUpTwinPage
      readonly exchangeId: string
      readonly isPublic: boolean
    }
  | {
      readonly kind: 'unobserved'
      readonly asked: 'visitor' | 'page_twin'
      readonly page: MadeUpTwinPage
      readonly probeExchangeId: string
      readonly answer: UnusableTwinAnswer
    }

/** What one visitor request of a probe's page came to. `not_sent`: the host had none to send, so no answer is missing. */
export type VisitorAnswer =
  | { readonly kind: 'answered'; readonly exchangeId: string }
  | { readonly kind: 'unusable'; readonly answer: UnusableTwinAnswer }
  | { readonly kind: 'not_sent' }

export interface RoundChoreographyState {
  /** The arms the round's current probe bracket dispatched, by demand (`choreography/control-arm-builders.ts`). */
  readonly armDemands: Map<string, Promise<Result<RecordedProveExchange, ArmSendFailure>>>
  /** The round's CSRF warm-ups, by (universe, origin) (`csrf-surface-custody.ts`). */
  readonly csrfSurfaces: Map<string, Promise<CsrfSurfaceOutcome>>
  /** Which universal candidate sent which host control, and the view each one settles over. */
  readonly transcript: CandidateTranscriptOverlay
  /** The operations a `raw429` hop of the round measured (`prove-rate-limit-probe.ts` `hopRetryAfterPolicyOf`). */
  readonly measuredLimits: Set<string>
  /** What a visitor, and then the page twins, settled of a probe's page, by the probe's exchange id. */
  readonly madeUpTwins: Map<string, MadeUpTwinOutcome>
  /** Why a destructive probe's visitor request, sent ahead of it, got no answer (`null`: it got one, or none was sent). */
  lostBeforeProbe: UnusableTwinAnswer | null
  /** The (claim, probe) pairs whose made-up read was reported (`prepared-arm-settlement.ts`): a tactic pass repeats none. */
  readonly reportedTwins: Set<string>
  /** The probes whose parent collection the host left unread, as a path in the owner's scope (`refuters.ts`). */
  readonly unfetchedListings: Set<string>
  /** The exchange a settlement found inside its burst window (`burstContaminatedBy`; `null`: none voided one). */
  burstIntruder: string | null
  /** Who else wrote inside the windows the round settled on (`prove-window-race.ts`). */
  windowRace: WindowRace
}

export const newRoundChoreographyState = (): RoundChoreographyState => ({
  armDemands: new Map(),
  csrfSurfaces: new Map(),
  transcript: new CandidateTranscriptOverlay(),
  measuredLimits: new Set(),
  madeUpTwins: new Map(),
  lostBeforeProbe: null,
  reportedTwins: new Set(),
  unfetchedListings: new Set(),
  burstIntruder: null,
  windowRace: 'none',
})
