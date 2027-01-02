/**
 * Whose made-up credentials a probed read is asked again with (`layer: verify`; `anon-control.ts` sends it), and the record
 * of a read that taught nothing.
 */
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import type { RuntimeHostCookieCustody } from '../../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { HostPersonaSession } from '../prove-host-persona-sessions.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { UnansweredPages } from './csrf-surface-custody.ts'
import type {
  MadeUpTwinPage,
  UnusableTwinAnswer,
  VisitorAnswer,
} from './round-choreography-state.ts'

/** The lane of a read sent as an account nobody has, in the form of a real one's. */
export type MadeUpTwinLane = Extract<RuntimeHostCookieCustody, { readonly kind: 'made_up_twin' }>

/** Why no made-up read was sent: the sign-in the probe rode is over, so its credentials have no form to copy. */
export const SESSION_ENDED = 'session_ended'

/** The made-up lane of the account `probe` was read as; null once the sign-in it rode has ended. */
export function madeUpTwinLaneOf(
  core: ProveHostCore,
  probe: RecordedProveExchange,
): MadeUpTwinLane | null {
  const slot = core.hostPersonaSessions.get(probe.actorPersona)
  if (slot === undefined) return personaLane(probe.actorPersona)
  switch (slot.kind) {
    case 'registered':
      return signedInLane(slot, probe)
    case 'pending':
    case 'tombstone':
      return null
    default:
      return assertNever(slot, 'HostPersonaSlot')
  }
}

const personaLane = (personaHandle: string): MadeUpTwinLane => ({
  kind: 'made_up_twin',
  source: { kind: 'persona', personaHandle },
})

function signedInLane(
  { rides, jarKey, headerOrigin, headers }: HostPersonaSession,
  probe: RecordedProveExchange,
): MadeUpTwinLane {
  switch (rides.kind) {
    case 'vault_persona':
      return personaLane(rides.persona)
    case 'anonymous_jar':
    case 'carrier_isolated':
      return {
        kind: 'made_up_twin',
        source: {
          ...{ kind: 'session_jar', label: probe.actorPersona, sourceJarId: jarKey },
          // The captured headers ride to the origin that issued them only.
          sourceHeaders: probe.origin === headerOrigin ? headers : new Map(),
        },
      }
    default:
      return assertNever(rides, 'HostPersonaRide')
  }
}

/** The page `probe` read. */
export const madeUpTwinPageOf = ({
  origin,
  method,
  path,
}: RecordedProveExchange): MadeUpTwinPage => ({ origin, method: method.toUpperCase(), path })

/** Record that nobody knows whether any cookie opens `probe`'s page: each claim it could refute ends unjudged. */
export function noteUnobservedTwin(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  answer: UnusableTwinAnswer,
): void {
  const { exchangeId: probeExchangeId } = probe
  const page = madeUpTwinPageOf(probe)
  const outcome = { kind: 'unobserved', asked: 'page_twin', page, probeExchangeId, answer } as const
  state.choreography.madeUpTwins.set(probeExchangeId, outcome)
  core.onCounter?.('coding_prove.anon_control.made_up_twin_unobserved')
}

/**
 * What the target's answer to a visitor tells: a `429`, or a `5xx` other than `500`, says nothing of who may see the page
 * and may be gone when it is asked again. A `500` is the app's own crash on a request without an account and comes again
 * each time, so the kernel judges it as it stands.
 */
export const visitorAnswerOf = ({
  status,
  exchangeId,
}: Pick<RecordedProveExchange, 'status' | 'exchangeId'>): VisitorAnswer =>
  isSettledStatus(status) || status === 500
    ? { kind: 'answered', exchangeId }
    : { kind: 'unusable', answer: { kind: 'http_status', status } }

/**
 * {@link visitorAnswerOf} of a visitor's unsafe request, `missing` being the token pages that gave it no answer
 * (`missingTokenPagesOf`): a `403` may then refuse the token it lacks. Any other status says what it always does.
 */
export const visitorWriteAnswerOf = (
  e: Parameters<typeof visitorAnswerOf>[0],
  missing: UnansweredPages | null,
): VisitorAnswer =>
  missing !== null && e.status === 403
    ? { kind: 'unusable', answer: { kind: 'token_in_doubt', status: e.status, missing } }
    : visitorAnswerOf(e)

/**
 * Record what a visitor's request of `probe`'s page came to. An answer stands: neither a later request that is lost nor
 * a second answer replaces it, or what the page twins learned after it. A lost request gives way to a later answer.
 */
export function noteVisitorAnswer(
  state: RoundState,
  probe: RecordedProveExchange,
  visitor: VisitorAnswer,
): void {
  const { madeUpTwins } = state.choreography
  const { exchangeId: probeExchangeId } = probe
  const held = madeUpTwins.get(probeExchangeId)
  if (held !== undefined && (held.kind === 'settled' || held.asked === 'page_twin')) return
  const page = madeUpTwinPageOf(probe)
  switch (visitor.kind) {
    case 'not_sent':
      return
    case 'answered': {
      const { exchangeId } = visitor
      madeUpTwins.set(probeExchangeId, { kind: 'settled', asked: 'visitor', page, exchangeId })
      return
    }
    case 'unusable': {
      const { answer } = visitor
      const outcome = {
        kind: 'unobserved',
        asked: 'visitor',
        page,
        probeExchangeId,
        answer,
      } as const
      madeUpTwins.set(probeExchangeId, outcome)
      return
    }
    default:
      return assertNever(visitor, 'VisitorAnswer')
  }
}
