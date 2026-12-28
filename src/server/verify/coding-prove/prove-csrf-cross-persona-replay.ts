/**
 * Constant-versus-token evidence of the prove-host `csrf_bypass` custody (`layer: verify`). A probe that corrupts the
 * attested token but keeps an unattested control value looks the same on the wire whether that value is a constant the
 * route requires (an action field) or the real token, so by default the kept value vetoes. The one fact that separates
 * them: ANOTHER registered persona sent the control's own values on the same operation, and the target persisted that
 * write. An anti-forgery token is bound to its user's session, so a target that checks any of those values refuses the
 * replay. The replay may only leave attested token carriers out, never put another value in them: a target that
 * accepts either of two tokens would otherwise pass on the replayer's own. Acceptance is the persisted write, never the
 * status: a target may answer a refused token with `200`. Every ambiguity leaves the veto in place.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { canaryReadbackDelta } from '../../kernel/oracles/protocol-state-readback.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  outcomeIsOk,
} from '../../kernel/support/typed-outcome.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import {
  brokerAddedNoToken,
  carrierIdentity,
  requestBodyViewOf,
  requestCarriers,
  sameOperationFrame,
  type Carriers,
} from './prove-csrf-request-view.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

export interface CrossPersonaReplayInput {
  readonly state: RoundState
  readonly control: RecordedRoundExchange
  /** The control's attested token carriers: the only ones a replay may leave out. */
  readonly candidateKeys: ReadonlySet<string>
  /** The control's credential-plane header carriers: a replay presenting one may be acting as the control's persona. */
  readonly credentialKeys: ReadonlySet<string>
  /** The carriers the probe writes its canary into: the control's value there is what a replay must persist. */
  readonly writtenKeys: readonly string[]
}

/** Whether another persona's replay of the control's own values persisted its write (see the module contract). */
export function otherPersonaReplayPersisted(input: CrossPersonaReplayInput): boolean {
  const { state, control } = input
  const want = requestCarriers(control)
  const written = input.writtenKeys.flatMap(k =>
    (want.get(k) ?? []).filter(c => c.scalar && c.value.length > 0).map(c => c.value),
  )
  return state.exchanges.some(
    hop =>
      actsAsAnotherPersona(control, hop, input.credentialKeys) &&
      replaysControlValues(control, hop, want, input.candidateKeys) &&
      written.some(value => writePersisted(state, hop, value)),
  )
}

/** A registered persona other than the control's, on its own host-attached credential and no script-written one. */
function actsAsAnotherPersona(
  control: RecordedRoundExchange,
  hop: RecordedRoundExchange,
  credentialKeys: ReadonlySet<string>,
): boolean {
  const persona = canonicalPersonaId(hop.actorPersona)
  const isAuth = exchangeAuthHeaderPredicate({
    attestedAuthHeaders: hop.wireRequest?.hostAddedHeaders ?? [],
  })
  const ownCredentialOnly = Object.keys(hop.requestHeaders).every(k => {
    const name = k.toLowerCase()
    return name !== 'cookie' && !isAuth(name) && !credentialKeys.has(`h:${name}`)
  })
  return (
    persona !== ANONYMOUS_PERSONA &&
    persona !== canonicalPersonaId(control.actorPersona) &&
    control.credentialFingerprint !== null &&
    hop.credentialFingerprint !== null &&
    hop.credentialFingerprint !== control.credentialFingerprint &&
    hop.evidenceInvalid === undefined &&
    ownCredentialOnly
  )
}

/** The control's operation, framing and carriers unchanged, except attested token carriers left out. */
function replaysControlValues(
  control: RecordedRoundExchange,
  hop: RecordedRoundExchange,
  want: Carriers,
  candidateKeys: ReadonlySet<string>,
): boolean {
  const body = requestBodyViewOf(control).kind
  if (body === 'opaque' || requestBodyViewOf(hop).kind !== body) return false
  if (!brokerAddedNoToken(hop) || !sameOperationFrame(control, hop)) return false
  const got = requestCarriers(hop)
  const omitted = [...want.keys()].filter(k => !got.has(k))
  return (
    omitted.every(k => candidateKeys.has(k)) &&
    carrierIdentity(got, []) === carrierIdentity(want, omitted)
  )
}

/**
 * The replay's write took effect: an accepted answer, and two reads of one resource by the replaying persona around it,
 * the second newly holding `value` as a JSON leaf (the kernel's own readback rule). Only JSON reads count (a cut JSON
 * body never parses, a cut page could hide the value), and no other write may overlap the two reads.
 */
function writePersisted(state: RoundState, hop: RecordedRoundExchange, value: string): boolean {
  if (!outcomeIsOk(foldOutcome(hop)) && !exchangeIsPostRedirectGet(hop)) return false
  const reads = state.exchanges.filter(
    ex =>
      isReplaySafeReadMethod(ex.method) &&
      ex.actorPersona === hop.actorPersona &&
      ex.origin === hop.origin &&
      ex.responseJson !== undefined &&
      outcomeIsOk(foldOutcome(ex)),
  )
  const others = state.exchanges.filter(ex => ex !== hop && !isReplaySafeReadMethod(ex.method))
  return reads.some(
    before =>
      completesBefore(state, before, hop) &&
      reads.some(
        after =>
          after.pathAndQuery === before.pathAndQuery &&
          completesBefore(state, hop, after) &&
          others.every(
            w => completesBefore(state, w, before) || completesBefore(state, after, w),
          ) &&
          Array.isArray(canaryReadbackDelta(readbackOf(before), readbackOf(after), value)),
      ),
  )
}

const readbackOf = (ex: RecordedRoundExchange) => ({
  text: ex.responseBody,
  json: ex.responseJson,
  isHtml: false,
})

/** `a` completed before `b` was sent, on the round's host clock; an unstamped hop is never ordered. */
function completesBefore(
  state: RoundState,
  a: RecordedRoundExchange,
  b: RecordedRoundExchange,
): boolean {
  const [done, sent] = [
    roundHostOrder(state, a.exchangeId).doneOrder,
    roundHostOrder(state, b.exchangeId).sentOrder,
  ]
  return done !== null && sent !== null && done < sent
}
