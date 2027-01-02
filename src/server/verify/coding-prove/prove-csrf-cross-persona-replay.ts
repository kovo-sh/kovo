/**
 * Constant-versus-token evidence of the prove-host `csrf_bypass` custody (`layer: verify`). A probe that corrupts the
 * attested token but keeps an unattested control value looks the same on the wire whether that value is a constant the
 * route requires (an action field) or the real token, so by default the kept value vetoes. The one fact that separates
 * them: ANOTHER registered persona sent the control's own values on the same operation, and the target persisted that
 * write. An anti-forgery token is bound to its user's session, so a target that checks any of those values refuses the
 * replay. The replay may only leave attested token carriers out, never put another value in them: a target that
 * accepts either of two tokens would otherwise pass on the replayer's own. Both hops ride a host-attested ambient cookie
 * session: a target may exempt a bearer or header credential from its token check, so such a replay proves nothing.
 * Acceptance is the persisted write, never the status: a target may answer a refused token with `200`. The readbacks
 * around it answer to the kernel's own `csrf_bypass` readback vetoes. Every ambiguity leaves the veto in place.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { ProtocolReadArm } from '../../kernel/oracles/protocol-state.ts'
import {
  requestCarries,
  sameRequest,
  windowMutation,
} from '../../kernel/oracles/protocol-state-helpers.ts'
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
  bodyFormatOf,
  carrierIdentity,
  requestBodyViewOf,
  requestCarriers,
  sameOperationFrame,
  type Carriers,
} from './prove-csrf-request-view.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** The kernel arm of a recorded exchange, as the `csrf_bypass` settlement shapes it (`csrfArmOf`). */
export type CsrfArmReader = (ex: RecordedRoundExchange) => ProtocolReadArm

export interface CrossPersonaReplayInput {
  readonly state: RoundState
  readonly armOf: CsrfArmReader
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
  const { state, control, armOf } = input
  const want = requestCarriers(control)
  const written = input.writtenKeys.flatMap(k =>
    (want.get(k) ?? []).filter(c => c.scalar && c.value.length > 0).map(c => c.value),
  )
  return state.exchanges.some(
    hop =>
      actsAsAnotherPersona(control, hop, input.credentialKeys) &&
      replaysControlValues(control, hop, want, input.candidateKeys) &&
      [control, hop].every(ex => armOf(ex).credentialCarrier === 'cookie') &&
      written.some(value => writePersisted(state, armOf, hop, value)),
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
  const format = bodyFormatOf(requestBodyViewOf(control))
  if (format === null || bodyFormatOf(requestBodyViewOf(hop)) !== format) return false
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
 * body never parses, a cut page could hide the value), and only when nothing but the replay explains the value
 * ({@link readbackExplainedOtherwise}).
 */
function writePersisted(
  state: RoundState,
  armOf: CsrfArmReader,
  hop: RecordedRoundExchange,
  value: string,
): boolean {
  if (!outcomeIsOk(foldOutcome(hop)) && !exchangeIsPostRedirectGet(hop)) return false
  const reads = state.exchanges.filter(
    ex =>
      isReplaySafeReadMethod(ex.method) &&
      ex.actorPersona === hop.actorPersona &&
      ex.origin === hop.origin &&
      ex.responseJson !== undefined &&
      outcomeIsOk(foldOutcome(ex)),
  )
  return reads.some(
    before =>
      completesBefore(state, before, hop) &&
      reads.some(
        after =>
          after.method === before.method &&
          after.pathAndQuery === before.pathAndQuery &&
          completesBefore(state, hop, after) &&
          Array.isArray(canaryReadbackDelta(readbackOf(before), readbackOf(after), value)) &&
          !readbackExplainedOtherwise(
            state.exchanges.map(armOf),
            [before, hop, after].map(armOf),
            value,
          ),
      ),
  )
}

/**
 * The kernel's `csrf_bypass` readback vetoes (`evaluateCsrfBypass`) on `[before, hop, after]`: the reads are not one
 * identical request (a changed header or jar cookie may be reflected), a read carries `value` itself, or another
 * request of the round may have written inside the window. One carrying `value` counts as a write whatever its method.
 */
function readbackExplainedOtherwise(
  transcript: readonly ProtocolReadArm[],
  cited: readonly ProtocolReadArm[],
  value: string,
): boolean {
  const [before, after] = [cited[0]!, cited.at(-1)!]
  if (!sameRequest(before, after)) return true
  if ([before, after].some(read => requestCarries(read, value))) return true
  const carriers = transcript
    .filter(x => requestCarries(x, value))
    .map(x => ({ ...x, method: 'POST' }))
  return [transcript, carriers].some(t => windowMutation(t, cited, before, after, true) !== null)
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
