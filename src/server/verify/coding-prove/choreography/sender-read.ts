/**
 * The host's question "may the sender read this value anyway?" (`layer: verify`; sends only, never a verdict).
 *
 * At each address where the value may live, the host reads first as the sender, then as the owner. The owner being shown
 * the value proves the address is its place, and that it was still there after the sender's read. Addresses come from the
 * round alone: every bodiless read that showed its owner the value, the create's `Location`, and the item its answer
 * names and the probe addressed ({@link sourceItemPathOf}). What came back goes to the kernel (`causal/place-read.ts`).
 */
import { isOk } from '../../../core/fx/result.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import type { ControlAnswer, LostReason } from '../../../kernel/causal/ruled-out.ts'
import { classifyTargetLoadStatus } from '../../../target-load-policy.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { sendExchange } from '../prove-host-dispatch.ts'
import { custodiedCreatedLocation } from '../prove-redirect-create.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'
import { responseShows } from '../prove-tenancy-standing.ts'
import { carriesBodyTruncatedMark } from '../prove-web-response.ts'
import { armerCounterSinkOf } from '../support/prove-armer-helpers.ts'
import { isReplayableRead } from '../support/settlement-probe.ts'
import { type CausalArm, runArmSandwich } from './control-arm-builders.ts'
import { credentialFreeHeaders, isOwnerPersonaExchange, sourceItemPathOf } from './refuters.ts'
import { sendWithOriginDownResend } from './spine.ts'

/** The two recorded reads of one address. */
export interface RecordedPlaceRead {
  readonly reader: RecordedProveExchange
  readonly owner: RecordedProveExchange
}

type PlaceReadCode = 'sender_place_read' | 'owner_place_read'

/** One address and the request headers both reads carry. */
interface Place {
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
}

/** Every address of the round where `value`, written by `seed`, may live: those its owner was shown it at come first. */
function placesOf(
  core: ProveHostCore,
  state: RoundState,
  value: string,
  seed: RecordedProveExchange,
  probe: RecordedProveExchange,
): readonly Place[] {
  const shown = state.exchanges
    .filter(e => isOwnerPersonaExchange(e, seed) && isReplayableRead(e) && responseShows(e, value))
    .map(e => ({
      url: `${e.origin}${e.pathAndQuery}`,
      headers: credentialFreeHeaders(core, e),
    }))
  const accept = headerCI(seed.requestHeaders, 'accept')
  const headers: Place['headers'] = accept === '' ? {} : { accept }
  const location = custodiedCreatedLocation(seed)?.target.href
  // A multiplexed endpoint (`POST /graphql`, JSON-RPC) has no item address below it.
  const item = decodedRequestOf(seed).transport === 'rest' ? sourceItemPathOf(probe, seed) : null
  const derived = [
    ...(location === undefined ? [] : [location]),
    ...(item === null || item === 'ambiguous' ? [] : [`${seed.origin}${item}`]),
  ].map((url): Place => ({ url, headers }))
  const byUrl = new Map<string, Place>()
  for (const place of [...shown, ...derived]) if (!byUrl.has(place.url)) byUrl.set(place.url, place)
  return [...byUrl.values()]
}

const isCut = (e: RecordedProveExchange): boolean => carriesBodyTruncatedMark(e.responseHeaders)

/** Why `e` answers nothing about who may read the address, or null when it does (an owner's cut answer may still). */
function lostReasonOf(e: RecordedProveExchange, code: PlaceReadCode): LostReason | null {
  if (isCut(e) && code === 'sender_place_read') return 'body_cut'
  if (e.status >= 300 && e.status < 400) return 'redirected'
  const load = classifyTargetLoadStatus(e.status)
  switch (load) {
    case 'healthy':
      return null
    case 'client_error':
      return e.status === 401 || e.status === 408 ? 'unusable_status' : null
    case 'origin_down':
    case 'throttled':
    case 'transient':
      return 'unusable_status'
    default:
      return assertNever(load, 'TargetLoadStatusClass')
  }
}

const isUnavailable = (e: RecordedProveExchange): boolean => {
  const load = classifyTargetLoadStatus(e.status)
  return load === 'origin_down' || load === 'throttled'
}

const isRefused = (e: RecordedProveExchange): boolean => e.status === 403 || e.status === 404

/**
 * Asks at every place, and returns the answer that says most: the value shown to the sender, else a refusal where the
 * owner is shown the value, else a lost answer, else any other answer. A failure at one address thus never hides a refusal
 * at another. Every read is on the round's transcript all the same, and the kernel rejects when any reply there shows the
 * value to somebody else than its owner.
 */
export async function askSenderRead(
  core: ProveHostCore,
  state: RoundState,
  value: string,
  seed: RecordedProveExchange,
  probe: RecordedProveExchange,
): Promise<ControlAnswer<RecordedPlaceRead>> {
  const onCounter = armerCounterSinkOf(core)
  const read = async (
    code: PlaceReadCode,
    persona: string,
    { url, headers }: Place,
  ): Promise<ControlAnswer<RecordedProveExchange>> => {
    const request = { method: 'GET', url, headers }
    const demandKey = `${persona}\0${url}`
    const arm: CausalArm = {
      code,
      placement: 'post_probe',
      persona,
      role: null,
      request,
      demandKey,
    }
    const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
    const [sent] = await runArmSandwich(state, plan, () =>
      sendWithOriginDownResend(
        () => sendExchange(core, state, persona, request),
        r => isOk(r) && isUnavailable(r.value),
        () => onCounter('coding_prove.sender_read.origin_down_resend'),
      ),
    )
    if (sent === undefined || sent.kind === 'failed') return { kind: 'lost', why: 'no_answer' }
    const why = lostReasonOf(sent.exchange, code)
    return why === null ? { kind: 'answered', exchange: sent.exchange } : { kind: 'lost', why }
  }
  let lost: ControlAnswer<RecordedPlaceRead> | null = null
  const answers: RecordedPlaceRead[] = []
  for (const place of placesOf(core, state, value, seed, probe)) {
    const asked = await read('sender_place_read', probe.actorPersona, place)
    const served = await read('owner_place_read', seed.actorPersona, place)
    if (served.kind !== 'answered') {
      lost ??= served
      continue
    }
    const owner = served.exchange
    const isShownToSender = asked.kind === 'answered' && responseShows(asked.exchange, value)
    if (isShownToSender) return { kind: 'answered', exchange: { reader: asked.exchange, owner } }
    // An address that does not show its owner the value is not its place, whoever it refuses. In a cut answer nobody
    // can look, so the kernel judges the address itself.
    if (!responseShows(owner, value) && !isCut(owner)) continue
    if (asked.kind === 'answered') answers.push({ reader: asked.exchange, owner })
    else lost ??= asked
  }
  const refused = answers.filter(a => isRefused(a.reader))
  const proven = refused.find(a => !isCut(a.owner))
  if (proven === undefined && lost !== null) return lost
  const exchange = proven ?? refused[0] ?? answers[0]
  return exchange === undefined
    ? { kind: 'not_sent', why: 'place_unknown' }
    : { kind: 'answered', exchange }
}
