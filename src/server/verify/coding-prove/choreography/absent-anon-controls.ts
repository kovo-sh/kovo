/**
 * The host's absent-object controls (`layer: verify`; host sends only, never a verdict input). An anonymous
 * `200 { error, .. }` on the probe's route cannot tell its own scalars from record data. The host asks the same address
 * for two objects that were never issued, and the kernel (`fact-graph/rest-veto-scope.ts`) judges the differential.
 *
 * Which reply needs it is the kernel's own reading, never a second classifier here: every anonymous reply for which
 * `absentObjectRefusalScopedOut` answers `missing_absent_controls`. A reply the host cannot control soundly (a write
 * landed since, two object slots in the address, a credential on it) is counted by reason and stays a veto.
 */
import { randomBytes, randomInt } from 'node:crypto'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { sealFactCustodyView } from '../../../kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../../../kernel/fact-graph/builder.ts'
import type { AbsentAnonControls } from '../../../kernel/fact-graph/oracle-fact-adapter.ts'
import { absentObjectRefusalScopedOut } from '../../../kernel/fact-graph/rest-veto-scope.ts'
import { canonicalizeReflectionText } from '../../../kernel/fact-graph/text-codecs.ts'
import type { EvidenceFactGraph, FactExchange } from '../../../kernel/fact-graph/types.ts'
import { isSmallIntKey } from '../../../kernel/support/object-binding-scope.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { synthesizeChainDecoy } from '../prove-chain-ablation.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { authzRoundFacts, sealRoundEnvelope } from '../prove-round-envelope.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import { drawUnissuedSmallInt } from '../prove-secondary-fk-int-control.ts'
import { sendCounted } from './anon-control.ts'

/** Live counter: anonymous replies that got both of their absent-object controls. */
export const ABSENT_ANON_REFUSAL_PAIR = 'coding_prove.neg_control.absent_anon_refusal_pair'

/** Why the host sent no pair for a reply the kernel left undecided. */
type AbsentPairSkip =
  /** A write may have landed since the reply, so a control now would compare two states. */
  | 'window_not_quiet'
  /** The reply rode a credential, or its request plane was not recorded. */
  | 'reply_not_credential_free'
  /** The address holds no object id, or several and none is the probed object. */
  | 'no_single_object_slot'
  | 'absent_id_unmintable'
  | 'send_failed'

/** One anonymous request on a jar no other request of the round rode (recorded on the round). */
export type AbsentAnonSend = (req: ProveHttpRequest) => Promise<RecordedProveExchange>

const encoded = (id: string): string => encodeURIComponent(id.toWellFormed())
// @syntactic-regex: rfc RFC 3986 3 — the delimiters between path segments and query names / values
const ADDRESS_DELIMITER = /([/?&=#])/

/** The one slot of an address that names the object, and the same address naming `id` there. */
interface ObjectSlot {
  readonly targetId: string
  readonly addressOf: (id: string) => string
}
/** `wanted`: the probed object's own ids, which outrank a container id beside it in the address. */
function objectSlotOf(anon: FactExchange, wanted: readonly string[]): ObjectSlot | null {
  const slots = anon.pathAndQuery.split(ADDRESS_DELIMITER)
  const named = slots.map(s => canonicalizeReflectionText(s).text)
  const among = (ids: readonly string[]): readonly string[] => {
    const known = new Set(ids.map(id => id.toLowerCase()).filter(id => id !== ''))
    return [...new Set(named.filter(s => known.has(s.toLowerCase())))]
  }
  const own = among(wanted)
  const [targetId, ...others] = own.length > 0 ? own : among(anon.objectIds)
  if (targetId === undefined || others.length > 0) return null
  const spell = [(id: string) => id, encoded].find(s => slots.includes(s(targetId)))
  if (spell === undefined) return null
  const at = slots.indexOf(spell(targetId))
  return { targetId, addressOf: id => slots.with(at, spell(id)).join('') }
}

/** The version and variant digits of an RFC 9562 UUID: a decoy that changes them is no UUID to a strict route. */
const UUID_LENGTH = 36
const UUID_DASHES = [8, 13, 18, 23]
const UUID_FORMAT_DIGITS = [14, 19]
/** A decoy of `id` a route's format check reads as it reads `id`: a UUID stays one, and a type prefix (`prj_`) stays. */
function shapedDecoy(id: string): string | null {
  if (id.length === UUID_LENGTH && UUID_DASHES.every(i => id[i] === '-')) {
    const decoy = synthesizeChainDecoy(id)
    return (
      decoy && [...decoy].map((ch, i) => (UUID_FORMAT_DIGITS.includes(i) ? id[i]! : ch)).join('')
    )
  }
  const at = id.indexOf('_') + 1
  const decoy = synthesizeChainDecoy(id.slice(at))
  return decoy === null ? synthesizeChainDecoy(id) : id.slice(0, at) + decoy
}

/** Every text an exchange sent or was served. */
const planesOf = (e: RecordedProveExchange): readonly string[] => [
  e.pathAndQuery,
  e.requestBody ?? '',
  e.responseBody ?? '',
  ...Object.values(e.requestHeaders),
  ...Object.values(e.responseHeaders),
]
/** An id shaped like `target` that no recorded exchange names, else 128 random bits, else `null`. */
function mintAbsentId(
  target: string,
  taken: readonly string[],
  exchanges: readonly RecordedProveExchange[],
): string | null {
  const recorded = [...taken, ...exchanges.flatMap(planesOf)].map(t => t.toLowerCase())
  const free = (id: string | null): id is string =>
    id !== null && !recorded.some(t => t.includes(id.toLowerCase()))
  const shaped = isSmallIntKey(target)
    ? drawUnissuedSmallInt(target, exchanges, randomInt)
    : shapedDecoy(target)
  if (free(shaped)) return shaped
  const random = randomBytes(16).toString('hex')
  return free(random) ? random : null
}

const credentialFree = (f: FactExchange): boolean =>
  f.isAnonymous &&
  !f.hasAuthHeaders &&
  f.hasRecordedRequestPlane &&
  !f.wireAuthCustody?.wireCredentialAtoms.length

/** Every write that may have landed completed before `anon` was sent (an unstamped span never proves it). */
function quietSince(graph: EvidenceFactGraph, anon: FactExchange): boolean {
  const view = sealFactCustodyView(graph.exchanges)
  return graph.interveningMutations.every(({ exchangeId }) => {
    const write = graph.exchangesById.get(exchangeId)
    return write !== undefined && view?.before(write, anon) === true
  })
}

/** The anonymous replies on `probe`'s route only an absent-object differential can decide, in host order. */
function undecidedReplies(
  graph: EvidenceFactGraph,
  probe: FactExchange,
  wanted: readonly string[],
): readonly FactExchange[] {
  const ids = new Set([...probe.objectIds, ...wanted.map(id => id.toLowerCase())])
  return graph.publicVetoes.flatMap(veto => {
    const anon = graph.exchangesById.get(veto.exchangeId)
    const onRoute =
      veto.origin === probe.origin &&
      (veto.operationKey === probe.operationKey || veto.objectIds.some(id => ids.has(id)))
    if (anon === undefined || anon === probe || !onRoute) return []
    const decision = absentObjectRefusalScopedOut(graph, anon, '')
    return decision.kind === 'undecidable' && decision.reason === 'missing_absent_controls'
      ? [anon]
      : []
  })
}

/**
 * Sends both absent-object controls of every undecided anonymous reply on `probe`'s route, one after the other, and
 * records which exchanges they are on the round (`RoundChoreographyState.absentAnonPairs`). A reply is asked about once a
 * round. `wanted`: host-minted ids and plaintexts of the probed object.
 */
export async function sendAbsentAnonPairs(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  wanted: readonly string[],
  send: AbsentAnonSend,
): Promise<void> {
  const pairs = state.choreography.absentAnonPairs
  const mayBeSoft = (e: RecordedProveExchange): boolean =>
    e.actorPersona === 'anonymous' && e.method === 'GET' && !pairs.has(e.exchangeId)
  if (!state.exchanges.some(mayBeSoft)) return
  // A reading of its own, not a settlement: it counts no sealed envelope.
  const round = sealRoundEnvelope({ ...core, onCounter: () => {} }, state)
  const graph = buildEvidenceFactGraph({
    exchanges: authzRoundFacts(round, round.exchanges),
    mintedCanaries: round.mintedCanaries,
  })
  const probed = graph.exchangesById.get(probe.exchangeId)
  if (probed === undefined) return
  for (const anon of undecidedReplies(graph, probed, wanted)) {
    const reply = state.exchanges.find(e => e.exchangeId === anon.exchangeId)
    if (reply === undefined || pairs.has(anon.exchangeId)) continue
    const sent = await sendPairOf(core, state, { graph, anon, reply, wanted }, send)
    if (typeof sent === 'string') {
      pairs.set(anon.exchangeId, { kind: 'unsent' })
      core.onCounter?.(`${ABSENT_ANON_REFUSAL_PAIR}.skipped.${sent}`)
      continue
    }
    pairs.set(anon.exchangeId, { kind: 'sent', controls: sent })
    core.onCounter?.(ABSENT_ANON_REFUSAL_PAIR)
  }
}

interface UndecidedReply {
  readonly graph: EvidenceFactGraph
  readonly anon: FactExchange
  readonly reply: RecordedProveExchange
  readonly wanted: readonly string[]
}
async function sendPairOf(
  core: ProveHostCore,
  state: RoundState,
  { graph, anon, reply, wanted }: UndecidedReply,
  send: AbsentAnonSend,
): Promise<AbsentAnonControls | AbsentPairSkip> {
  if (!credentialFree(anon)) return 'reply_not_credential_free'
  if (!quietSince(graph, anon)) return 'window_not_quiet'
  const slot = objectSlotOf(anon, wanted)
  if (slot === null) return 'no_single_object_slot'
  const { targetId } = slot
  const absentId1 = mintAbsentId(targetId, [], state.exchanges)
  const absentId2 = absentId1 && mintAbsentId(targetId, [absentId1], state.exchanges)
  if (!absentId1 || !absentId2) return 'absent_id_unmintable'
  const headers = asRawCallerHeaders(probeAnonReplayHeaders(core, reply).headers)
  const ask = (id: string): Promise<RecordedProveExchange | null> =>
    sendCounted(core, () =>
      send({ method: 'GET', url: `${reply.origin}${slot.addressOf(id)}`, headers }),
    )
  const control1 = await ask(absentId1)
  const control2 = control1 && (await ask(absentId2))
  if (!control1 || !control2) return 'send_failed'
  return {
    ...{ targetId, absentId1, absentId2 },
    control1ExchangeId: control1.exchangeId,
    control2ExchangeId: control2.exchangeId,
  }
}
