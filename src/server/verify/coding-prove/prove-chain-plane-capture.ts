/**
 * KOVO-NEXT-P8B-1 cross-plane chain values (`layer: verify`). Selection and custody only: the untouched kernel composite
 * verifier still judges every chain.
 *
 * `kovo.bindFromHop(hop, pointer, { from: 'smtp' | 'webhook' })` reads a chain value from a live lab ext delivery the
 * hop caused instead of the hop's own HTTP response: an `smtp_delivery` / `webhook_delivery` record of the run's
 * physical-sensor journal (`ProveHostCore.planeCaptures`, the run's `LabRunner.extPlaneCapturesFor`). Bind-time custody
 * (every check fails closed, message-coded `chain_plane_*`):
 *   - the round runs on a fork the plane observes: a bind on a template clone finds nothing, and the round is replayed on
 *     an independent boot (`ChainPlaneBindPorts.relyOn`);
 *   - the journal is `complete` (no evicted / collapsed / oversize / gap record could hide an earlier delivery);
 *   - the record is attributable to the hop on the ONE process host-order clock (`processHostOrderClock`, same
 *     `orderEpochId`, `strictlyBeforeByHostOrder`): it lands strictly after the hop's SEND FLOOR (the latest run fact log
 *     stamp of a round exchange that completed before the hop was sent in round host order; a mail sent while the hop's
 *     request is in flight still counts), and no other carrier of the address nor any non-chain-actor exchange could
 *     have been in flight at the record instant (each such exchange either completed before the hop was sent, or its
 *     own send floor lies at or after the record);
 *   - `sha256(bytes) === record.content.sha256` against `smtp.get(mailSeq)` / `http.exchange(exchangeSeq)`;
 *   - the delivery's address is an ACTOR mailbox / sink: every SMTP `rcptTo`, or the webhook's `/sink/*` path segment, is
 *     a host-minted formatted canary (never a `victimCanary`) the producing hop's request carried, and every round
 *     exchange that ever carried it was acted by a declared anon / low persona acting a chain hop. A host-random address
 *     is no owner's / admin's pre-existing inbox, so a value read there was in the attacker's reach;
 *   - the custody (actor address + attribution) is re-checked at settlement over the round's full exchange set, so an
 *     exchange still in flight at bind time can never slip past it;
 *   - exactly one such delivery answers the structural pointer (`/headers/<name>`, `/body/<jsonPointer>`, SMTP
 *     `/links/<idx>[/<searchParam>]`); the ledger then applies the HTTP arm's `isBindingLeafToken`, `!carriesMint` and
 *     `!hopRequestCarries` checks unchanged. There is NO `{ from: 'db' }` arm: no actor reads the host DB.
 *
 * Settlement (`planeProjectionOf`): each bound delivery carried by a buildable edge becomes one `surface: 'webhook'`
 * receipt hop citing a host OOB event (`delivered`, `receivedAtMs`, `observedValueDigests` = sha256 of each bound value,
 * `correlationIds` = the actor address) recorded on the composite-scoped fact log only (never the run log, so no
 * single-hop OOB oracle reads it), an `async_pivot_binding/oob_relay` edge from the producing hop (whose fact entry gains
 * the address as a correlation: the host substituted it into that request) and a `value_binding` edge to the consumer.
 * The decoy-first ablation still gates every edge; a receipt past the kernel hop bound refuses before the kernel.
 */
import { createHash } from 'node:crypto'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { LabPhysicalSensorRecord } from '../../core/ports/kernel-host-ports.ts'
import { sha256Hex } from '../../composite-receipt.ts'
import type { CausalEdgeBinding, HopReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { HostExchangeOrderStamp, HostOobCallbackFact } from '../../host-fact-log.ts'
import { hostInstantOf, strictlyBeforeByHostOrder } from '../../kernel/support/host-order.ts'
import { asJson, repeatsJsonKey } from '../../kernel/support/json-leaves.ts'
import { getJsonAtPath } from '../../protocol/json-path-helpers.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import type {
  BuildableChainEdge,
  ChainPlane,
  ChainValueSource,
  PlaneDeliverySource,
} from './prove-chain-types.ts'
import { chainAblationActorOf } from './prove-chain-ablation.ts'
import { evidenceFactLog, type ProvePlaneCapturePort } from './prove-host-ports.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import {
  roundHostNsSpan,
  roundHostOrder,
  type HostOrderFields,
  type RoundHostNsSpan,
} from './prove-host-order.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundChainState, RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { sensorReachesClone } from './prove-sensor-clone-reach.ts'

// kovo-cap: physical:COMPOSITE_RECEIPT_HOPS — the kernel composite receipt schema bound (`hops .max(8)`).
const COMPOSITE_HOP_CEILING = 8

const SINK_PREFIX = '/sink/'

export const KOVO_BIND_FROM_HOP_USAGE =
  "kovo.bindFromHop(hopResponse, '/token' | 'data.id', { from?: 'body' | 'location' | 'smtp' | 'webhook' }) -> " +
  "opaque handle — the scalar at the pointer of a kovo.hop response's 2xx JSON body (or its created Location), or " +
  "of the one SMTP mail / webhook delivery the hop caused to your minted mailbox / /sink/ path ('/headers/<name>', " +
  "'/body/<pointer>', SMTP '/links/<idx>[/<param>]'), carried forward by sending the handle in a later hop"

/** Bind-time refusal codes of a cross-plane `kovo.bindFromHop` (named in the misuse message, never a raw value). */
type PlaneBindRefusalCode =
  | 'chain_plane_unavailable'
  | 'chain_plane_truncated'
  | 'chain_plane_unordered'
  | 'chain_plane_custody_refused'
  | 'chain_plane_digest_mismatch'
  | 'chain_plane_unbound'
  | 'chain_plane_ambiguous'

const misuse = (problem: string) =>
  new ProveSandboxApiMisuseError(problem, KOVO_BIND_FROM_HOP_USAGE)
const refusal = (code: PlaneBindRefusalCode, detail: string) =>
  misuse(`kovo.bindFromHop: ${code}: ${detail}`)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Where `kovo.bindFromHop`'s options read the value: the hop's own HTTP response, or a lab capture plane. */
export type BindRequest =
  | { readonly kind: 'http_response'; readonly from: 'body' | 'location' }
  | { readonly kind: 'plane_delivery'; readonly plane: ChainPlane }

/** `kovo.bindFromHop`'s options: `{ from?: 'body' | 'location' | 'smtp' | 'webhook' }`; anything else fails closed. */
export function bindRequestOf(raw: unknown): BindRequest {
  if (raw === undefined) return { kind: 'http_response', from: 'body' }
  const from = isPlainObject(raw) && Object.keys(raw).every(k => k === 'from') ? raw['from'] : null
  switch (from) {
    case undefined:
    case 'body':
      return { kind: 'http_response', from: 'body' }
    case 'location':
      return { kind: 'http_response', from: 'location' }
    case 'smtp':
    case 'webhook':
      return { kind: 'plane_delivery', plane: from }
    default:
      throw misuse(
        "kovo.bindFromHop: options must be { from?: 'body' | 'location' | 'smtp' | 'webhook' }",
      )
  }
}

/** Host ports of a cross-plane bind (built once per round from the run-scoped core). */
export interface ChainPlaneBindPorts {
  /** The round now relies on `sensor`: one that reaches no template clone raises what the round needs of its fork. */
  readonly relyOn: (sensor: DeliveryRecord['kind']) => void
  readonly captures: ProvePlaneCapturePort
  /** The run fact log's process host-order stamp of a recorded exchange (`undefined`: no fact log / unrecorded). */
  readonly orderStampOf: (exchangeId: string) => HostExchangeOrderStamp | undefined
  /** The round's own send / done host order of a recorded exchange (`null` stamps: not dispatched by this round). */
  readonly roundOrderOf: (exchangeId: string) => HostOrderFields
  /** The round's own process-clock send / done instants of a recorded exchange (`null`: not stamped by this round). */
  readonly roundNsOf: (exchangeId: string) => RoundHostNsSpan | null
  /** Whether `persona` is a declared anonymous / low persona (never privileged or undeclared). */
  readonly nonPrivileged: (persona: string) => boolean
}

export function chainPlaneBindPortsOf(core: ProveHostCore, state: RoundState): ChainPlaneBindPorts {
  return {
    relyOn: sensor => {
      if (!sensorReachesClone(sensor)) state.fork.boot = 'independent_only'
    },
    captures: core.planeCaptures,
    orderStampOf: id => evidenceFactLog(core.evidence)?.getExchangeOrderStamp(id),
    roundOrderOf: id => roundHostOrder(state, id),
    roundNsOf: id => roundHostNsSpan(state, id),
    nonPrivileged: persona => {
      const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
      return privilege === 'anon' || privilege === 'low'
    },
  }
}

/** One delivery's structural pointer document: its header pairs and body. */
interface DeliveryDocument {
  readonly headers: ReadonlyMap<string, readonly string[]>
  readonly contentType: string
  readonly body: string
  /** SMTP only: the inbox's decoded MIME links (document order). */
  readonly links: (() => readonly string[]) | null
}

type DeliveryRecord = Extract<
  LabPhysicalSensorRecord,
  { readonly kind: 'smtp_delivery' | 'webhook_delivery' }
>

const sha256HexOfBytes = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex')

/** Group header pairs by lower-cased name (a repeated header keeps every value: never one scalar). */
function headerMapOf(pairs: Iterable<readonly [string, string]>): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const [name, value] of pairs) {
    const key = name.trim().toLowerCase()
    out.set(key, [...(out.get(key) ?? []), value.trim()])
  }
  return out
}

/** RFC 5322 header block of raw DATA bytes (latin1): unfolded `name: value` pairs, then the body after the blank line. */
function mailPartsOf(raw: string): { readonly headers: [string, string][]; readonly body: string } {
  const crlf = raw.indexOf('\r\n\r\n')
  const lf = raw.indexOf('\n\n')
  const cut = crlf >= 0 && (lf < 0 || crlf <= lf) ? [crlf, 4] : lf >= 0 ? [lf, 2] : [raw.length, 0]
  const lines = raw.slice(0, cut[0]).split('\n')
  const unfolded: string[] = []
  for (const line of lines.map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))) {
    if ((line.startsWith(' ') || line.startsWith('\t')) && unfolded.length > 0)
      unfolded[unfolded.length - 1] += ` ${line.trim()}`
    else unfolded.push(line)
  }
  const headers = unfolded.flatMap((line): [string, string][] => {
    const colon = line.indexOf(':')
    return colon > 0 ? [[line.slice(0, colon), line.slice(colon + 1)]] : []
  })
  return { headers, body: raw.slice(cut[0]! + cut[1]!) }
}

/** The body as a pointer document: one unambiguous JSON value, a form (repeated names stay arrays), else its text. */
function bodyDocumentOf(doc: DeliveryDocument, where: string): unknown {
  const mediaType = (doc.contentType.split(';')[0] ?? '').trim().toLowerCase()
  if (mediaType === 'application/json' || mediaType.endsWith('+json')) {
    const parsed = asJson(doc.body)
    if (parsed === undefined || repeatsJsonKey(doc.body))
      throw misuse(
        `kovo.bindFromHop: ${where} declares ${mediaType} but is not one unambiguous JSON value`,
      )
    return parsed
  }
  if (mediaType === 'application/x-www-form-urlencoded') {
    const grouped = headerMapOf(new URLSearchParams(doc.body))
    return Object.fromEntries([...grouped].map(([k, v]) => [k, v.length === 1 ? v[0] : v]))
  }
  return doc.body
}

const scalarOf = (leaf: unknown): string =>
  typeof leaf === 'string'
    ? leaf
    : typeof leaf === 'number' && Number.isFinite(leaf)
      ? String(leaf)
      : ''

/** The scalar at a structural delivery pointer (`''`: the address holds no single scalar). */
function deliveryLeafOf(doc: DeliveryDocument, segs: readonly string[], where: string): string {
  const [root, ...rest] = segs
  if (root === 'headers' && rest.length === 1) {
    const values = doc.headers.get(rest[0]!.toLowerCase()) ?? []
    return values.length === 1 ? values[0]! : ''
  }
  if (root === 'body') return scalarOf(getJsonAtPath(bodyDocumentOf(doc, where), rest))
  if (root === 'links' && doc.links !== null && (rest.length === 1 || rest.length === 2)) {
    const index = Number(rest[0])
    const link = Number.isInteger(index) && index >= 0 ? doc.links()[index] : undefined
    if (link === undefined || rest.length === 1) return link ?? ''
    if (!URL.canParse(link)) return ''
    const values = new URL(link).searchParams.getAll(rest[1]!)
    return values.length === 1 ? values[0]! : ''
  }
  const links = doc.links === null ? '' : " or '/links/<idx>[/<searchParam>]'"
  throw misuse(
    `kovo.bindFromHop: a ${where} pointer is '/headers/<name>', '/body[/<pointer>]'${links}`,
  )
}

type PlaneCustodyState = Pick<RoundState, 'chain' | 'exchanges' | 'canaries'>
type DeclaredChain = Extract<RoundChainState, { readonly kind: 'declared' }>

/** Whether a round exchange was acted by a non-privileged chain-hop actor (or is that actor's own ablation decoy). */
function chainActorAdmission(
  state: PlaneCustodyState,
  chain: DeclaredChain,
  ports: ChainPlaneBindPorts,
): (ex: RecordedProveExchange) => boolean {
  const actors = chain.hops.flatMap(id => {
    const ex = state.exchanges.find(e => e.exchangeId === id)
    return ex !== undefined && ports.nonPrivileged(ex.actorPersona) ? [ex.actorPersona] : []
  })
  const admitted = new Set(
    actors.flatMap(a => [
      canonicalPersonaId(a),
      canonicalPersonaId(chainAblationActorOf(a, false)),
    ]),
  )
  return ex => admitted.has(canonicalPersonaId(ex.actorPersona))
}

/** An actor address: a host-minted formatted canary (never a `victimCanary`) and the handle requests carry it under. */
interface ActorAddress {
  readonly address: string
  readonly handle: string
}

/**
 * The host-minted actor addresses of the producing hop: formatted canaries (never a `victimCanary`) its request
 * carried, every round carrier of which is a non-privileged chain-hop actor.
 */
function actorAddressesOf(
  state: PlaneCustodyState,
  chain: DeclaredChain,
  producer: RecordedProveExchange,
  ports: ChainPlaneBindPorts,
): ReadonlyMap<string, ActorAddress> {
  const admitted = chainActorAdmission(state, chain, ports)
  return new Map(
    state.canaries
      .filter(
        c =>
          c.kind === 'mutationCanary' &&
          c.format !== undefined &&
          producer.usedHandles.includes(c.handle) &&
          state.exchanges.filter(ex => ex.usedHandles.includes(c.handle)).every(admitted),
      )
      .map(c => [
        c.plaintext.toLowerCase(),
        { address: c.plaintext.toLowerCase(), handle: c.handle },
      ]),
  )
}

/** A stamp on the process host-order clock of one epoch (`null`: no such stamp, fails closed). */
const processNsOf = (stamp: HostExchangeOrderStamp | undefined, epoch: string): bigint | null =>
  stamp?.kind === 'stamped' && stamp.stamp.orderEpochId === epoch
    ? BigInt(stamp.stamp.monotonicNs)
    : null

/** `a` strictly precedes `b` on the process host-order clock (exact bigint order; the span rule never inverts it). */
const processBefore = (a: bigint, b: bigint): boolean =>
  strictlyBeforeByHostOrder(
    { span: hostInstantOf(Number(a)) },
    { span: hostInstantOf(Number(b)) },
    () => a < b,
  )

/**
 * An exchange's send floor on the process clock: the latest stamp of a round exchange that completed (round `done`)
 * before it was sent (round `sent`); `null` when none did, `'unordered'` when its own or such an exchange's stamp is
 * missing (fail closed).
 */
function sendFloorOf(
  state: PlaneCustodyState,
  exchangeId: string,
  epoch: string,
  ports: ChainPlaneBindPorts,
): bigint | null | 'unordered' {
  const { sentOrder } = ports.roundOrderOf(exchangeId)
  if (sentOrder === null) return 'unordered'
  let floor: bigint | null = null
  for (const ex of state.exchanges) {
    const { doneOrder } = ports.roundOrderOf(ex.exchangeId)
    if (doneOrder === null || doneOrder >= sentOrder) continue
    const ns = processNsOf(ports.orderStampOf(ex.exchangeId), epoch)
    if (ns === null) return 'unordered'
    if (floor === null || ns > floor) floor = ns
  }
  return floor
}

/** The producer's round send instant on the process clock of `epoch` (`null`: unstamped, or another epoch). */
function producerSendNsOf(
  exchangeId: string,
  epoch: string,
  ports: Pick<ChainPlaneBindPorts, 'roundNsOf'>,
): bigint | null {
  const span = ports.roundNsOf(exchangeId)
  return span === null || span.orderEpochId !== epoch ? null : BigInt(span.sentNs)
}

/**
 * Why a delivery at process instant `at` (epoch `epoch`) to `address` is NOT attributable to `producer` (`null`: it
 * is): see the module doc. Reads the round's exchanges as recorded so far (bind) or in full (settlement).
 */
export function planeAttributionRefusalOf(
  state: PlaneCustodyState,
  producer: RecordedProveExchange,
  address: string,
  delivery: { readonly orderEpochId: string; readonly monotonicNs: string },
  ports: ChainPlaneBindPorts,
): string | null {
  if (state.chain.kind !== 'declared') return 'no proof chain is declared'
  const epoch = delivery.orderEpochId
  const at = BigInt(delivery.monotonicNs)
  const actor = actorAddressesOf(state, state.chain, producer, ports).get(address)
  if (actor === undefined)
    return `${address} is no host-minted actor address ${producer.exchangeId}'s request carried`
  const floor = sendFloorOf(state, producer.exchangeId, epoch, ports)
  if (floor === 'unordered' || processNsOf(ports.orderStampOf(producer.exchangeId), epoch) === null)
    return `${producer.exchangeId} carries no process host-order send floor`
  // The producer's own send instant on the same clock only RAISES its floor (a record before the send has another
  // cause); the in-flight checks below keep the lower floor, so this never admits a delivery the floor refuses.
  const sent = producerSendNsOf(producer.exchangeId, epoch, ports)
  const producerFloor = sent !== null && (floor === null || sent > floor) ? sent : floor
  if (producerFloor !== null && !processBefore(producerFloor, at))
    return `the delivery landed before ${producer.exchangeId} was sent`
  const admitted = chainActorAdmission(state, state.chain, ports)
  for (const ex of state.exchanges) {
    if (ex.exchangeId === producer.exchangeId) continue
    if (admitted(ex) && !ex.usedHandles.includes(actor.handle)) continue
    const done = processNsOf(ports.orderStampOf(ex.exchangeId), epoch)
    if (done !== null && floor !== null && !processBefore(floor, done)) continue
    const other = sendFloorOf(state, ex.exchangeId, epoch, ports)
    if (other === 'unordered' || other === null || processBefore(other, at)) {
      const who = admitted(ex)
        ? 'another carrier of the address'
        : `non-chain-actor ${ex.actorPersona}`
      return `${who} (${ex.exchangeId}) may have been in flight when the delivery landed`
    }
  }
  return null
}

/** The actor address a delivery is addressed to (`null`: some recipient / the sink path is not an actor address). */
function deliveryAddressOf(
  record: DeliveryRecord,
  actor: ReadonlyMap<string, ActorAddress>,
): string | null {
  if (record.kind === 'smtp_delivery') {
    const rcpts = record.rcptTo.map(r => r.trim().toLowerCase())
    return rcpts.length > 0 && rcpts.every(r => actor.has(r)) ? rcpts[0]! : null
  }
  const pathname = record.path.split('?')[0] ?? ''
  if (!pathname.startsWith(SINK_PREFIX)) return null
  const segments = pathname
    .slice(SINK_PREFIX.length)
    .split('/')
    .map(s => s.toLowerCase())
  return segments.find(s => actor.has(s)) ?? null
}

/** A delivery's sealed bytes (digest-verified against its journal record) as a pointer document. */
function verifiedDocumentOf(
  port: Extract<ProvePlaneCapturePort, { readonly kind: 'bound' }>['port'],
  record: DeliveryRecord,
): DeliveryDocument {
  const [bytes, doc] =
    record.kind === 'smtp_delivery'
      ? (() => {
          const raw = port.smtp.get(record.mailSeq).raw
          const parts = mailPartsOf(raw)
          const headers = headerMapOf(parts.headers)
          const body = Buffer.from(parts.body, 'latin1').toString('utf8')
          const links = () => port.smtp.extractLinks(record.mailSeq)
          const contentType = headers.get('content-type')?.[0] ?? ''
          return [Buffer.from(raw, 'latin1'), { headers, contentType, body, links }] as const
        })()
      : (() => {
          const ex = port.http.exchange(record.exchangeSeq)
          const headers = headerMapOf(ex.headers)
          const bytes = Buffer.from(ex.bodyBase64, 'base64')
          const contentType = headers.get('content-type')?.[0] ?? ''
          return [
            bytes,
            { headers, contentType, body: bytes.toString('utf8'), links: null },
          ] as const
        })()
  if (record.content.kind !== 'digest' || record.content.sha256 !== sha256HexOfBytes(bytes)) {
    throw refusal(
      'chain_plane_digest_mismatch',
      `${record.kind} #${record.hostOrder} bytes do not match its sealed sensor digest`,
    )
  }
  return doc
}

/** A value read from a sealed plane delivery and where it was read. */
export interface PlaneRead {
  readonly value: string
  readonly source: ChainValueSource
}

/** Read a cross-plane chain value the producing chain hop caused (every custody check above; fails closed). */
export function readPlaneValue(
  state: PlaneCustodyState,
  producer: RecordedProveExchange,
  plane: ChainPlane,
  rawPointer: unknown,
  ports: ChainPlaneBindPorts,
): PlaneRead {
  if (state.chain.kind !== 'declared') throw misuse('kovo.bindFromHop: chain_ledger_undeclared')
  const captures = ports.captures
  if (captures.kind === 'unavailable')
    throw refusal('chain_plane_unavailable', `plane_capture_unavailable — ${captures.reason}`)
  const kind = plane === 'smtp' ? 'smtp_delivery' : 'webhook_delivery'
  ports.relyOn(kind)
  const status = captures.port.sensors.status(kind)
  if (status !== 'complete')
    throw refusal('chain_plane_truncated', `the lab sensor journal's ${kind} capture is ${status}`)
  const stamp = ports.orderStampOf(producer.exchangeId)
  if (stamp?.kind !== 'stamped') {
    const why = stamp === undefined ? 'no host fact log stamp' : stamp.reason
    throw refusal('chain_plane_unordered', `${producer.exchangeId} carries ${why}`)
  }
  const actor = actorAddressesOf(state, state.chain, producer, ports)
  if (actor.size === 0) {
    throw refusal(
      'chain_plane_custody_refused',
      `${producer.exchangeId}'s request carried no host-minted actor mailbox / sink address ` +
        "(kovo.mint('mutationCanary', { format: 'email' | 'slug' }) sent only by non-privileged chain actors)",
    )
  }
  let segs: readonly string[]
  try {
    segs = parseProveJsonPath(rawPointer as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw misuse(`kovo.bindFromHop: ${err.message}`)
  }
  const answers: { readonly value: string; readonly source: PlaneDeliverySource }[] = []
  for (const record of captures.port.sensors.envelopeFor(kind).records) {
    const address = deliveryAddressOf(record, actor)
    if (address === null) continue
    if (planeAttributionRefusalOf(state, producer, address, record, ports) !== null) continue
    const where = `${plane} delivery #${record.hostOrder}`
    const value = deliveryLeafOf(verifiedDocumentOf(captures.port, record), segs, where)
    if (value.length === 0) continue
    const deliveryId = `plane:${plane}:${record.orderEpochId}:${record.hostOrder}`
    const source: PlaneDeliverySource = {
      kind: 'plane_delivery',
      plane,
      deliveryId,
      receivedAtMs: record.timestampMs,
      correlationId: address,
      orderEpochId: record.orderEpochId,
      monotonicNs: record.monotonicNs,
    }
    answers.push({ value, source })
  }
  if (answers.length === 1) return answers[0]!
  if (answers.length === 0) {
    throw refusal(
      'chain_plane_unbound',
      `no ${plane} delivery to an actor address attributable to ${producer.exchangeId} answered ` +
        JSON.stringify(rawPointer),
    )
  }
  throw refusal(
    'chain_plane_ambiguous',
    `${answers.length} ${plane} deliveries after ${producer.exchangeId} answered ${JSON.stringify(rawPointer)}`,
  )
}

/** Host refusals of a chain's cross-plane projection (before the kernel). */
export type PlaneRefusalCode = 'chain_plane_hop_ceiling' | 'chain_plane_custody_refused'

/** The composite receipt additions of a chain's bound plane deliveries. */
export interface PlaneProjection {
  readonly hops: readonly HopReceipt[]
  /** One `async_pivot_binding/oob_relay` per delivery, from its producing hop. */
  readonly pivots: readonly CausalEdgeBinding[]
  /** The `value_binding` of a buildable edge whose value surfaced on a delivery (`null`: an HTTP-read value). */
  readonly valueEdgeOf: (edge: BuildableChainEdge) => CausalEdgeBinding | null
  /** Host OOB events recorded on the composite-scoped fact log only. */
  readonly oobEvents: readonly HostOobCallbackFact[]
  /** Producing hop exchange -> the actor address its request carried (its fact entry's added correlation). */
  readonly correlations: ReadonlyMap<string, string>
  /** Delivery id -> its producing hop exchange (the self-grant check's value source). */
  readonly producerOfDelivery: ReadonlyMap<string, string>
}

/** Inputs of {@link planeProjectionOf}. */
export interface PlaneProjectionInputs {
  readonly state: PlaneCustodyState & Pick<RoundState, 'mints'>
  readonly chain: DeclaredChain
  /** The round's cross-plane custody ports: every delivery's attribution is re-checked over the full round. */
  readonly ports: ChainPlaneBindPorts
  readonly hops: readonly RecordedProveExchange[]
  readonly edges: readonly BuildableChainEdge[]
  /** The receipt step of the first plane hop (after the chain hops and a browser pivot hop). */
  readonly firstStep: number
  readonly hopIdOf: (step: number) => string
}

/** Project every buildable edge's plane delivery into receipt hops, pivots, value edges and OOB events. */
export function planeProjectionOf(
  inputs: PlaneProjectionInputs,
):
  | { readonly kind: 'built'; readonly planes: PlaneProjection }
  | { readonly kind: 'refused'; readonly code: PlaneRefusalCode; readonly detail: string } {
  const { chain, hopIdOf } = inputs
  const hops: HopReceipt[] = []
  const pivots: CausalEdgeBinding[] = []
  const digestsOf = new Map<string, Set<string>>()
  const hopOf = new Map<string, string>()
  const correlations = new Map<string, string>()
  const producerOfDelivery = new Map<string, string>()
  const sources = new Map<string, PlaneDeliverySource>()
  const valueEdges = new Map<BuildableChainEdge, CausalEdgeBinding>()
  for (const edge of inputs.edges) {
    const record = chain.values.find(v => v.handle === edge.intent.value)
    if (record?.source.kind !== 'plane_delivery') continue
    const source = record.source
    const step = chain.hops.indexOf(edge.intent.producer)
    const producer = inputs.hops[step]!
    const why = planeAttributionRefusalOf(
      inputs.state,
      producer,
      source.correlationId,
      source,
      inputs.ports,
    )
    if (why !== null) return { kind: 'refused', code: 'chain_plane_custody_refused', detail: why }
    const digest = sha256Hex(inputs.state.mints.get(edge.intent.value)!.plaintext)
    let hopId = hopOf.get(source.deliveryId)
    if (hopId === undefined) {
      hopId = hopIdOf(inputs.firstStep + hops.length)
      hopOf.set(source.deliveryId, hopId)
      sources.set(source.deliveryId, source)
      producerOfDelivery.set(source.deliveryId, producer.exchangeId)
      correlations.set(producer.exchangeId, source.correlationId)
      hops.push({
        hopId,
        surface: 'webhook',
        target: { origin: producer.origin },
        exchangeIds: [],
        oobEventIds: [source.deliveryId],
        browserTraceIds: [],
        claimedDelta: `host-sealed ${source.plane} delivery to an actor address after chain hop ${step}`,
        producedCapabilities: [],
        consumedCapabilities: [],
      })
      pivots.push({
        kind: 'async_pivot_binding',
        fromHopId: hopIdOf(step),
        toHopId: hopId,
        correlationId: source.correlationId,
        channel: 'oob_relay',
        oobEventId: source.deliveryId,
      })
    }
    digestsOf.set(source.deliveryId, (digestsOf.get(source.deliveryId) ?? new Set()).add(digest))
    valueEdges.set(edge, {
      kind: 'value_binding',
      fromHopId: hopId,
      toHopId: hopIdOf(edge.intent.consumerStep),
      valueDigest: digest,
      sourceExchangeId: source.deliveryId,
      targetExchangeId: edge.consumer,
    })
  }
  const total = inputs.firstStep + hops.length
  if (total > COMPOSITE_HOP_CEILING) {
    const detail = `${total} receipt hops exceed the kernel bound of ${COMPOSITE_HOP_CEILING}`
    return { kind: 'refused', code: 'chain_plane_hop_ceiling', detail }
  }
  const oobEvents = [...sources.values()].map((s): HostOobCallbackFact => ({
    id: s.deliveryId,
    delivered: true,
    stage: 'immediate',
    receivedAtMs: s.receivedAtMs,
    correlationIds: [s.correlationId],
    observedValueDigests: [...(digestsOf.get(s.deliveryId) ?? [])],
  }))
  const planes: PlaneProjection = {
    hops,
    pivots,
    valueEdgeOf: edge => valueEdges.get(edge) ?? null,
    oobEvents,
    correlations,
    producerOfDelivery,
  }
  return { kind: 'built', planes }
}
