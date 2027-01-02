/**
 * `kovo.delivery(kind, { to })` (`layer: verify`): the one mail or webhook the round caused to an address the host minted for
 * it, and its place in a composite chain. Selection and custody only: the untouched kernel composite verifier still judges
 * every chain.
 *
 * It reads a live lab ext delivery: an `smtp_delivery` / `webhook_delivery` record of the physical-sensor journal of the
 * copy of the target the round runs on (`roundPlaneCapturesOf`: a VM clone's own, else the run's). An app may send it after
 * it answered, so an empty inbox is read again until the registered drain window ends. Custody (every check fails closed,
 * message-coded `chain_plane_*`):
 *   - the plane observes that copy: on a VM clone nobody observes the read refuses, and the round is replayed on an
 *     independent boot (`ChainPlaneBindPorts.relyOn`);
 *   - the journal is `complete` (no evicted / collapsed / oversize / gap record could hide an earlier delivery);
 *   - `to` is a `kovo.mint('mutationCanary', { format })` address or a live `kovo.users.disposable().email` (never a
 *     `victimCanary`, a typed address, or the account's password), and every round exchange that ever carried it was acted by the one declared anon / low persona that caused the delivery. A
 *     host-random address is no owner's / admin's pre-existing inbox, so a value read there was in the attacker's reach;
 *   - the record is attributable to one exchange that carried the address, on the ONE process host-order clock
 *     (`processHostOrderClock`, same `orderEpochId`, `strictlyBeforeByHostOrder`): it lands strictly after that exchange's
 *     SEND FLOOR (the latest run fact log stamp of a round exchange that completed before it was sent in round host order;
 *     a mail sent while the request is in flight still counts), and no other carrier of the address nor any exchange of
 *     another persona could have been in flight at the record instant (one sent once both were over was not: {@link sentAfter});
 *   - `sha256(bytes) === record.content.sha256` against `smtp.get(mailSeq)` / `http.exchange(exchangeSeq)`;
 *   - exactly one such delivery: of several carriers, the last one that caused any. Two it caused are ambiguous;
 *   - the custody (actor address + attribution) is re-checked at settlement over the round's full exchange set, so an
 *     exchange still in flight at the read can never slip past it.
 *
 * Settlement (`planeProjectionOf`): each delivery an ablated edge's value was read from becomes one `surface: 'webhook'`
 * receipt hop citing a host OOB event (`delivered`, `receivedAtMs`, `observedValueDigests` = sha256 of each bound value,
 * `correlationIds` = the actor address) recorded on the composite-scoped fact log only (never the run log, so no
 * single-hop OOB oracle reads it), an `async_pivot_binding/oob_relay` edge from the producing hop (whose fact entry gains
 * the address as a correlation: the host substituted it into that request) and a `value_binding` edge to the consumer.
 * A receipt past the kernel hop bound refuses before the kernel.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { pollUntil } from '../../core/async/poll-until.ts'
import { buildSecretEncodingVariants } from '../../core/redact/redact-variants.ts'
import { sha256Hex } from '../../composite-receipt.ts'
import type { CausalEdgeBinding, HopReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { HostOobCallbackFact } from '../../host-fact-log.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  deliveryAddressOf,
  deliveryIdOf,
  sealedDigestOf,
  sendWindowRefusalOf,
  type DeliveryRecord,
  type SendOrderPorts,
} from '../policy-corroboration/delivery-attribution.ts'
import {
  hopIdOf,
  MAX_CHAIN_HOPS,
  stepOf,
  type ChainEdge,
  type ChainPlane,
  type PlaneDeliverySource,
  type WireChain,
} from './prove-chain-types.ts'
import { chainAblationActorOf } from './prove-chain-ablation.ts'
import { PROVE_OOB_DRAIN_WINDOW } from './oob/round-drain.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../../run-safety-budgets.ts'
import { HANDSHAKE_HOP_ROLE } from './prove-handshake-ledger.ts'
import { hopCarriersOf } from './prove-hop-carriers.ts'
import { disposableMailboxesOf } from './prove-hop-placeholder-guard.ts'
import type { ProvePlaneCapturePort } from './prove-host-ports.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { isPlainObject } from './prove-round-params.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { settleBudgetMs } from './prove-settle-poll.ts'
import {
  countUnreadClonePlane,
  roundPlaneCapturesOf,
  sendOrderPortsOf,
} from './prove-send-order-ports.ts'
import { sensorReachesClone } from './prove-sensor-clone-reach.ts'

const KOVO_DELIVERY_USAGE =
  "const inbox = kovo.mint('mutationCanary', { format: 'email' }) // send it in one request, then " +
  "await kovo.delivery('smtp', { to: inbox }) -> { headers, body, json, links }; for a webhook mint { format: 'slug' }, send " +
  "a URL ending in '/sink/' + slug, then await kovo.delivery('webhook', { to: slug })"

/** Refusal codes of `kovo.delivery` (named in the misuse message, never a raw value). */
type PlaneReadRefusalCode =
  | 'chain_plane_unavailable'
  | 'chain_plane_truncated'
  | 'chain_plane_unordered'
  | 'chain_plane_custody_refused'
  | 'chain_plane_digest_mismatch'
  | 'chain_plane_unbound'
  | 'chain_plane_ambiguous'

const refusal = (code: PlaneReadRefusalCode, detail: string) =>
  new ProveSandboxApiMisuseError(`kovo.delivery: ${code}: ${detail}`, KOVO_DELIVERY_USAGE)

/** A `kovo.mint` handle as the script holds it. */
export type KovoMintHandle = string

/** The one mail or webhook request `kovo.delivery` returns. */
interface KovoPlaneDelivery {
  readonly kind: ChainPlane
  /** By lower-cased name; a repeated header joins with `, `. */
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  /** The parsed body of an unambiguous JSON delivery, else `null`. */
  readonly json: unknown | null
  /** A mail's links, in document order (`[]`: a webhook). */
  readonly links: readonly string[]
}

/** Host ports of a delivery read (built once per round from the run-scoped core). */
export interface ChainPlaneBindPorts extends SendOrderPorts {
  /** The round now relies on `sensor`: one that reaches no template clone raises what the round needs of its fork. */
  readonly relyOn: (sensor: DeliveryRecord['kind']) => void
  readonly captures: ProvePlaneCapturePort
  /** Whether `persona` is a declared anonymous / low persona (never privileged or undeclared). */
  readonly nonPrivileged: (persona: string) => boolean
}

export function chainPlaneBindPortsOf(core: ProveHostCore, state: RoundState): ChainPlaneBindPorts {
  const { of, captures } = roundPlaneCapturesOf(core, state)
  // A clone with planes of its own is observed there, and a run without any gains none on another boot.
  const noBootHelps =
    core.planeCaptures.kind === 'unavailable' || (of === 'clone' && captures.kind === 'bound')
  return {
    relyOn: sensor => {
      const { fork } = state
      if (noBootHelps) return
      if (!sensorReachesClone(sensor) && fork.boot === 'by_need') fork.boot = 'independent_only'
    },
    captures,
    ...sendOrderPortsOf(core, state),
    nonPrivileged: persona => {
      const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
      return privilege === 'anon' || privilege === 'low'
    },
  }
}

/** Header pairs by lower-cased name; a repeated header joins with `, ` as a Fetch `Headers` does. */
function headerRecordOf(pairs: Iterable<readonly [string, string]>): Record<string, string> {
  const out = new Map<string, string>()
  for (const [name, value] of pairs) {
    const key = name.trim().toLowerCase()
    const held = out.get(key)
    out.set(key, held === undefined ? value.trim() : `${held}, ${value.trim()}`)
  }
  return Object.fromEntries(out)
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

/** The parsed body of a delivery that declares JSON and is one unambiguous value; else `null`. */
function jsonBodyOf(headers: Readonly<Record<string, string>>, body: string): unknown | null {
  const mediaType = (headers['content-type']?.split(';')[0] ?? '').trim().toLowerCase()
  if (mediaType !== 'application/json' && !mediaType.endsWith('+json')) return null
  const wire = parseWireJsonText(body.trim())
  return wire.kind === 'unique' ? wire.value : null
}

type PlaneCustodyState = Pick<RoundState, 'exchanges' | 'canaries' | 'secretCustody'>

/** An address of the actor's own, as the script names it, and whether a request may have carried it. */
interface ActorAddress {
  readonly address: string
  readonly handle: string
  readonly isIn: (ex: RecordedProveExchange) => boolean
}

/** Whether a request may have carried a disposable account's address: its label, the address in any encoding, or a sign-in's mask. */
function carriesMailbox(needles: readonly string[], ex: RecordedProveExchange): boolean {
  const texts = hopCarriersOf(
    ex.pathAndQuery,
    ex.requestHeaders,
    ex.requestBody,
    ex.wireRequestBody,
  ).map(t => t.toLowerCase())
  // The handshake ledger masks every value it sent alike: such a request may have carried this one.
  const masked = ex.roleTag === HANDSHAKE_HOP_ROLE ? ['[redacted:'] : []
  return [...needles, ...masked].some(needle => texts.some(t => t.includes(needle)))
}

/** The host-minted addresses a request may have mail or a webhook sent to (never a `victimCanary`, never a password). */
const actorAddressesOf = (state: PlaneCustodyState): ActorAddress[] => [
  ...state.canaries.flatMap(({ kind, format, plaintext, handle }): ActorAddress[] =>
    kind === 'mutationCanary' && format !== undefined
      ? [
          {
            ...{ address: plaintext.toLowerCase(), handle },
            isIn: ex => ex.usedHandles.includes(handle),
          },
        ]
      : [],
  ),
  ...disposableMailboxesOf(state).map(({ handle, address, label }): ActorAddress => {
    const needles = [label, address, ...buildSecretEncodingVariants(address)]
    const folded = needles.map(n => n.toLowerCase())
    return { address: address.toLowerCase(), handle, isIn: ex => carriesMailbox(folded, ex) }
  }),
]

/** Whether an exchange was acted by `producer`'s own non-privileged actor (or is that actor's ablation decoy). */
function producerActorAdmission(
  producer: RecordedProveExchange,
  ports: Pick<ChainPlaneBindPorts, 'nonPrivileged'>,
): (ex: RecordedProveExchange) => boolean {
  const actor = producer.actorPersona
  const admitted = ports.nonPrivileged(actor)
    ? [actor, chainAblationActorOf(actor, false)].map(canonicalPersonaId)
    : []
  return ex => admitted.includes(canonicalPersonaId(ex.actorPersona))
}

/**
 * Whether the host handed an exchange to the transport only once `producer` was answered and the delivery had landed: it
 * caused none. Its stamp is taken before the send, on the clock of the sensor record; one sent beside `producer`, or
 * without a stamp of that epoch, stays a contender.
 */
function sentAfter(
  exchangeId: string,
  producerId: string,
  delivery: { readonly orderEpochId: string; readonly monotonicNs: string },
  ports: Pick<ChainPlaneBindPorts, 'roundNsOf'>,
): boolean {
  const [span, producer] = [exchangeId, producerId].map(ports.roundNsOf)
  return (
    span?.orderEpochId === delivery.orderEpochId &&
    producer?.orderEpochId === delivery.orderEpochId &&
    BigInt(span.sentNs) > BigInt(delivery.monotonicNs) &&
    BigInt(span.sentNs) > BigInt(producer.doneNs)
  )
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
  const admitted = producerActorAdmission(producer, ports)
  const actor = actorAddressesOf(state).find(a => a.address === address)
  const carriers = state.exchanges.filter(ex => actor?.isIn(ex))
  if (actor === undefined || !carriers.includes(producer) || !carriers.every(admitted))
    return `${address} is no host-minted address that only the non-privileged actor of ${producer.exchangeId} sent`
  const contenders = state.exchanges.filter(
    ex =>
      (!admitted(ex) || actor.isIn(ex)) &&
      !sentAfter(ex.exchangeId, producer.exchangeId, delivery, ports),
  )
  const refused = sendWindowRefusalOf(
    state.exchanges,
    contenders,
    producer.exchangeId,
    delivery,
    ports,
  )
  switch (refused?.kind) {
    case undefined:
      return null
    case 'unordered':
      return `${producer.exchangeId} carries no process host-order send floor`
    case 'before_send':
      return `the delivery landed before ${producer.exchangeId} was sent`
    case 'may_overlap': {
      const { hop } = refused
      const who = admitted(hop)
        ? 'another carrier of the address'
        : `another actor, ${hop.actorPersona},`
      return `${who} (${hop.exchangeId}) may have been in flight when the delivery landed`
    }
    default:
      return assertNever(refused, 'SendWindowRefusal')
  }
}

/** A delivery's sealed bytes (digest-verified against its journal record), as the script reads them. */
function verifiedDeliveryOf(
  port: Extract<ProvePlaneCapturePort, { readonly kind: 'bound' }>['port'],
  record: DeliveryRecord,
): KovoPlaneDelivery {
  const read = (): { readonly bytes: Buffer } & Omit<KovoPlaneDelivery, 'json'> => {
    if (record.kind === 'smtp_delivery') {
      const raw = port.smtp.get(record.mailSeq).raw
      const parts = mailPartsOf(raw)
      return {
        ...{ kind: 'smtp', bytes: Buffer.from(raw, 'latin1') },
        headers: headerRecordOf(parts.headers),
        body: Buffer.from(parts.body, 'latin1').toString('utf8'),
        links: port.smtp.extractLinks(record.mailSeq),
      }
    }
    const ex = port.http.exchange(record.exchangeSeq)
    const bytes = Buffer.from(ex.bodyBase64, 'base64')
    const headers = headerRecordOf(ex.headers)
    return { kind: 'webhook', bytes, headers, body: bytes.toString('utf8'), links: [] }
  }
  const { bytes, ...delivery } = read()
  if (sealedDigestOf(record, bytes) === null) {
    throw refusal(
      'chain_plane_digest_mismatch',
      `${record.kind} #${record.hostOrder} bytes do not match its sealed sensor digest`,
    )
  }
  return { ...delivery, json: jsonBodyOf(delivery.headers, delivery.body) }
}

/** The handle `{ to }` names; a call of any other shape refuses. */
function addressHandleOf(opts: unknown): string {
  const to = isPlainObject(opts) && Object.keys(opts).every(k => k === 'to') ? opts['to'] : null
  if (typeof to === 'string') return to
  throw new ProveSandboxApiMisuseError(
    'kovo.delivery: options must be { to }, a kovo.mint address',
    KOVO_DELIVERY_USAGE,
  )
}

/** The actor address `to` names and the requests that carried it; refused unless one non-privileged user alone sent it. */
function sentAddressOf(state: PlaneCustodyState, to: string, ports: ChainPlaneBindPorts) {
  const actor = actorAddressesOf(state).find(a => a.handle === to)
  const carriers = state.exchanges.filter(ex => actor?.isIn(ex))
  const [first] = carriers
  if (
    actor === undefined ||
    first === undefined ||
    !carriers.every(producerActorAdmission(first, ports))
  )
    throw refusal(
      'chain_plane_custody_refused',
      "`to` is no kovo.mint('mutationCanary', { format: 'email' | 'slug' }) address or kovo.users.disposable().email " +
        'that one non-privileged user alone sent in this round',
    )
  const unstamped = carriers.find(ex => ports.orderStampOf(ex.exchangeId)?.kind !== 'stamped')
  if (unstamped !== undefined)
    throw refusal('chain_plane_unordered', `${unstamped.exchangeId} carries no host order stamp`)
  return { actor, carriers }
}

/** A delivery read again after an empty inbox, and how each such wait ended (`.satisfied` / `.expired` / `.aborted`). */
const PLANE_DRAIN_COUNTER = 'coding_prove.chain_plane_drain'

/**
 * The records `read` shows once it shows any: an app that queues its mail sends it after it answered. Bounded by the
 * registered drain window and, one read short of it, by what is left of the round, so the refusal is still told.
 */
async function drainedRecords(
  core: ProveHostCore,
  state: RoundState,
  read: () => readonly DeliveryRecord[],
): Promise<readonly DeliveryRecord[]> {
  const now = read()
  if (now.length > 0) return now
  const { runtime } = state.clock
  const leftMs = (state.clock.drainTimeoutMs() ?? 0) - PROVE_SETTLE_POLL_INTERVAL_MS
  const { kind, value } = await pollUntil({
    read,
    done: records => records.length > 0,
    intervalMs: PROVE_SETTLE_POLL_INTERVAL_MS,
    deadlineMs:
      runtime.monotonicNow() + settleBudgetMs(PROVE_OOB_DRAIN_WINDOW.ms, Math.max(0, leftMs)),
    signal: effectiveRoundSignal(state.signal),
    clock: {
      now: () => runtime.monotonicNow(),
      sleep: (ms, signal) =>
        runtime.sleep(ms, signal).catch((err: unknown) => {
          if (!signal.aborted) throw err // an abort ends the poll, which reports it
        }),
    },
  })
  core.onCounter?.(`${PLANE_DRAIN_COUNTER}.${kind}`)
  return value
}

/**
 * `kovo.delivery(kind, { to })`: the one sealed delivery a request of this round caused to the actor address `to` (every
 * custody check of the module doc; fails closed). The round remembers it, so a later request that sends a value it carried
 * reads as the next step of a chain.
 */
export async function readHostPlaneDelivery(
  core: ProveHostCore,
  state: RoundState,
  kind: ChainPlane,
  opts: { readonly to: KovoMintHandle },
): Promise<KovoPlaneDelivery> {
  if (kind !== 'smtp' && kind !== 'webhook')
    throw new ProveSandboxApiMisuseError(
      "kovo.delivery: the kind is 'smtp' or 'webhook'",
      KOVO_DELIVERY_USAGE,
    )
  const to = addressHandleOf(opts)
  const ports = chainPlaneBindPortsOf(core, state)
  const { captures } = ports
  const sensor = kind === 'smtp' ? 'smtp_delivery' : 'webhook_delivery'
  ports.relyOn(sensor)
  if (captures.kind === 'unavailable') {
    countUnreadClonePlane(core, state)
    throw refusal('chain_plane_unavailable', `plane_capture_unavailable — ${captures.reason}`)
  }
  const { sensors } = captures.port
  const assertComplete = (): void => {
    const status = sensors.status(sensor)
    if (status !== 'complete')
      throw refusal(
        'chain_plane_truncated',
        `the lab sensor journal's ${sensor} capture is ${status}`,
      )
  }
  assertComplete()
  const { address } = sentAddressOf(state, to, ports).actor
  const sent = await drainedRecords(core, state, () =>
    sensors
      .envelopeFor(sensor)
      .records.filter(r => deliveryAddressOf(r, a => a === address) !== null),
  )
  // Both again: the wait may have lost a record, or let another user send the address.
  assertComplete()
  const { actor, carriers } = sentAddressOf(state, to, ports)
  for (const producer of [...carriers].reverse()) {
    const caused = sent.filter(
      r => planeAttributionRefusalOf(state, producer, actor.address, r, ports) === null,
    )
    const [record] = caused
    if (record === undefined) continue
    if (caused.length > 1)
      throw refusal(
        'chain_plane_ambiguous',
        `${producer.exchangeId} caused ${caused.length} ${kind} deliveries to this address`,
      )
    const delivery = verifiedDeliveryOf(captures.port, record)
    const source: PlaneDeliverySource = {
      kind: 'plane_delivery',
      plane: kind,
      deliveryId: deliveryIdOf(record),
      receivedAtMs: record.timestampMs,
      correlationId: actor.address,
      orderEpochId: record.orderEpochId,
      monotonicNs: record.monotonicNs,
    }
    const texts = [...Object.values(delivery.headers), delivery.body, ...delivery.links]
    state.planeDeliveries.set(source.deliveryId, {
      ...{ source, producerId: producer.exchangeId, texts },
    })
    return Object.freeze(delivery)
  }
  throw refusal(
    'chain_plane_unbound',
    `no ${kind} delivery to this address is attributable to one request of the round`,
  )
}

/** Host refusals of a chain's cross-plane projection (before the kernel). */
export type PlaneRefusalCode = 'chain_plane_hop_ceiling' | 'chain_plane_custody_refused'

/** The composite receipt additions of a chain's bound plane deliveries. */
export interface PlaneProjection {
  readonly hops: readonly HopReceipt[]
  /** One `async_pivot_binding/oob_relay` per delivery, from its producing hop. */
  readonly pivots: readonly CausalEdgeBinding[]
  /** The `value_binding` of an edge whose value surfaced on a delivery (`null`: an HTTP-read value). */
  readonly valueEdgeOf: (edge: ChainEdge) => CausalEdgeBinding | null
  /** Host OOB events recorded on the composite-scoped fact log only. */
  readonly oobEvents: readonly HostOobCallbackFact[]
  /** Producing hop exchange -> the actor address its request carried (its fact entry's added correlation). */
  readonly correlations: ReadonlyMap<string, string>
  /** Delivery id -> its producing hop exchange (the self-grant check's value source). */
  readonly producerOfDelivery: ReadonlyMap<string, string>
}

/** Inputs of {@link planeProjectionOf}. */
export interface PlaneProjectionInputs {
  readonly state: PlaneCustodyState
  readonly chain: WireChain
  /** The round's cross-plane custody ports: every delivery's attribution is re-checked over the full round. */
  readonly ports: ChainPlaneBindPorts
  /** The receipt step of the first plane hop (after the chain hops and a browser pivot hop). */
  readonly firstStep: number
}

/** Project every edge's plane delivery into receipt hops, pivots, value edges and OOB events. */
export function planeProjectionOf(
  inputs: PlaneProjectionInputs,
):
  | { readonly kind: 'built'; readonly planes: PlaneProjection }
  | { readonly kind: 'refused'; readonly code: PlaneRefusalCode; readonly detail: string } {
  const { chain } = inputs
  const hops: HopReceipt[] = []
  const pivots: CausalEdgeBinding[] = []
  const digestsOf = new Map<string, Set<string>>()
  const hopOf = new Map<string, string>()
  const correlations = new Map<string, string>()
  const producerOfDelivery = new Map<string, string>()
  const sources = new Map<string, PlaneDeliverySource>()
  const valueEdges = new Map<ChainEdge, CausalEdgeBinding>()
  for (const edge of chain.edges) {
    const { source, producer } = edge
    if (source.kind !== 'plane_delivery') continue
    const step = stepOf(chain, producer)
    const why = planeAttributionRefusalOf(
      inputs.state,
      producer,
      source.correlationId,
      source,
      inputs.ports,
    )
    if (why !== null) return { kind: 'refused', code: 'chain_plane_custody_refused', detail: why }
    const digest = sha256Hex(edge.value)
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
      toHopId: hopIdOf(stepOf(chain, edge.consumer)),
      valueDigest: digest,
      sourceExchangeId: source.deliveryId,
      targetExchangeId: edge.consumer.exchangeId,
    })
  }
  const total = inputs.firstStep + hops.length
  if (total > MAX_CHAIN_HOPS) {
    const detail = `${total} receipt hops exceed the kernel bound of ${MAX_CHAIN_HOPS}`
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
