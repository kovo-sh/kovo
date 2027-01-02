/**
 * Which exchange caused a mail or webhook the lab captured, off host facts alone (pure over its inputs). Two readers share
 * the send window here: a proof chain that binds a delivered value (`prove-chain-plane-capture.ts`), and the round close,
 * which seals what a probe had delivered (`attributeSealedDeliveries`).
 *
 * A write that only queues work answers a bare success, and the disclosure leaves by mail or webhook later. The delivery is
 * the probe's own disclosure only where every one of these holds, else nothing is sealed:
 *   - the probe ran on one attested universe (the live target or one lab fork), and that plane's sensor journal lost no record;
 *   - every recipient is an address the host minted this round and only the prober ever sent, on that fork alone. A sensor
 *     record names no fork (every fork shares one inbox), so an address two forks sent belongs to neither. The prober's own
 *     existing mailbox is no minted address: an approved digest to it is never sealed;
 *   - the probe is the only cause: it alone ever sent the address, or a mint the content carries;
 *   - it landed after the probe was sent, and no other write of that fork may have been in flight by then;
 *   - the captured bytes are still kept, and match the digest the journal sealed;
 *   - the content holds another principal's host mint the probe never sent, and no answer to the prober or to an anonymous
 *     caller ever showed it: a comment notice on a thread the prober reads itself discloses nothing. An answer of theirs
 *     that was not kept whole may have shown it.
 */
import { createHash } from 'node:crypto'
import type { LabPhysicalSensorRecord } from '../../core/ports/kernel-host-ports.ts'
import { deliveryPlaneOf, type SealedDeliveryFact } from '../../core/ports/sealed-effect-witness.ts'
import type { HostExchangeOrderStamp } from '../../host-fact-log.ts'
import { hostInstantOf, strictlyBeforeByHostOrder } from '../../kernel/support/host-order.ts'
import type { HostOrderFields, RoundHostNsSpan } from '../coding-prove/prove-host-order.ts'

export type { SealedDeliveryFact } from '../../core/ports/sealed-effect-witness.ts'

/** One captured mail or webhook, as the sensor journal sealed it. */
export type DeliveryRecord = Extract<
  LabPhysicalSensorRecord,
  { readonly kind: 'smtp_delivery' | 'webhook_delivery' }
>

export const deliveryIdOf = (r: DeliveryRecord): string =>
  `plane:${deliveryPlaneOf(r.kind)}:${r.orderEpochId}:${r.hostOrder}`

/** The digest the journal sealed of `record`; `null`: `bytes` are not what it saw. */
export function sealedDigestOf({ content }: DeliveryRecord, bytes: Buffer): string | null {
  const digest = createHash('sha256').update(bytes).digest('hex')
  return content.kind === 'digest' && content.sha256 === digest ? digest : null
}

const SINK_PREFIX = '/sink/'

/** The address a delivery went to (`null`: some recipient, or the sink path, is none `isAddress` accepts). */
export function deliveryAddressOf(
  record: DeliveryRecord,
  isAddress: (address: string) => boolean,
): string | null {
  if (record.kind === 'smtp_delivery') {
    const rcpts = record.rcptTo.map(r => r.trim().toLowerCase())
    return rcpts.every(isAddress) ? (rcpts[0] ?? null) : null
  }
  const pathname = record.path.split('?')[0] ?? ''
  if (!pathname.startsWith(SINK_PREFIX)) return null
  const segments = pathname.slice(SINK_PREFIX.length).split('/')
  return segments.map(s => s.toLowerCase()).find(isAddress) ?? null
}

/** When the round's exchanges were sent and answered. */
export interface SendOrderPorts {
  /** The run fact log's process host-order stamp of a recorded exchange (`undefined`: no fact log / unrecorded). */
  readonly orderStampOf: (exchangeId: string) => HostExchangeOrderStamp | undefined
  /** The round's own send / done host order of a recorded exchange (`null` stamps: not dispatched by this round). */
  readonly roundOrderOf: (exchangeId: string) => HostOrderFields
  /** The round's own process-clock send / done instants of a recorded exchange (`null`: not stamped by this round). */
  readonly roundNsOf: (exchangeId: string) => RoundHostNsSpan | null
}

interface Hop {
  readonly exchangeId: string
}
interface DeliveryInstant {
  readonly orderEpochId: string
  readonly monotonicNs: string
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
  round: readonly Hop[],
  exchangeId: string,
  epoch: string,
  ports: SendOrderPorts,
): bigint | null | 'unordered' {
  const { sentOrder } = ports.roundOrderOf(exchangeId)
  if (sentOrder === null) return 'unordered'
  let floor: bigint | null = null
  for (const ex of round) {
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
  ports: Pick<SendOrderPorts, 'roundNsOf'>,
): bigint | null {
  const span = ports.roundNsOf(exchangeId)
  return span === null || span.orderEpochId !== epoch ? null : BigInt(span.sentNs)
}

export type SendWindowRefusal<H extends Hop> =
  /** The producer has no stamp on the delivery's clock. */
  | { readonly kind: 'unordered' }
  | { readonly kind: 'before_send' }
  /** Another exchange that may have caused the delivery was not over before the producer, nor surely sent after it. */
  | { readonly kind: 'may_overlap'; readonly hop: H }

/**
 * Why a delivery does not fall in the send window of `producerId` alone (`null`: it does). `round`: the exchanges the
 * floors are read off; `contenders`: every exchange that may have caused it as well (the producer among them is skipped).
 */
export function sendWindowRefusalOf<H extends Hop>(
  round: readonly Hop[],
  contenders: readonly H[],
  producerId: string,
  { orderEpochId: epoch, monotonicNs }: DeliveryInstant,
  ports: SendOrderPorts,
): SendWindowRefusal<H> | null {
  const at = BigInt(monotonicNs)
  const floor = sendFloorOf(round, producerId, epoch, ports)
  if (floor === 'unordered' || processNsOf(ports.orderStampOf(producerId), epoch) === null)
    return { kind: 'unordered' }
  // The producer's own send instant on the same clock only RAISES its floor (a record before the send has another
  // cause); the in-flight checks below keep the lower floor, so this never admits a delivery the floor refuses.
  const sent = producerSendNsOf(producerId, epoch, ports)
  const producerFloor = sent !== null && (floor === null || sent > floor) ? sent : floor
  if (producerFloor !== null && !processBefore(producerFloor, at)) return { kind: 'before_send' }
  for (const hop of contenders) {
    if (hop.exchangeId === producerId) continue
    const done = processNsOf(ports.orderStampOf(hop.exchangeId), epoch)
    if (done !== null && floor !== null && !processBefore(floor, done)) continue
    const other = sendFloorOf(round, hop.exchangeId, epoch, ports)
    if (other === 'unordered' || other === null || processBefore(other, at))
      return { kind: 'may_overlap', hop }
  }
  return null
}

/** One recorded exchange of the run, as the attribution reads it. */
export interface DeliveryRunRow {
  readonly exchangeId: string
  /** The live target or the lab fork it ran on; `null`: no attested universe, so it may have run on any. */
  readonly forkId: string | null
  /** `null`: sent without a credential. */
  readonly actorPersona: string | null
  /** Its request as folded text, each part also unescaped (`requestTextOf`). */
  readonly requestText: string
  readonly answer: { readonly kind: 'whole'; readonly text: string } | { readonly kind: 'not_kept' }
  readonly mayHaveWritten: boolean
}

export interface DeliveryAttributionInput {
  readonly probeExchangeId: string
  /** The run's whole record in completion order, every fork's: read only once a delivery went to one of `addresses`. */
  readonly rows: () => readonly DeliveryRunRow[]
  /** The records of every plane whose journal is complete. */
  readonly deliveries: readonly DeliveryRecord[]
  /** The addresses the host minted this round. */
  readonly addresses: readonly string[]
  /** The prober-side mints of the round, any of which may mark the probe as the cause. */
  readonly causeMints: readonly string[]
  /** Host mints another recorded principal owns. */
  readonly counterpartyMints: readonly string[]
  /** The bytes captured of a delivery, and the text a reader of it would see (`null`: the capture is no longer kept). */
  readonly contentOf: (
    record: DeliveryRecord,
  ) => { readonly bytes: Buffer; readonly text: string } | null
  /** The round's own exchanges, on which `order` is stamped. */
  readonly round: readonly Hop[]
  readonly order: SendOrderPorts
}

/** What the probe alone had delivered of another principal's data; empty on any doubt (module doc). */
export function attributeSealedDeliveries(
  input: DeliveryAttributionInput,
): readonly SealedDeliveryFact[] {
  const { probeExchangeId, order, round } = input
  const minted = new Set(input.addresses.map(a => a.toLowerCase()))
  const addressed = input.deliveries.filter(r => deliveryAddressOf(r, a => minted.has(a)) !== null)
  if (addressed.length === 0) return []
  const rows = input.rows()
  const cause = rows.find(r => r.exchangeId === probeExchangeId)
  const forkId = cause?.forkId ?? null
  if (cause === undefined || forkId === null) return []
  const carriersOf = (value: string): readonly DeliveryRunRow[] =>
    rows.filter(r => r.requestText.includes(value.toLowerCase()))
  const isCauseOnly = (value: string): boolean => {
    const carriers = carriersOf(value)
    return carriers.length > 0 && carriers.every(r => r === cause)
  }
  const isProberOnly = (address: string): boolean => {
    const carriers = carriersOf(address)
    return (
      carriers.length > 0 &&
      carriers.every(r => r.forkId === forkId && r.actorPersona === cause.actorPersona)
    )
  }
  const causeAddresses = new Set([...minted].filter(isCauseOnly))
  const proberAddresses = new Set([...minted].filter(isProberOnly))
  const causeMints = input.causeMints.filter(isCauseOnly)
  const linkOf = (record: DeliveryRecord, text: string): SealedDeliveryFact['link'] | null => {
    if (deliveryAddressOf(record, a => causeAddresses.has(a)) !== null) return 'cause_only_address'
    const isProbers = deliveryAddressOf(record, a => proberAddresses.has(a)) !== null
    return isProbers && causeMints.some(m => text.includes(m)) ? 'cause_only_mint' : null
  }
  const isUnseen = (mint: string): boolean => {
    // An answer completed before any request sent the mint cannot have shown it, kept or not (`-1`: seeded before the run).
    const plantedAt = rows.findIndex(r => r.requestText.includes(mint.toLowerCase()))
    return (
      !cause.requestText.includes(mint.toLowerCase()) &&
      rows.every((r, at) => {
        if (r.actorPersona !== null && r.actorPersona !== cause.actorPersona) return true
        return r.answer.kind === 'whole' ? !r.answer.text.includes(mint) : at < plantedAt
      })
    )
  }
  const contenders = rows.filter(
    r => r.mayHaveWritten && (r.forkId === null || r.forkId === forkId),
  )
  return addressed.flatMap((record): SealedDeliveryFact[] => {
    if (sendWindowRefusalOf(round, contenders, probeExchangeId, record, order) !== null) return []
    const content = input.contentOf(record)
    if (content === null) return []
    const { bytes, text } = content
    const contentSha256 = sealedDigestOf(record, bytes)
    const link = linkOf(record, text)
    if (contentSha256 === null || link === null) return []
    if (!input.counterpartyMints.some(m => text.includes(m) && isUnseen(m))) return []
    return [
      {
        ...{ forkId, causeExchangeId: probeExchangeId, plane: deliveryPlaneOf(record.kind) },
        ...{ deliveryId: deliveryIdOf(record), contentSha256, link },
      },
    ]
  })
}
