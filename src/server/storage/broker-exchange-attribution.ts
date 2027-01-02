/**
 * C47 multi-worker wire attribution for `broker_exchanges` (W0-S6).
 *
 * Every persisted exchange row carries a store-global monotonic `wireSeq` (allocated at the single storage
 * chokepoint, `FindingsRepository.recordExchange`, so concurrent workers interleave on one total order), plus the
 * attested worker / auth-generation / probe-lease attribution of the hop that produced it. Attribution fields are
 * NULL whenever the recording hop did not attest them (legacy rows, replay transcripts), never guessed. `forkId` names
 * the state universe the hop ran against (`core/ids/exchange-universe.ts`): a lab fork's id, or the live target's.
 * `exchangeKind` marks a request the host sent for its own use (`core/ids/host-exchange-kind.ts`).
 *
 * The same column set drives the drizzle table (`schema.ts`) and the idempotent `ALTER TABLE` repair applied on
 * every store open (`store-facade-startup.ts`), so fresh and pre-C47 databases converge on one shape.
 */
import type { DatabaseSync } from 'node:sqlite'
import { integer, text } from 'drizzle-orm/sqlite-core'
import type { BrokerAssignmentId } from '../core/ids/broker-assignment.ts'
import { HOST_EXCHANGE_KINDS, type HostExchangeKind } from '../core/ids/host-exchange-kind.ts'

/** Probe-isolation lease the hop held: `shared` (read-parallel) or `exclusive` (origin-mutating, serialized). */
const EXCHANGE_LEASE_MODES = ['shared', 'exclusive'] as const
type ExchangeLeaseMode = (typeof EXCHANGE_LEASE_MODES)[number]

/** Attested attribution of one wire hop; omitted fields persist as NULL. */
export interface BrokerExchangeAttribution {
  /** What the hop was sent under, never the name of an agent: `senderOf` reads the sender back. */
  readonly workerId?: BrokerAssignmentId
  readonly authGeneration?: number
  readonly leaseMode?: ExchangeLeaseMode
  readonly lockWaitMs?: number
  readonly originMutationEpoch?: number
  readonly forkId?: string
  readonly exchangeKind?: HostExchangeKind
}

/** Drizzle columns spread into `brokerExchanges` (all nullable: legacy rows predate attribution). */
export function brokerExchangeAttributionColumns() {
  return {
    wireSeq: integer('wire_seq'),
    workerId: text('worker_id'),
    authGeneration: integer('auth_generation'),
    leaseMode: text('lease_mode').$type<ExchangeLeaseMode>(),
    lockWaitMs: integer('lock_wait_ms'),
    originMutationEpoch: integer('origin_mutation_epoch'),
    forkId: text('fork_id'),
    exchangeKind: text('exchange_kind').$type<HostExchangeKind>(),
  }
}

/** SQLite column DDL for the idempotent startup repair (mirrors `brokerExchangeAttributionColumns`). */
export const BROKER_EXCHANGE_ATTRIBUTION_DDL: readonly (readonly [
  column: string,
  definition: string,
])[] = [
  ['wire_seq', 'INTEGER'],
  ['worker_id', 'TEXT'],
  ['auth_generation', 'INTEGER'],
  ['lease_mode', 'TEXT'],
  ['lock_wait_ms', 'INTEGER'],
  ['origin_mutation_epoch', 'INTEGER'],
  ['fork_id', 'TEXT'],
  ['exchange_kind', 'TEXT'],
]

interface BrokerExchangeAttributionRow {
  workerId: string | null
  authGeneration: number | null
  leaseMode: ExchangeLeaseMode | null
  lockWaitMs: number | null
  originMutationEpoch: number | null
  forkId: string | null
  exchangeKind: HostExchangeKind | null
}

function attestedCount(field: string, value: number | undefined): number | null {
  if (value === undefined) return null
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`broker exchange attribution: ${field} must be a non-negative safe integer`)
  }
  return value
}

/** Validate attested attribution into row columns; malformed attestations fail closed instead of persisting junk. */
export function brokerExchangeAttributionRow(
  input: BrokerExchangeAttribution | undefined,
): BrokerExchangeAttributionRow {
  const workerId = input?.workerId?.trim() || null
  const leaseMode = input?.leaseMode ?? null
  if (leaseMode !== null && !EXCHANGE_LEASE_MODES.includes(leaseMode)) {
    throw new TypeError(`broker exchange attribution: unknown leaseMode '${String(leaseMode)}'`)
  }
  const exchangeKind = input?.exchangeKind ?? null
  if (exchangeKind !== null && !HOST_EXCHANGE_KINDS.includes(exchangeKind)) {
    throw new TypeError(
      `broker exchange attribution: unknown exchangeKind '${String(exchangeKind)}'`,
    )
  }
  return {
    workerId,
    authGeneration: attestedCount('authGeneration', input?.authGeneration),
    leaseMode,
    lockWaitMs: attestedCount('lockWaitMs', input?.lockWaitMs),
    originMutationEpoch: attestedCount('originMutationEpoch', input?.originMutationEpoch),
    forkId: input?.forkId?.trim() || null,
    exchangeKind,
  }
}

/** High-water mark per open SQLite connection (tenant facades share the connection, so they share the sequence). */
const wireSeqHighWater = new WeakMap<DatabaseSync, { last: number }>()

/**
 * Allocate the next store-global `wireSeq`. Seeded once per connection from the persisted maximum: every row this
 * connection enqueues afterwards draws from the same in-memory counter, so pending (unflushed) writes never collide.
 */
export function nextExchangeWireSeq(client: DatabaseSync): number {
  let mark = wireSeqHighWater.get(client)
  if (!mark) {
    const seeded = client
      .prepare('SELECT COALESCE(MAX(wire_seq), 0) AS last FROM broker_exchanges')
      .get() as { last: number | bigint } | undefined
    mark = { last: Number(seeded?.last ?? 0) }
    wireSeqHighWater.set(client, mark)
  }
  mark.last += 1
  return mark.last
}
