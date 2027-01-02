/**
 * P2-2B-Pre-1: the host producer of the id-addressed `blind_exec` causal request (`layer: verify`). The host assembles
 * a `BlindExecCausalRequest` from its own custody only, and `kernel.evaluateCausalProof` (`family: 'blind_exec'`)
 * settles it through the `blind_exec` projector (`projector/builders/blind-exec-sentinel.ts`):
 *  - the round's complete recorded fact ledger (`roundFactExchanges`, the prove host's attested rows), every arm cited
 *    by host exchange id, its `sentOrder` / `doneOrder` re-stamped onto the fact log's host-ms window (`hostMsLedger`):
 *    the same clock as every drop listing, so the kernel binds each leaf span to its sealed arm;
 *  - the probe / literal-control carriers' host spans and recorded request planes (path, header values, raw body);
 *  - the host challenge: the operand fragments the probe carried and the product only evaluating them yields
 *    (`BLIND_EXEC_PRODUCT_ENTROPY_BITS`), plus the host's 128-bit inert control literal;
 *  - every attested drop-tree listing of the planted sentinel as `fs_sentinel_drop` observations at the listing's host
 *    `atMs` (whole retained bytes, or `truncated` for an entry whose bytes were withheld: fails closed);
 *  - the attested mount (`writable` only for a planted sentinel on a writable port).
 * Mountless (`buildBlindExecObserverRequest`, Seam Edge `E7`): the same arms and challenge over the lab eBPF
 * `host_exec_observer` channel instead of a drop tree: the exec records of the journal's `host_exec_observer`
 * envelope inside the host watch (opened at mint, closed right after the ringbuf-drain fence), the watched digests, and
 * both arms' send / completion stamps on the shared host order clock (`clockSpanOf.sensor_ns`).
 * Actor tier (FP-13): every round states the declared tier of the persona that sent it; a privileged one carries the
 * lower tier's replay, judged over the same channel (`kernelBoundaryOf`).
 * Every producer miss is a named `unarmed` reason; only the kernel settles a verdict.
 */
import type { HostOrderStamp, SensorFactEnvelope } from '../../core/ports/kernel-host-ports.ts'
import type { HostExchangeTiming } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'
import type {
  BlindExecActorBoundary,
  BlindExecChallenge,
  BlindExecChannel,
  BlindExecObservation,
  HostExecSensor,
  RecordedPlanes,
  SensorClockSpan,
  SentinelDropMount,
} from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BlindExecCausalRequest } from '../../kernel/index.ts'
import { type CausalArming, clockSpanOf, unarmed } from './causal/producer-kit.ts'
import { BLIND_EXEC_LITERAL_ENTROPY_BITS } from './prove-blind-exec-mints.ts'
import type { FsDropListing } from './prove-host-mints-nonauthz.ts'

declare const hostWallMsBrand: unique symbol
/** An instant on the fact log's host wall clock (ms epoch): the axis of drop listings, never a `HostOrderTick`. */
export type HostWallMs = number & { readonly [hostWallMsBrand]: true }

/** One axis for a ledger row's four stamps: the host wall window, or none (`null`: the exchange has no window). */
interface HostMsStamps {
  readonly sentOrder: HostWallMs | null
  readonly doneOrder: HostWallMs | null
  readonly startedAtMs: HostWallMs | null
  readonly endedAtMs: HostWallMs | null
}

/** A kernel ledger row on the host-ms axis: only {@link hostMsLedger} makes one, so a tick-stamped row never passes. */
export type HostMsLedgerRow<R extends RawFactExchangeInput = RawFactExchangeInput> = Omit<
  R,
  keyof HostMsStamps
> &
  HostMsStamps

/** One host-minted operand pair as its probe carried it (`exchangeId`: the sole exchange carrying its handle). */
export interface BlindExecCausalPair {
  readonly operands: readonly string[]
  readonly evaluated: string
  readonly entropyBits: number
  readonly exchangeId: string
}

/** What the host holds of a declared lower tier's replay: its own pair, or why there is none. */
export type BlindExecHostLowerReplay =
  | {
      readonly kind: 'observed'
      readonly privilege: 'low' | 'anon'
      readonly pair: BlindExecCausalPair
    }
  | { readonly kind: 'replay_failed' }
  | { readonly kind: 'not_replayed' }

/** The declared tier of the persona that sent the round's arms (host form of the kernel's `BlindExecActorBoundary`). */
export type BlindExecHostActor =
  | Exclude<BlindExecActorBoundary, { readonly actor: 'privileged' }>
  | { readonly actor: 'privileged'; readonly lowerReplay: BlindExecHostLowerReplay }

/** Everything the host recorded for one blind-exec pair (every field host-recorded or host-minted). */
export interface BlindExecCausalHostRound {
  /** Every recorded exchange of the round as a kernel ledger row on host-ms stamps (`hostMsLedger`), in round order. */
  readonly ledger: readonly HostMsLedgerRow[]
  readonly mount: SentinelDropMount
  /** The host inert control literal and the sole exchange that carried its handle. */
  readonly literal: { readonly value: string; readonly exchangeId: string }
  readonly pair: BlindExecCausalPair
  /** Every attested drop-tree listing of the round's sentinel, in host seq order (the last one closes the watch). */
  readonly listings: readonly FsDropListing[]
  readonly actorBoundary: BlindExecHostActor
}

export type BlindExecCausalUnarmedReason =
  | 'probe_unrecorded'
  | 'control_unrecorded'
  | 'arm_untimed'
  | 'watch_unlisted'
  /** An arm without both send / completion stamps on the shared host order clock (no sensor bracket). */
  | 'arm_unclocked'

/** The arming of one pair: a named producer miss, or the kernel request. */
export type BlindExecCausalArming = CausalArming<
  BlindExecCausalUnarmedReason,
  BlindExecCausalRequest
>

/**
 * The round's ledger rows re-stamped onto each exchange's host-ms window (`startedAtMs` / `endedAtMs`, reused as its
 * `sentOrder` / `doneOrder`): an exchange without a host window stays unstamped (it binds no span, so a cited arm
 * fails closed as `arm_untimed`).
 */
export function hostMsLedger<R extends RawFactExchangeInput>(
  rows: readonly R[],
  timingOf: (exchangeId: string) => HostExchangeTiming | undefined,
): HostMsLedgerRow<R>[] {
  return rows.map(r => {
    const t = timingOf(r.exchangeId)
    return { ...r, ...(t?.kind === 'windowed' ? hostMsStampsOf(t) : NO_HOST_WINDOW) }
  })
}

const NO_HOST_WINDOW: HostMsStamps = {
  sentOrder: null,
  doneOrder: null,
  startedAtMs: null,
  endedAtMs: null,
}

function hostMsStampsOf(t: Extract<HostExchangeTiming, { kind: 'windowed' }>): HostMsStamps {
  const [sent, done] = [t.startedAtMs as HostWallMs, t.endedAtMs as HostWallMs]
  return { sentOrder: sent, doneOrder: done, startedAtMs: sent, endedAtMs: done }
}

/** Every recorded request plane of the row, exactly the set the kernel seals (path, header values, raw body). */
const planesOf = (r: RawFactExchangeInput): RecordedPlanes => ({
  kind: 'whole',
  planes: [
    r.pathAndQuery ?? '',
    ...Object.values(r.requestHeaders ?? {}),
    ...(typeof r.requestBody === 'string' ? [r.requestBody] : []),
  ],
})

/**
 * Every listing entry as a channel observation at its listing's host instant: whole retained text, `truncated` for
 * withheld bytes (the kernel fails closed on it), none for a directory (its children are listed themselves). A drop
 * entry is written by the target, never by the host, so its peer is `external`.
 */
const observationsOf = (listings: readonly FsDropListing[]): BlindExecObservation[] =>
  listings.flatMap(l =>
    l.entries.flatMap((e): BlindExecObservation[] => {
      switch (e.content.kind) {
        case 'whole':
          return [{ kind: 'whole', value: e.content.text, peer: 'external', atMs: l.atMs }]
        case 'withheld':
          return [{ kind: 'truncated', atMs: l.atMs }]
        case 'directory':
          return []
        default:
          return assertNever(e.content, 'drop entry content')
      }
    }),
  )

/**
 * Why the kernel saw `truncated` drop entries, per reason: one entry's path and how many more there are (`''`: every
 * entry's bytes were retained). The kernel's observation carries no reason, so the host's rejection states it.
 */
export function withheldDropNote(listings: readonly FsDropListing[]): string {
  const names = new Map<string, Set<string>>()
  for (const { name, content } of listings.flatMap(l => l.entries)) {
    if (content.kind !== 'withheld') continue
    const held = names.get(content.reason) ?? new Set()
    names.set(content.reason, held.add(name))
  }
  const notes = [...names].map(([reason, held]) => {
    const [first] = held
    return `${reason}: ${JSON.stringify(first)}${held.size > 1 ? ` and ${held.size - 1} more` : ''}`
  })
  return notes.length === 0
    ? ''
    : `; drop entries the host could not read whole: ${notes.join(', ')}`
}

/** What the open host watch still needs for one pair. */
export type WatchDue =
  /** No listing holds the evaluated product yet: an async worker may still write it. */
  | { readonly kind: 'product_pending' }
  /**
   * The host instant the watch must reach for the kernel's control window to cover the pair: strictly past
   * `2 * firstHit - probeSent`, one probe latency past the first listing holding the product.
   */
  | { readonly kind: 'due_at'; readonly dueMs: number }
  /** The probe is unrecorded or has no host window: nothing to wait for, the kernel judges the round as recorded. */
  | { readonly kind: 'untimed' }

/** Reads what the watch still needs for `pair` from the listings taken so far (pure). */
export function blindExecWatchDue(
  ledger: readonly HostMsLedgerRow[],
  pair: BlindExecCausalPair,
  listings: readonly FsDropListing[],
): WatchDue {
  const probe = ledger.find(r => r.exchangeId === pair.exchangeId)
  const span = probe === undefined ? null : clockSpanOf.host_ms(probe)
  if (span === null) return { kind: 'untimed' }
  const needle = pair.evaluated.toLowerCase()
  const hit = listings.find(l =>
    l.entries.some(
      e => e.content.kind === 'whole' && e.content.text.toLowerCase().includes(needle),
    ),
  )
  return hit === undefined
    ? { kind: 'product_pending' }
    : { kind: 'due_at', dueMs: 2 * hit.atMs - span.startedAtMs + 1 }
}

const challengeOf = (pair: BlindExecCausalPair): BlindExecChallenge => ({
  kind: 'host_minted',
  fragments: [...pair.operands],
  evaluated: pair.evaluated,
  entropyBits: pair.entropyBits,
})

/**
 * The kernel's actor boundary: a lower tier's replay becomes its own arm over `channelOf` (the round's channel read for
 * that exchange). A replay the host cannot place on the round's clocks is a failed one.
 */
function kernelBoundaryOf(
  actor: BlindExecHostActor,
  ledger: readonly HostMsLedgerRow[],
  channelOf: (exchangeId: string) => BlindExecChannel | null,
): BlindExecActorBoundary {
  if (actor.actor !== 'privileged') return actor
  const { lowerReplay } = actor
  if (lowerReplay.kind !== 'observed') return { actor: 'privileged', lowerReplay }
  const { privilege, pair } = lowerReplay
  const row = ledger.find(r => r.exchangeId === pair.exchangeId)
  const exchange = row === undefined ? null : clockSpanOf.host_ms(row)
  const channel = channelOf(pair.exchangeId)
  if (row === undefined || exchange === null || channel === null)
    return { actor: 'privileged', lowerReplay: { kind: 'replay_failed' } }
  const probe = { exchange, request: planesOf(row) }
  return {
    actor: 'privileged',
    lowerReplay: { kind: 'observed', privilege, channel, challenge: challengeOf(pair), probe },
  }
}

/** Builds one pair's `blind_exec` causal request from host custody alone (pure). */
export function buildBlindExecCausalRequest(
  round: BlindExecCausalHostRound,
): BlindExecCausalArming {
  const byId = new Map(round.ledger.map(r => [r.exchangeId, r]))
  const probe = byId.get(round.pair.exchangeId)
  if (probe === undefined) return unarmed('probe_unrecorded')
  const control = byId.get(round.literal.exchangeId)
  if (control === undefined) return unarmed('control_unrecorded')
  const [probeSpan, controlSpan] = [clockSpanOf.host_ms(probe), clockSpanOf.host_ms(control)]
  if (probeSpan === null || controlSpan === null) return unarmed('arm_untimed')
  if (round.listings.length === 0 || !round.listings.every(l => Number.isSafeInteger(l.atMs)))
    return unarmed('watch_unlisted')
  const channel: BlindExecChannel = { kind: 'fs_sentinel_drop', mount: round.mount }
  const request: BlindExecCausalRequest = {
    family: 'blind_exec',
    ledger: round.ledger,
    premises: [],
    probe: probe.exchangeId,
    literalControl: control.exchangeId,
    exec: {
      channel,
      challenge: challengeOf(round.pair),
      probe: { exchange: probeSpan, request: planesOf(probe) },
      control: {
        kind: 'observed',
        literal: {
          kind: 'host_minted',
          value: round.literal.value,
          entropyBits: BLIND_EXEC_LITERAL_ENTROPY_BITS,
        },
        exchange: controlSpan,
        request: planesOf(control),
      },
      observations: observationsOf(round.listings),
      // The watch closes at the latest listing (the host's own closing listing at settlement).
      observedUntilMs: Math.max(...round.listings.map(l => l.atMs)),
      actorBoundary: kernelBoundaryOf(round.actorBoundary, round.ledger, () => channel),
    },
  }
  return { kind: 'armed', request }
}

/** The closed exec-observer watch as the host holds it: fenced and stamped, or why no sensor attests the round. */
export type BlindExecObserverWatchClose =
  | {
      readonly kind: 'fenced'
      readonly envelope: SensorFactEnvelope
      readonly watchedDigests: readonly string[]
      readonly from: HostOrderStamp
      /** Stamped after the ringbuf-drain fence resolved `drained`. */
      readonly until: HostOrderStamp
    }
  | {
      readonly kind: 'unattested'
      readonly sensor: Extract<HostExecSensor, { kind: 'unavailable' }>
    }

/** One mountless pair's host custody: the arms, the challenge, both arms' host-order spans and the closed watch. */
export interface BlindExecObserverHostRound {
  readonly ledger: readonly HostMsLedgerRow[]
  readonly literal: { readonly value: string; readonly exchangeId: string }
  readonly pair: BlindExecCausalPair
  /** The host-order-clock span of an exchange id (`null`: unstamped or straddling epochs). */
  readonly nsSpanOf: (exchangeId: string) => SensorClockSpan | null
  readonly watch: BlindExecObserverWatchClose
  readonly actorBoundary: BlindExecHostActor
}

/** Canonical decimal ns reading as a bigint (`null`: not canonical, kept so the kernel fails it closed). */
function nsOf(raw: string): bigint | null {
  if (raw.length === 0 || (raw.length > 1 && raw[0] === '0')) return null
  for (const c of raw) if (c < '0' || c > '9') return null
  return BigInt(raw)
}

/**
 * The envelope's records inside `[from, until]`: the journal is run-wide, while the kernel's watch must hold every
 * record it judges. Out-of-watch records cannot carry this mint's digests before `from` (watched at mint, just
 * before), and the fence makes `until` cover every exec committed before it. A malformed reading stays (fails closed).
 * `status` is the host's watch-scoped capture status (`envelopeSince(kind, from)`): truncated by any loss in the watch.
 */
function withinWatch(
  env: SensorFactEnvelope,
  from: HostOrderStamp,
  until: HostOrderStamp,
): SensorFactEnvelope {
  const [lo, hi] = [nsOf(from.monotonicNs), nsOf(until.monotonicNs)]
  if (lo === null || hi === null) return env
  const records = env.records.filter(r => {
    const at = nsOf(r.monotonicNs)
    return at === null || r.orderEpochId !== from.orderEpochId || (at >= lo && at <= hi)
  })
  return { orderEpochId: env.orderEpochId, status: env.status, records }
}

/** Builds one mountless pair's `blind_exec` request over the `host_exec_observer` channel (pure). */
export function buildBlindExecObserverRequest(
  round: BlindExecObserverHostRound,
): BlindExecCausalArming {
  const byId = new Map(round.ledger.map(r => [r.exchangeId, r]))
  const probe = byId.get(round.pair.exchangeId)
  if (probe === undefined) return unarmed('probe_unrecorded')
  const control = byId.get(round.literal.exchangeId)
  if (control === undefined) return unarmed('control_unrecorded')
  const [probeSpan, controlSpan] = [clockSpanOf.host_ms(probe), clockSpanOf.host_ms(control)]
  if (probeSpan === null || controlSpan === null) return unarmed('arm_untimed')
  const w = round.watch
  let sensor: HostExecSensor
  if (w.kind === 'unattested') sensor = w.sensor
  else {
    const [probeNs, controlNs] = [
      round.nsSpanOf(probe.exchangeId),
      round.nsSpanOf(control.exchangeId),
    ]
    if (probeNs === null || controlNs === null) return unarmed('arm_unclocked')
    sensor = {
      kind: 'attested',
      envelope: withinWatch(w.envelope, w.from, w.until),
      watchedDigests: w.watchedDigests,
      watch: {
        orderEpochId: w.from.orderEpochId,
        fromNs: w.from.monotonicNs,
        untilNs: w.until.monotonicNs,
      },
      probe: probeNs,
      control: controlNs,
    }
  }
  const request: BlindExecCausalRequest = {
    family: 'blind_exec',
    ledger: round.ledger,
    premises: [],
    probe: probe.exchangeId,
    literalControl: control.exchangeId,
    exec: {
      channel: { kind: 'host_exec_observer', sensor },
      challenge: challengeOf(round.pair),
      probe: { exchange: probeSpan, request: planesOf(probe) },
      control: {
        kind: 'observed',
        literal: {
          kind: 'host_minted',
          value: round.literal.value,
          entropyBits: BLIND_EXEC_LITERAL_ENTROPY_BITS,
        },
        exchange: controlSpan,
        request: planesOf(control),
      },
      // The exec channel carries no drop observations; its watch is the sensor's.
      observations: [],
      observedUntilMs: Math.max(probeSpan.endedAtMs, controlSpan.endedAtMs),
      actorBoundary: kernelBoundaryOf(round.actorBoundary, round.ledger, id => {
        const lower = round.nsSpanOf(id)
        return sensor.kind === 'attested' && lower !== null
          ? { kind: 'host_exec_observer', sensor: { ...sensor, probe: lower } }
          : null
      }),
    },
  }
  return { kind: 'armed', request }
}
