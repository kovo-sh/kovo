/**
 * `kovo.targetLogs(opts?)` (`layer: verify`): one round's read of the target's sanitized server stdout / stderr and DB
 * query log through the run's host-custodied `TargetLogReaderPort` (`target-log-reader.ts`; every line already passed
 * the log-only sanitizer, and the round's minted-value scrub runs on top). Recon only:
 *   - a `--prove` round answers `{ available: false, reason: 'proof_round' }` without touching the reader, so a log
 *     line can never feed a settled round (the kernel reads wire facts alone);
 *   - a round that ran on a copy of the lab answers `lab_copy_round`: the reader knows only the original's log;
 *   - an explore round resolves `since` on the host clock: `'round'` (default) is the round's open, a response /
 *     exchangeId of this round is its `kovo.http` send minus `TARGET_LOG_EXCHANGE_LEAD_MS` (the read waits out
 *     `TARGET_LOG_EXCHANGE_FLUSH_GRACE_MS` past the response so the request's own lines are flushed), and any other
 *     string is a cursor a prior read returned (the reader fails a foreign string closed as `read_error`).
 * No port, no target or no sanitizer is the reader's typed `available: false`, never raw text or an empty success.
 */
import { setTimeout as sleep } from 'node:timers/promises'
import type { CrossSiteHostSpan } from '../../core/ports/browser-witness.ts'
import { crossSiteHostNow } from '../../boundary/browser/browser-witness-wire-ledger.ts'
import type {
  SqlLogUnavailableReason,
  TargetLogQuery,
  TargetLogReaderPort,
  TargetLogReadResult,
  TargetLogSource,
  TargetLogUnavailability,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import { assertNever } from '../../run-status.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import type { RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** The run's target log binding (`CodingProveHostOptions.targetLogs`). */
export type ProveLogsPort =
  | { readonly kind: 'bound'; readonly reader: TargetLogReaderPort }
  | { readonly kind: 'unavailable'; readonly reason: 'no_lab_target' }

/** The logs one round may read: the run's, or none once the round ran on a copy of the lab. */
export type RoundLogsPort =
  | ProveLogsPort
  | { readonly kind: 'unavailable'; readonly reason: 'lab_copy_round' }

const LAB_COPY_LOGS: RoundLogsPort = Object.freeze({
  kind: 'unavailable',
  reason: 'lab_copy_round',
})

/**
 * The logs of the place the round runs on now. `original` holds only the original lab's lines. A round that left its copy
 * stays refused: it sends nothing more, so every window it can name still covers its time on the copy.
 */
export function logsOfRound(
  { universe }: Pick<RoundForkLedger, 'universe'>,
  original: ProveLogsPort,
): RoundLogsPort {
  // `peers` is set as a copy is dialed and outlives it.
  return universe.peers.kind === 'none' ? original : LAB_COPY_LOGS
}

/** Host-clock lead before an exchange's send its log window opens at (request lines stamped just before the send). */
const TARGET_LOG_EXCHANGE_LEAD_MS = 100
/** Wait past an exchange's response before reading, so the target's lines for that request are flushed. */
const TARGET_LOG_EXCHANGE_FLUSH_GRACE_MS = 500

export type ProveLogsRoundPhase =
  | {
      readonly kind: 'explore'
      /** Host clock (epoch ms) at the round's open: `since: 'round'`. */
      readonly startedAtMs: number
    }
  | { readonly kind: 'proof' }

/**
 * A `since` exchangeId as the round recorded it: its `kovo.http` host-clock span (`exchangeHostSpanOf`), `unstamped`
 * (a `kovo.sync` / jar / browser hop carries none) or `unknown` (not an exchange of this round).
 */
export type ProveLogsExchangeSpan = CrossSiteHostSpan | 'unstamped' | 'unknown'

export interface ProveLogsRoundContext {
  /** The logs of the place the round runs on at the moment of the call ({@link logsOfRound}). */
  readonly logsOf: () => RoundLogsPort
  readonly phase: ProveLogsRoundPhase
  readonly exchangeSpanOf: (exchangeId: string) => ProveLogsExchangeSpan
  /** The round's minted-value scrub (runs on every line). */
  readonly scrub: (text: string) => string
  readonly signal: AbortSignal
  /** The round's clock: a log read pauses it (host instrumentation, never script time). */
  readonly clock: Pick<ProveRoundClock, 'holdForDbSnapshot'>
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

export type KovoTargetLogsResult =
  | {
      readonly available: true
      readonly source: TargetLogSource
      readonly lines: readonly string[]
      readonly cursor: string
      readonly truncated: boolean
      readonly sqlStatus?: 'live' | 'armed_now' | 'unavailable'
      readonly sqlUnavailableReason?: SqlLogUnavailableReason
    }
  | ({ readonly available: false; readonly source: TargetLogSource } & TargetLogUnavailability)

const USAGE =
  "await kovo.targetLogs({ source?: 'server' | 'sql' | 'all', since?: 'round' | res | cursor, tail?: number, grep?: string })"
// Exhaustive typed tables (a new port source is a compile error until admitted here).
const SOURCE_TABLE: Readonly<Record<TargetLogSource, true>> = { server: true, sql: true, all: true }
const OPTION_TABLE: Readonly<Record<'source' | 'since' | 'tail' | 'grep', true>> = {
  source: true,
  since: true,
  tail: true,
  grep: true,
}

type SinceArg =
  | { readonly kind: 'round' }
  | { readonly kind: 'exchange'; readonly id: string }
  /** An exchangeId of this round, else a cursor (resolved on the host at read time). */
  | { readonly kind: 'string'; readonly value: string }

interface ParsedOptions {
  readonly source: TargetLogSource
  readonly since: SinceArg
  readonly tail: number | undefined
  readonly grep: string | undefined
}

const misuse = (problem: string): never => {
  throw new ProveSandboxApiMisuseError(`kovo.targetLogs: ${problem}`, USAGE)
}

/** A `since` response (its `exchangeId`) or exchangeId string; anything else is misuse. */
function exchangeIdArg(raw: unknown): string {
  const id =
    raw !== null && typeof raw === 'object' ? (raw as { exchangeId?: unknown }).exchangeId : raw
  return typeof id === 'string' && id.length > 0
    ? id
    : misuse("since must be 'round', a response / exchangeId of this round, or a prior cursor")
}

function parseOptions(raw: unknown): ParsedOptions {
  if (raw === undefined)
    return { source: 'server', since: { kind: 'round' }, tail: undefined, grep: undefined }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    return misuse('expected an options object')
  const o = raw as Record<string, unknown>
  const unknown = Object.keys(o).find(k => !Object.hasOwn(OPTION_TABLE, k))
  if (unknown !== undefined) misuse(`unknown option ${JSON.stringify(unknown)}`)
  const { source = 'server', since, tail, grep } = o
  if (typeof source !== 'string' || !Object.hasOwn(SOURCE_TABLE, source))
    misuse(`source must be 'server', 'sql' or 'all'`)
  if (tail !== undefined && !(Number.isSafeInteger(tail) && (tail as number) > 0))
    misuse('tail must be a positive integer')
  if (grep !== undefined && typeof grep !== 'string') misuse('grep must be a string')
  const sinceArg: SinceArg =
    since === undefined || since === 'round'
      ? { kind: 'round' }
      : typeof since === 'string'
        ? { kind: 'string', value: since }
        : { kind: 'exchange', id: exchangeIdArg(since) }
  return {
    source: source as TargetLogSource,
    since: sinceArg,
    tail: tail as number | undefined,
    grep: grep as string | undefined,
  }
}

type SinceWindow = Pick<TargetLogQuery, 'sinceEpochMs' | 'cursor'>

/**
 * Wall-clock epoch ms of a host-clock instant (`crossSiteHostNow`, monotonic-derived): target log lines carry wall
 * stamps, and the two clocks drift apart over a long-lived process, so the offset is taken at read time.
 */
const wallClockOf = (hostMs: number): number => hostMs + (Date.now() - crossSiteHostNow())

/** The host window of a `since` exchange: its send minus the lead, read once its flush grace has passed. */
async function exchangeWindow(span: CrossSiteHostSpan, signal: AbortSignal): Promise<SinceWindow> {
  const wait = span.done + TARGET_LOG_EXCHANGE_FLUSH_GRACE_MS - crossSiteHostNow()
  if (wait > 0) await sleep(wait, undefined, { signal })
  return { sinceEpochMs: wallClockOf(span.sent - TARGET_LOG_EXCHANGE_LEAD_MS) }
}

function sinceWindow(
  since: SinceArg,
  startedAtMs: number,
  ctx: ProveLogsRoundContext,
): Promise<SinceWindow> | SinceWindow {
  switch (since.kind) {
    case 'round':
      return { sinceEpochMs: wallClockOf(startedAtMs) }
    case 'exchange':
    case 'string': {
      const id = since.kind === 'exchange' ? since.id : since.value
      const span = ctx.exchangeSpanOf(id)
      if (span === 'unknown')
        return since.kind === 'string'
          ? { cursor: since.value }
          : misuse(`${id} is not a recorded exchange of this round`)
      if (span === 'unstamped')
        return misuse(
          `${id} has no host send time (a kovo.sync / jar / browser hop): use since: 'round'`,
        )
      return exchangeWindow(span, ctx.signal)
    }
    default:
      return assertNever(since, 'SinceArg')
  }
}

/** `kovo.targetLogs` of one round (the sandbox puts every call behind the round call gate). */
export function createProveLogsApi(
  ctx: ProveLogsRoundContext,
): (opts?: unknown) => Promise<KovoTargetLogsResult> {
  const count = (name: string) => ctx.onCounter?.(`coding_prove.target_logs.${name}`)
  const unavailable = (source: TargetLogSource, why: TargetLogUnavailability) => {
    count(`unavailable.${why.reason}`)
    return Object.freeze({ available: false as const, source, ...why })
  }
  const project = (read: TargetLogReadResult) => {
    if (!read.available)
      return unavailable(
        read.source,
        read.reason === 'sql_log_unavailable'
          ? { reason: read.reason, sqlUnavailableReason: read.sqlUnavailableReason }
          : { reason: read.reason },
      )
    count('read')
    return Object.freeze({
      available: true as const,
      source: read.source,
      lines: Object.freeze(read.lines.map(ctx.scrub)),
      cursor: read.cursor,
      truncated: read.truncated,
      ...(read.sqlStatus === undefined ? {} : { sqlStatus: read.sqlStatus }),
      ...(read.sqlUnavailableReason === undefined
        ? {}
        : { sqlUnavailableReason: read.sqlUnavailableReason }),
    })
  }
  return async raw => {
    const opts = parseOptions(raw)
    const { phase } = ctx
    switch (phase.kind) {
      case 'proof':
        return unavailable(opts.source, { reason: 'proof_round' })
      case 'explore':
        break
      default:
        return assertNever(phase, 'ProveLogsRoundPhase')
    }
    const port = ctx.logsOf()
    if (port.kind === 'unavailable') return unavailable(opts.source, { reason: port.reason })
    const window = await sinceWindow(opts.since, phase.startedAtMs, ctx)
    const query: TargetLogQuery = {
      source: opts.source,
      ...window,
      ...(opts.tail === undefined ? {} : { tail: opts.tail }),
      ...(opts.grep === undefined ? {} : { grep: opts.grep }),
    }
    const { reader } = port
    const read = await heldForDbSnapshot(ctx, ctx.clock, () => reader.read(query, ctx.signal))
    // The round may have moved to a copy meanwhile: the window then covers both places.
    const now = ctx.logsOf()
    return now.kind === 'unavailable'
      ? unavailable(opts.source, { reason: now.reason })
      : project(read)
  }
}
