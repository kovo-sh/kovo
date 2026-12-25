/**
 * `kovo.targetLogs(opts?)` (`layer: verify`): one round's read of the target's sanitized server stdout / stderr and DB
 * query log through the run's host-custodied `TargetLogReaderPort` (`target-log-reader.ts`; every line already passed
 * the log-only sanitizer, and the round's minted-value scrub runs on top). Recon only:
 *   - a `--prove` round answers `{ available: false, reason: 'proof_round' }` without touching the reader, so a log
 *     line can never feed a settled round (the kernel reads wire facts alone);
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
  TargetLogQuery,
  TargetLogReaderPort,
  TargetLogReadResult,
  TargetLogSource,
  TargetLogUnavailableReason,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import { assertNever } from '../../run-status.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** The run's target log binding (`CodingProveHostOptions.targetLogs`). */
export type ProveLogsPort =
  | { readonly kind: 'bound'; readonly reader: TargetLogReaderPort }
  | { readonly kind: 'unavailable'; readonly reason: TargetLogUnavailableReason }

declare module '../../core/ports/kovo-scan-runtime-proof.ts' {
  interface ExploreScriptOutcome {
    /** The round's `kovo.targetLogs` was bound (absent: unavailable); the opaque 5xx / 422 explore hint reads it. */
    readonly targetLogs?: 'bound'
  }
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
  readonly port: ProveLogsPort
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
      readonly sqlUnavailableReason?: string
    }
  | {
      readonly available: false
      readonly source: TargetLogSource
      readonly reason: TargetLogUnavailableReason
    }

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
  const unavailable = (source: TargetLogSource, reason: TargetLogUnavailableReason) => {
    count(`unavailable.${reason}`)
    return Object.freeze({ available: false as const, source, reason })
  }
  const project = (read: TargetLogReadResult) => {
    if (!read.available) return unavailable(read.source, read.reason)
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
    const { phase, port } = ctx
    switch (phase.kind) {
      case 'proof':
        return unavailable(opts.source, 'proof_round')
      case 'explore':
        break
      default:
        return assertNever(phase, 'ProveLogsRoundPhase')
    }
    switch (port.kind) {
      case 'unavailable':
        return unavailable(opts.source, port.reason)
      case 'bound':
        break
      default:
        return assertNever(port, 'ProveLogsPort')
    }
    const window = await sinceWindow(opts.since, phase.startedAtMs, ctx)
    const query: TargetLogQuery = {
      source: opts.source,
      ...window,
      ...(opts.tail === undefined ? {} : { tail: opts.tail }),
      ...(opts.grep === undefined ? {} : { grep: opts.grep }),
    }
    const { reader } = port
    return project(
      await heldForDbSnapshot(ctx, ctx.clock, () => reader.read(query, ctx.signal)),
    )
  }
}
