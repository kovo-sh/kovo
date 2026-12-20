/**
 * `kovo.targetLogs(opts?)` (`layer: verify`): one round's read of the target's sanitized server stdout / stderr and DB
 * query log through the run's host-custodied `TargetLogReaderPort` (`target-log-reader.ts`; every line already passed
 * the log-only sanitizer, and the round's minted-value scrub runs on top). Recon only:
 *   - a `--prove` round answers `{ available: false, reason: 'proof_round' }` without touching the reader, so a log
 *     line can never feed a settled round (the kernel reads wire facts alone);
 *   - an explore round resolves `since` on the host clock: `'round'` (default) is the round's open, a response /
 *     exchangeId of this round is its `kovo.http` send minus `TARGET_LOG_EXCHANGE_LEAD_MS` (the read waits out
 *     `TARGET_LOG_EXCHANGE_FLUSH_GRACE_MS` past the response so the request's own lines are flushed), and any other
 *     string is a cursor a prior read returned (the reader fails a foreign string closed as `read_error`);
 *   - a read whose inline window dropped lines spills every sanitized line to `/kovo-scratch/logs/<runTag>-<k>.log`
 *     when the round has a scratch dir.
 * No port, no target or no sanitizer is the reader's typed `available: false`, never raw text or an empty success.
 */
import { join, posix } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { crossSiteHostNow } from '../../boundary/browser/cross-site-wire-recorder.ts'
import type {
  TargetLogQuery,
  TargetLogReaderPort,
  TargetLogReadResult,
  TargetLogSource,
  TargetLogUnavailableReason,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { assertNever } from '../../run-status.ts'
import { exchangeHostSpanOf } from './prove-cross-site-settlement.ts'
import { exchangeIdOf } from './prove-explicit-bindings.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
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

/** An explore round's spill target: `<hostDir>/<runTag>-<k>.log`, cited as `<containerDir>/<runTag>-<k>.log`. */
export interface ProveLogScratch {
  readonly hostDir: string
  readonly containerDir: string
  readonly runTag: string
}

/**
 * The explore io's spill dir beside the round's `exchanges/` archive (`<scratchDir>/logs`, cited under the archive's
 * container root); a round without a worker script id (`runTag`) or scratch dir spills nothing.
 */
export function exploreLogScratchOf(
  archive: { readonly scratchDir: string; readonly containerDir?: string; readonly runTag?: string } | undefined,
  defaultContainerDir: string,
): { readonly logScratch?: ProveLogScratch } {
  if (archive?.runTag === undefined) return {}
  const containerRoot = posix.dirname(archive.containerDir ?? defaultContainerDir)
  return {
    logScratch: {
      hostDir: join(archive.scratchDir, 'logs'),
      containerDir: posix.join(containerRoot, 'logs'),
      runTag: archive.runTag,
    },
  }
}

export type ProveLogsRoundPhase =
  | {
      readonly kind: 'explore'
      /** Host clock (epoch ms) at the round's open: `since: 'round'`. */
      readonly startedAtMs: number
      readonly scratch: ProveLogScratch | null
    }
  | { readonly kind: 'proof' }

export interface ProveLogsRoundContext {
  readonly port: ProveLogsPort
  readonly phase: ProveLogsRoundPhase
  /** The round's recorded exchanges (a `since` response / exchangeId resolves against them). */
  readonly exchanges: () => readonly RecordedProveExchange[]
  /** The round's minted-value scrub (runs on every line and the spill). */
  readonly scrub: (text: string) => string
  readonly signal: AbortSignal
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

export type KovoTargetLogsResult =
  | {
      readonly available: true
      readonly source: TargetLogSource
      readonly lines: readonly string[]
      readonly cursor: string
      readonly truncated: boolean
      readonly path?: string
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
const SOURCES: ReadonlySet<string> = new Set<TargetLogSource>(['server', 'sql', 'all'])
const OPTION_KEYS: ReadonlySet<string> = new Set(['source', 'since', 'tail', 'grep'])
const SAFE_RUN_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/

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

function parseOptions(raw: unknown): ParsedOptions {
  if (raw === undefined)
    return { source: 'server', since: { kind: 'round' }, tail: undefined, grep: undefined }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    return misuse('expected an options object')
  const o = raw as Record<string, unknown>
  const unknown = Object.keys(o).find(k => !OPTION_KEYS.has(k))
  if (unknown !== undefined) misuse(`unknown option ${JSON.stringify(unknown)}`)
  const { source = 'server', since, tail, grep } = o
  if (typeof source !== 'string' || !SOURCES.has(source))
    misuse(`source must be 'server', 'sql' or 'all'`)
  if (tail !== undefined && !(Number.isSafeInteger(tail) && (tail as number) > 0))
    misuse('tail must be a positive integer')
  if (grep !== undefined && typeof grep !== 'string') misuse('grep must be a string')
  const sinceArg: SinceArg =
    since === undefined || since === 'round'
      ? { kind: 'round' }
      : typeof since === 'string'
        ? { kind: 'string', value: since }
        : { kind: 'exchange', id: exchangeIdOf(since, 'kovo.targetLogs since', USAGE) }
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
async function exchangeWindow(
  exchange: RecordedProveExchange,
  signal: AbortSignal,
): Promise<SinceWindow> {
  const span = exchangeHostSpanOf(exchange)
  if (span === null)
    return misuse(
      `${exchange.exchangeId} has no host send time (a kovo.sync / jar / browser hop): use since: 'round'`,
    )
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
    case 'exchange': {
      const ex = ctx.exchanges().find(e => e.exchangeId === since.id)
      return ex
        ? exchangeWindow(ex, ctx.signal)
        : misuse(`${since.id} is not a recorded exchange of this round`)
    }
    case 'string': {
      const ex = ctx.exchanges().find(e => e.exchangeId === since.value)
      return ex ? exchangeWindow(ex, ctx.signal) : { cursor: since.value }
    }
    default:
      return assertNever(since, 'SinceArg')
  }
}

/** `kovo.targetLogs` of one round (the sandbox puts every call behind the round call gate). */
export function createProveLogsApi(
  ctx: ProveLogsRoundContext,
): (opts?: unknown) => Promise<KovoTargetLogsResult> {
  let spills = 0
  const count = (name: string) => ctx.onCounter?.(`coding_prove.target_logs.${name}`)
  const unavailable = (source: TargetLogSource, reason: TargetLogUnavailableReason) => {
    count(`unavailable.${reason}`)
    return Object.freeze({ available: false as const, source, reason })
  }
  const spill = (scratch: ProveLogScratch | null, text: string): string | null => {
    if (scratch === null) {
      count('spill_unbound')
      return null
    }
    if (!SAFE_RUN_TAG_RE.test(scratch.runTag)) throw new TypeError('invalid explore log run tag')
    spills += 1
    const file = `${scratch.runTag}-${spills}.log`
    mkdirShared(scratch.hostDir)
    writeFileAtomic(join(scratch.hostDir, file), `${ctx.scrub(text)}\n`, SHARED_FILE_MODE)
    count('spilled')
    return posix.join(scratch.containerDir, file)
  }
  const project = (read: TargetLogReadResult, scratch: ProveLogScratch | null) => {
    if (!read.available) return unavailable(read.source, read.reason)
    count('read')
    const path = read.spillBytes === undefined ? null : spill(scratch, read.spillBytes)
    return Object.freeze({
      available: true as const,
      source: read.source,
      lines: Object.freeze(read.lines.map(ctx.scrub)),
      cursor: read.cursor,
      truncated: read.truncated,
      ...(path === null ? {} : { path }),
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
    return project(await port.reader.read(query, ctx.signal), phase.scratch)
  }
}
