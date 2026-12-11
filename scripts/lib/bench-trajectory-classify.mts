/**
 * Classifiers of `scripts/bench-trajectory-digest.mts` (pure; raw codes only, the digest sanitizes before emitting):
 *
 *   - `runOutcomeOf`: the run's terminal host event. `v9.option7.failed` (a `SwarmRunFailedError` / Root
 *     `root_failed` / engine throw) is `failed` with its concrete stop reason (the engine's measured stop counter, else
 *     the typed failure settlement, else the error class), never `stop: -` or the `runs.status` column's `complete`;
 *   - `classifyKovoRunCall`: registry `--help` (zero requests) is never a prove attempt; a piped `--prove` result has
 *     the host's trailing `[pipefail]` note stripped before parsing, and an unparseable body is classified by the
 *     host's `KOVO_RUN_EXIT` taxonomy (refusal / host error / filtered verdict) before `prove_result_unparsed`; a
 *     `--dry-run` (static preflight only) or a CLI usage refusal (the `usageError` document) never `settles`;
 *   - `settlementSourceOf`: a verdict row's `source` tag, else its host settlement `mode` (rows written before the
 *     tag), so floor vs `agent_prove` attribution never collapses to `untagged` when the host recorded it.
 */
import {
  isZeroEgressKovoRun,
  KOVO_RUN_EXIT,
  kovoRunHelpOf,
  parseKovoRunArgv,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { HostReceiptSettlement } from '../../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  type VerifySettlementSource,
  verifySettlementSourceOf,
} from '../../src/server/engine/coding-swarm/swarm-floor.ts'

type Row = Record<string, unknown>

// ---------------------------------------------------------------------------------------------
// Terminal outcome
// ---------------------------------------------------------------------------------------------

export interface HostEventRef {
  readonly detail: Row
  readonly at: number | null
  /** `events.id`: the later terminal event wins when both exist. */
  readonly id: number
}

export type RunOutcome =
  | { readonly kind: 'completed'; readonly stopReason: unknown; readonly event: HostEventRef }
  | {
      readonly kind: 'failed'
      readonly stopReason: unknown
      readonly errorName: unknown
      readonly settlement: unknown
      readonly event: HostEventRef
    }
  | { readonly kind: 'missing' }

const objectOf = (v: unknown): Row | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Row) : null

/** The run's ONE terminal outcome (`missing` = aborted / killed before any terminal host event). */
export function runOutcomeOf(
  completed: HostEventRef | null,
  failed: HostEventRef | null,
): RunOutcome {
  if (failed && (!completed || failed.id > completed.id)) {
    const d = failed.detail
    const settlement = objectOf(d.settlement)?.kind ?? null
    return {
      kind: 'failed',
      stopReason: d.stopReason ?? settlement ?? d.errorName ?? null,
      errorName: d.errorName ?? null,
      settlement,
      event: failed,
    }
  }
  if (completed) {
    const d = completed.detail
    return {
      kind: 'completed',
      stopReason: d.stopReason ?? d.terminationReason ?? null,
      event: completed,
    }
  }
  return { kind: 'missing' }
}

/** The digest's sanitized projection of `RunOutcome`. */
export interface OutcomeFields {
  readonly outcome: RunOutcome['kind']
  /** `v9.option7.failed` error class + typed failure settlement; `null` unless `outcome` is `failed`. */
  readonly failure: { readonly errorName: string | null; readonly settlement: string | null } | null
  readonly stopReason: string | null
  /** `missing` = no terminal host event (aborted / killed). */
  readonly hostSummary: 'present' | 'missing'
}

export function outcomeFields(o: RunOutcome, code: (v: unknown) => string | null): OutcomeFields {
  if (o.kind === 'missing')
    return { outcome: o.kind, failure: null, stopReason: null, hostSummary: 'missing' }
  return {
    outcome: o.kind,
    failure:
      o.kind === 'failed' ? { errorName: code(o.errorName), settlement: code(o.settlement) } : null,
    stopReason: code(o.stopReason),
    hostSummary: 'present',
  }
}

/** Run report events (`runs.ts` `createReport`): the latest one names the run's report kind. */
export const REPORT_EVENT_KINDS = ['report.complete', 'report.partial'] as const
export type ReportKind = 'complete' | 'partial'

export function reportKindOf(eventKind: string | undefined): ReportKind | null {
  if (eventKind === 'report.complete') return 'complete'
  return eventKind === 'report.partial' ? 'partial' : null
}

// ---------------------------------------------------------------------------------------------
// kovo-run call classification
// ---------------------------------------------------------------------------------------------

export interface KovoRunResult {
  readonly exit: number | null
  readonly body: string
}

export type KovoRunCallClass =
  | { readonly kind: 'help' }
  | { readonly kind: 'explore' }
  | {
      readonly kind: 'prove'
      readonly confirmed: boolean
      readonly oracle: unknown
      readonly reasonCode: unknown
      /** The call could reach a host settlement: not a `--dry-run`, not a CLI usage refusal. */
      readonly settles: boolean
    }

/**
 * The host's `pipefailOf` (`tool-surface.ts`) note: ONE trailing line naming the failing builtin's exit after the
 * filtered output (`[pipefail] <builtin> exited <code>; its full output is in last-run.out`).
 */
const PIPEFAIL_NOTE_RE = /(?:^|\n)\[pipefail\] \S+ exited -?\d+;[^\n]*\n*$/

export function stripPipefailNote(body: string): string {
  return body.replace(PIPEFAIL_NOTE_RE, '')
}

function parseObject(raw: string): Row | null {
  if (raw.length === 0) return null
  try {
    return objectOf(JSON.parse(raw) as unknown)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

/** Code of an unparseable `--prove` body, from the host's `KOVO_RUN_EXIT` taxonomy before the generic fallback. */
function unparsedProveCode(exit: number | null, piped: boolean): string {
  if (exit === KOVO_RUN_EXIT.refused) return 'prove_refused'
  if (exit === KOVO_RUN_EXIT.hostError) return 'prove_host_error'
  if (piped) return 'prove_result_filtered'
  return 'prove_result_unparsed'
}

/** One `kovo-run` call: registry help, explore, or a `--prove` call with its kernel verdict (trace dropped). */
export function classifyKovoRunCall(
  argv: readonly string[],
  piped: boolean,
  result: KovoRunResult | null,
): KovoRunCallClass {
  if (kovoRunHelpOf(argv) !== null) return { kind: 'help' }
  const args = parseKovoRunArgv(argv)
  const prove = typeof args === 'string' ? argv.some(isProveFlag) : args.prove !== undefined
  if (!prove) return { kind: 'explore' }
  // Static preflight only, or refused by the CLI grammar before any host call: no settlement can follow.
  const cliSettles = typeof args !== 'string' && !isZeroEgressKovoRun(argv)
  if (result === null) {
    const reasonCode = 'prove_result_missing'
    return { kind: 'prove', confirmed: false, oracle: null, reasonCode, settles: cliSettles }
  }
  const parsed = parseObject(stripPipefailNote(result.body).trim())
  if (!parsed)
    return {
      kind: 'prove',
      confirmed: false,
      oracle: null,
      reasonCode: unparsedProveCode(result.exit, piped),
      settles: cliSettles,
    }
  const confirmed = parsed.confirmed === true
  return {
    kind: 'prove',
    confirmed,
    oracle: parsed.oracle,
    reasonCode: confirmed ? null : (parsed.reasonCode ?? parsed.failedStage ?? 'uncoded'),
    settles: cliSettles && typeof parsed.usageError !== 'string',
  }
}

/** `--prove` / its `--oracle` alias (bare or `=value`): a prove command line even when the grammar refuses it. */
const isProveFlag = (a: string): boolean =>
  ['--prove', '--oracle'].some(f => a === f || a.startsWith(`${f}=`))

// ---------------------------------------------------------------------------------------------
// Settlement source
// ---------------------------------------------------------------------------------------------

/**
 * The producer's settlement pairing (`seam-kernel-port.ts` `reportSeamVerdict`): single-hop `kernel.prove` is the
 * floor's differential channel, the two-round proof script is the agent's `--prove`. Typed against the host's
 * `HostReceiptSettlement`, so a new settlement mode fails the typecheck here.
 */
const SOURCE_OF_SETTLEMENT_MODE: Readonly<Record<HostReceiptSettlement, VerifySettlementSource>> = {
  single_hop: 'floor',
  two_round: 'agent_prove',
}

const isSettlementMode = (v: unknown): v is HostReceiptSettlement =>
  typeof v === 'string' && Object.hasOwn(SOURCE_OF_SETTLEMENT_MODE, v)

/** A `v9.option7.verify_result` row's source: its tag, else its host settlement `mode`; `untagged` = neither. */
export function settlementSourceOf(detail: Row): VerifySettlementSource | 'untagged' {
  const tagged = verifySettlementSourceOf(detail)
  if (tagged !== 'untagged') return tagged
  return isSettlementMode(detail.mode) ? SOURCE_OF_SETTLEMENT_MODE[detail.mode] : 'untagged'
}
