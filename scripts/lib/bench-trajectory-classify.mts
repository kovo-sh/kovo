/**
 * Classifiers of `scripts/bench-trajectory-digest.mts` (pure; raw codes only, the digest sanitizes before emitting):
 *
 *   - `runOutcomeOf`: the run's terminal host event. `v9.option7.failed` (a `SwarmRunFailedError` / Root
 *     `root_failed` / engine throw) is `failed` with its concrete stop reason (the engine's measured stop counter, else
 *     the typed failure settlement, else the error class), never `stop: -` or the `runs.status` column's `complete`;
 *     its unwrapped `AggregateError` / `cause` codes come from the engine's own `[causes: ...]` head
 *     (`failureCauseCodesOf`), never a bare `AggregateError` and never the message prose;
 *   - `classifyKovoRunCall`: registry `--help` (zero requests) is never a prove attempt; a piped `--prove` result has
 *     the host's trailing `[pipefail]` note stripped before parsing, and an unparseable body is classified by the
 *     host's `KOVO_RUN_EXIT` taxonomy (refusal / host error / filtered verdict) before `prove_result_unparsed` unless
 *     a settlement member (`"reasonCode": ...`) survived the filter, which keeps the actual code; a W1-format plain-text
 *     verdict or `--json` v2 document is read by its header (`parseProveHeader`, the one header grammar); a
 *     `--dry-run` (static preflight only) or a CLI usage refusal (its text line or `usageError` document) never `settles`;
 *   - `settlementSourceOf`: a verdict row's `source` tag, else its host settlement `mode` (rows written before the
 *     tag), so floor vs `agent_prove` attribution never collapses to `untagged` when the host recorded it.
 */
import {
  isZeroEgressKovoRun,
  KOVO_RUN_EXIT,
  parseKovoRunCommand,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  parseProveHeader,
  type ProveHeader,
} from '../../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { failureCauseCodesOf } from '../../src/server/engine/coding-swarm/run-failure-settlement.ts'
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
      /** Unwrapped `Name[:code]` cause tokens of the failure (`[]` when the event carries none). */
      readonly causes: readonly string[]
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
      causes: typeof d.error === 'string' ? failureCauseCodesOf(d.error) : [],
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
  readonly failure: {
    readonly errorName: string | null
    readonly settlement: string | null
    /** Sanitized unwrapped cause codes; present only when the failure carried any. */
    readonly causes?: readonly string[]
  } | null
  readonly stopReason: string | null
  /** `missing` = no terminal host event (aborted / killed). */
  readonly hostSummary: 'present' | 'missing'
}

export function outcomeFields(o: RunOutcome, code: (v: unknown) => string | null): OutcomeFields {
  if (o.kind === 'missing')
    return { outcome: o.kind, failure: null, stopReason: null, hostSummary: 'missing' }
  return {
    outcome: o.kind,
    failure: o.kind === 'failed' ? failureFields(o, code) : null,
    stopReason: code(o.stopReason),
    hostSummary: 'present',
  }
}

function failureFields(
  o: Extract<RunOutcome, { kind: 'failed' }>,
  code: (v: unknown) => string | null,
): NonNullable<OutcomeFields['failure']> {
  const causes = o.causes.map(code).filter((c): c is string => c !== null)
  return {
    errorName: code(o.errorName),
    settlement: code(o.settlement),
    ...(causes.length > 0 ? { causes } : {}),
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
 * The retired host-side builtin pipe's note (historical transcripts; compound commands now run in the sandbox bash):
 * ONE trailing line naming the failing builtin's exit after the filtered output
 * (`[pipefail] <builtin> exited <code>; its full output is in last-run.out`).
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

/**
 * Settlement members a filter let through when the body is no longer one JSON object: `head` / `rg` lines of the
 * host's pretty JSON, a `--compact` line or a jq sub-object cut short. The FIRST occurrence of each member wins (the
 * host renders `confirmed` / `oracle` / `failedStage` / `reasonCode` before every free-text field); an escaped key
 * inside a string value (`\"reasonCode\"`) never matches. `null` = no settlement member survived.
 */
const SETTLEMENT_MEMBER_RE =
  /"(confirmed|oracle|failedStage|reasonCode|usageError)"\s*:\s*("(?:[^"\\\n]|\\.)*"|true|false|null)/g

function settlementMembersOf(body: string, pipeArgv: readonly string[] | null): Row | null {
  const out: Row = jqFieldPathMembersOf(body, pipeArgv) ?? {}
  for (const [, key, value] of body.matchAll(SETTLEMENT_MEMBER_RE))
    if (!Object.hasOwn(out, key!)) out[key!] = JSON.parse(value!) as unknown
  return Object.keys(out).length > 0 ? out : null
}

/** One jq field path (`.reasonCode`, `."reasonCode"`) and the short flags that keep one output line per value. */
const JQ_FIELD_PATH_RE = /^\.(?:([A-Za-z_]\w*)|"([A-Za-z_]\w*)")$/
const JQ_LINE_FLAGS_RE = /^-[rcMCSae]+$/

/**
 * `jq [-r|-c] '.a, .b'` (a comma list of top-level field paths): one output line per selected member, in program
 * order, so each line maps back onto its member (`-r` prints strings raw). Any other filter, or a line count that
 * does not match the program (a multi-line value), is `null`: nothing is guessed.
 */
function jqFieldPathMembersOf(body: string, pipeArgv: readonly string[] | null): Row | null {
  if (pipeArgv === null || pipeArgv[0] !== 'jq' || pipeArgv.length < 2) return null
  const flags = pipeArgv.slice(1, -1)
  if (!flags.every(f => JQ_LINE_FLAGS_RE.test(f))) return null
  const fields = pipeArgv
    .at(-1)!
    .split(',')
    .map(p => JQ_FIELD_PATH_RE.exec(p.trim()))
  const lines = body.length > 0 ? body.split('\n') : []
  if (fields.some(m => m === null) || lines.length !== fields.length) return null
  const raw = flags.some(f => f.includes('r'))
  const out: Row = {}
  for (const [i, m] of fields.entries()) {
    const value = jsonValueOf(lines[i]!)
    if (value === undefined && !raw) return null
    out[(m![1] ?? m![2])!] = value === undefined ? lines[i] : value
  }
  return out
}

/** A line's JSON value, `undefined` when it is not JSON (a `-r` raw string). */
function jsonValueOf(line: string): unknown {
  try {
    return JSON.parse(line) as unknown
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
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
  /** The validated stdin filter the output was piped through (`pipeArgv`); `null` = unpiped. */
  pipeArgv: readonly string[] | null,
  result: KovoRunResult | null,
): KovoRunCallClass {
  const args = parseKovoRunCommand(argv)
  if (typeof args !== 'string' && args.kind === 'help') return { kind: 'help' }
  const prove = typeof args === 'string' ? argv.some(isProveFlag) : args.kind === 'prove'
  if (!prove) return { kind: 'explore' }
  // Static preflight only, or refused by the CLI grammar before any host call: no settlement can follow.
  const cliSettles = typeof args !== 'string' && !isZeroEgressKovoRun(argv)
  if (result === null) {
    const reasonCode = 'prove_result_missing'
    return { kind: 'prove', confirmed: false, oracle: null, reasonCode, settles: cliSettles }
  }
  const body = stripPipefailNote(result.body).trim()
  const parsed = parseObject(body)
  const header = proveHeaderOf(parsed, body)
  if (header !== null) return headerProveCall(header, cliSettles)
  if (KOVO_RUN_USAGE_RE.test(body))
    return { kind: 'prove', confirmed: false, oracle: null, reasonCode: 'uncoded', settles: false }
  if (!parsed) {
    const members = settlementMembersOf(body, pipeArgv)
    return filteredProveCall(members, result.exit, pipeArgv !== null, cliSettles)
  }
  const confirmed = parsed.confirmed === true
  return {
    kind: 'prove',
    confirmed,
    oracle: parsed.oracle,
    reasonCode: confirmed ? null : (refinedReasonCode(parsed) ?? 'uncoded'),
    settles: cliSettles && typeof parsed.usageError !== 'string',
  }
}

/**
 * The verdict header of a W1-format body (`kovo-run-prove-text.ts`, the ONE header grammar `parseProveHeader`): the
 * `--json` v2 document's `header` member, else the plain-text verdict's first line (it survives a `head` filter).
 * `null` = a v1 document or a body without the header (read by the settlement members below).
 */
function proveHeaderOf(doc: Row | null, body: string): ProveHeader | null {
  if (doc !== null)
    return doc.version === 2 && typeof doc.header === 'string' ? parseProveHeader(doc.header) : null
  const newline = body.indexOf('\n')
  return parseProveHeader(newline < 0 ? body : body.slice(0, newline))
}

/** A verdict read from its header: a header is rendered only for a settled verdict, never a dry run / usage refusal. */
function headerProveCall(h: ProveHeader, cliSettles: boolean): KovoRunCallClass {
  const confirmed = h.kind === 'confirmed'
  return {
    kind: 'prove',
    confirmed,
    oracle: h.oracle,
    reasonCode: h.kind === 'confirmed' ? null : (h.reasonCode ?? 'uncoded'),
    settles: cliSettles,
  }
}

/**
 * A rejection's code at its finest grain: a `failedStage` that refines the `reasonCode` (`<reasonCode>.<kind>`, e.g.
 * `causal_disclosure_unarmed.<kind>`) is kept whole so the digest breaks the bucket down; any other stage defers to
 * the `reasonCode`. `null` = neither member present.
 */
function refinedReasonCode(doc: Row): unknown {
  const { reasonCode, failedStage } = doc
  if (typeof reasonCode === 'string' && typeof failedStage === 'string')
    return failedStage.startsWith(`${reasonCode}.`) ? failedStage : reasonCode
  return reasonCode ?? failedStage ?? null
}

/**
 * A `--prove` whose body no longer parses (a pipe filter, a truncated transcript): the surviving settlement members
 * keep the actual code, and the host's exit taxonomy keeps the verdict — exit `ok` on a settling call is a confirmed
 * kernel verdict (a dry run / usage refusal never settles), so a filtered-away confirmation is never counted rejected.
 */
function filteredProveCall(
  members: Row | null,
  exit: number | null,
  piped: boolean,
  cliSettles: boolean,
): KovoRunCallClass {
  const settles = cliSettles && typeof members?.usageError !== 'string'
  const confirmed = settles && exit === KOVO_RUN_EXIT.ok && members?.confirmed !== false
  const code = (members && refinedReasonCode(members)) ?? unparsedProveCode(exit, piped)
  return {
    kind: 'prove',
    confirmed,
    oracle: members?.oracle ?? null,
    reasonCode: confirmed ? null : code,
    settles,
  }
}

/** The one-line usage refusal of a `kovo-run` call (its `--json` twin is the `usageError` document). */
export const KOVO_RUN_USAGE_RE = /^kovo-run: [\s\S]*Run: kovo-run --help\s*$/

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
  // An explicit tag is never re-read from `mode`: a retired source's rows stay `untagged`, never an agent settlement.
  if (typeof detail.source === 'string') return verifySettlementSourceOf(detail)
  return isSettlementMode(detail.mode) ? SOURCE_OF_SETTLEMENT_MODE[detail.mode] : 'untagged'
}
