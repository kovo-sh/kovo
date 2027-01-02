/**
 * PROVE-DX W1-format: the compact plain-text `kovo-run --prove` verdict and its `--json` v2 document (`layer: engine`,
 * presentation only: it reads a settled outcome and never feeds a verdict back).
 *
 * One structured model, two serializations: {@link buildProveJsonV2} is the `--json` v2 document and
 * {@link renderProveRunPlainText} is a pure projection of that same document, so the two never drift.
 *   - line 1 is the single-line header grammar ({@link formatProveHeader} / {@link parseProveHeader}, exact round trip):
 *     `CONFIRMED <oracle>[/<mode>] r<round>`, `SEALED [policy_sealed] <reasonCode> <oracle>[/<mode>] r<round>` (handed to the
 *     Tier 2 policy review, no failure) or `REJECTED [<ProveDispositionKind>] <reasonCode> <oracle>[/<mode>] r<round>`;
 *     the bracketed kind is the `proveDispositionOf` kind verbatim (never a second classifier);
 *   - `why:` the stage / reason line, then the rejection's typed `RoundRejectFacts` projected verbatim as one
 *     `fact <kind> key=value ...` line (no per-family prose); `fix:` only the preflight's own compile fix lines; both
 *     front-loaded from line 2 (ahead of every evidence block) so a `head` preview carries the diagnosis;
 *   - `diagnosis:` that typed fact in plain English (`plainRejectHintOf`, keyed on `fact.kind`; no line without a fact it
 *     reads) and `example:` its worked script, printed whole on its first hit in the conversation, else `example: <id> is
 *     shown in p<N> above`; both precede every evidence block;
 *   - `kernel:` the kernel's typed miss: an obligation's fields (`code`, `cause.kind` + its `cause.<operand>=` fields,
 *     `unmet`), every open contract slot (`gaps=`, `contractGapIdOf`) or a causal primitive and its `cause.reason=`; one `candidate:` line per non-first universal candidate's own rejection facts;
 *   - `frame:` the untrimmed, token-wide caret code frame (`scriptCodeFrameOf`; no caret on a sanitized line), ahead of
 *     the longer timeline so a `head` preview shows the line to fix;
 *   - `timeline:` one row per recorded exchange (`#<step> <exchangeId> <status> <METHOD> <path>`), the Round-2 diverged
 *     step marked with its raw `r1=` / `r2=` statuses, then ` | ` and the row's computed wire trace (persona, role tag,
 *     sent keys, seen shape);
 *   - `roles:` / `sweep:` the rejection's settlement diagnostics ({@link proveDiagnosticsOf}: missing role
 *     tags), on EVERY miss (never only the first) and persisted in `p<N>.json`;
 *   - `hint:` / `console:` / `escalation:` the outcome's own host lines, `recipe:` the session's first-miss registry
 *     recipe, and `saved:` the staged `p<N>.{js,out,json}` files.
 * `afterEach` cleanup failures ride directly under the diagnosis (line 1 stays the header grammar).
 * Every script- or target-derived string crosses the one `diagTextSanitizerOf` privacy boundary.
 */
import type {
  PolicySealedEscalation,
  ProofConfirmEscalation,
} from '../../core/ports/prove-confirm-escalation.ts'
import type {
  ProofScriptExpectedRoles,
  ProofScriptOutcome,
  ProofScriptTimelineExchange,
  ProveCandidateRejectWire,
  ProveRejectionFactsWire,
} from '../../core/ports/kovo-scan-runtime.ts'
import { MOUNTS } from '../../runtime/sandbox/mount-manifest.ts'
import type { KovoRunProveOutput } from '../../verify/coding-prove/kovo-run-grammar.ts'
import {
  type PlainRejectHint,
  plainRejectHintOf,
} from '../../verify/coding-prove/prove-reject-plain-text.ts'
import {
  contractGapIdOf,
  type ProveRejectionFacts,
  type RejectRepeatCount,
} from '../../verify/coding-prove/prove-rejection-facts.ts'
import { scriptCodeFrameOf } from '../../verify/coding-prove/prove-ts-typecheck.ts'
import {
  diagTextSanitizerOf,
  type DiagTextSanitizer,
  type TruncationState,
} from '../../verify/coding-prove/unsat-diagnostic-ir.ts'
import { renderCleanupWarningLine } from './kovo-run-cleanup-warnings.ts'
import type { ProveExampleCard } from './kovo-run-prove-render.ts'
import {
  dispositionKeyOf,
  type ProveDisposition,
  type ProveDispositionKind,
  type ProveDispositionScope,
} from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import {
  renderProveWireTimelineLines,
  type ProveTimelineRow,
} from '../../core/text/prove-timeline-text.ts'

export type { ProveTimelineRow } from '../../core/text/prove-timeline-text.ts'

/** The reason token of a verdict that recorded no machine reason (header grammar + `last_reject` fact). */
const NO_REASON = 'no_reason'

/** `reasonCode` as one header token: the recorded code, else {@link NO_REASON}. */
export const proveReasonTokenOf = (reasonCode: string | null): string => reasonCode ?? NO_REASON

/** Every `ProveDispositionKind` the header grammar parses (a kind missing here fails the round trip closed). */
const DISPOSITION_KINDS = [
  'confirmed',
  'policy_sealed',
  'not_applicable',
  'no_round',
  'host_unarmed',
  'kernel_open',
  'transient',
] as const satisfies readonly ProveDispositionKind[]
const isDispositionKind = (s: string): s is ProveDispositionKind =>
  (DISPOSITION_KINDS as readonly string[]).includes(s)

/** The parsed single-line header; `kind` is the `proveDispositionOf` kind verbatim. */
export type ProveHeader =
  | {
      readonly kind: 'confirmed'
      readonly oracle: string
      readonly mode: string | null
      readonly round: 1 | 2
    }
  | {
      readonly kind: Exclude<ProveDispositionKind, 'confirmed'>
      readonly reasonCode: string | null
      readonly oracle: string
      readonly mode: string | null
      readonly round: 1 | 2
    }

const routeOf = (h: ProveHeader): string => (h.mode === null ? h.oracle : `${h.oracle}/${h.mode}`)

/** One header token (non-empty, no whitespace): the rule the header grammar and the argv route share. */
export const isProveHeaderToken = (s: string): boolean =>
  s !== '' && [...s].every(c => c.trim() !== '')

/** The verdict word of an unconfirmed header: a sealed round is handed to the policy review, never a failed prove. */
const unconfirmedWordOf = (kind: Exclude<ProveDispositionKind, 'confirmed'>) =>
  kind === 'policy_sealed' ? 'SEALED' : 'REJECTED'

/** The header line, a pure function of the header grammar (total: callers validate with the round trip). */
function headerLineOf(h: ProveHeader): string {
  const tail = `${routeOf(h)} r${h.round}`
  if (h.kind === 'confirmed') return `CONFIRMED ${tail}`
  return `${unconfirmedWordOf(h.kind)} [${h.kind}] ${proveReasonTokenOf(h.reasonCode)} ${tail}`
}

/** Parse one header line; `null` for anything outside the grammar (fail closed, never a guessed field). */
export function parseProveHeader(line: string): ProveHeader | null {
  const parts = line.split(' ')
  const roundToken = parts.at(-1)
  const round = roundToken === 'r1' ? 1 : roundToken === 'r2' ? 2 : null
  const route = parts.at(-2)
  if (round === null || route === undefined || !isProveHeaderToken(route)) return null
  const slash = route.indexOf('/')
  const oracle = slash < 0 ? route : route.slice(0, slash)
  const mode = slash < 0 ? null : route.slice(slash + 1)
  if (oracle === '' || mode === '') return null
  if (parts.length === 3 && parts[0] === 'CONFIRMED')
    return { kind: 'confirmed', oracle, mode, round }
  const [verdict, bracket, reason] = parts
  if (parts.length !== 5 || bracket === undefined || reason === undefined) return null
  const kind = bracket.startsWith('[') && bracket.endsWith(']') ? bracket.slice(1, -1) : ''
  if (!isProveHeaderToken(reason)) return null
  const reasonCode = reason === NO_REASON ? null : reason
  if (!isDispositionKind(kind) || kind === 'confirmed') return null
  if (verdict !== unconfirmedWordOf(kind)) return null
  return { kind, reasonCode, oracle, mode, round }
}

/** Field-exact header equality (a rejected header's `reasonCode` included). */
function sameHeader(a: ProveHeader, b: ProveHeader | null): boolean {
  if (
    b === null ||
    a.kind !== b.kind ||
    a.oracle !== b.oracle ||
    a.mode !== b.mode ||
    a.round !== b.round
  )
    return false
  return a.kind === 'confirmed' || b.kind === 'confirmed' || a.reasonCode === b.reasonCode
}

/**
 * The single-line header of `h`. Fails closed (throws) when the line would not parse back to exactly `h` (a token with
 * whitespace, a `/` in the oracle, a reason spelled `no_reason`): an ambiguous header is never emitted.
 */
export function formatProveHeader(h: ProveHeader): string {
  const line = headerLineOf(h)
  if (!sameHeader(h, parseProveHeader(line)))
    throw new Error(`prove header does not round-trip: ${JSON.stringify(h)}`)
  return line
}

/** One recorded exchange of the settled round (host exchange id, wire method / path / status). */
export type ProveTimelineExchange = ProofScriptTimelineExchange

/** The kernel's typed miss as the host witness carries it (`null` leaves: the witness carries none). */
export interface ProveKernelFields {
  readonly witness: string
  readonly code: string | null
  readonly cause: string | null
  /** The cause's own operands (`relation`, `miss`, `expected` / `observed`, ...) as `key=value`, verbatim. */
  readonly causeOperands: readonly string[]
  readonly unmet: readonly string[] | null
  readonly gaps: readonly string[]
}

/** What one `--prove` verdict renders from. `disposition` is `proveDispositionOf(input, outcome)` of this outcome. */
export interface ProveTextView {
  readonly disposition: ProveDisposition
  readonly outcome: ProofScriptOutcome
  readonly mode: string | null
  /** The proof script as the worker wrote it (the code frame indexes it untrimmed). */
  readonly script: string
  readonly exchanges: readonly ProveTimelineExchange[]
  /** `N` of the staged `exchanges/p<N>.{js,out,json}` files. */
  readonly savedSeq: number
  /** The session's first-miss one-line registry recipe (`KovoRunRecipeCards.firstMiss`); `null`: none. */
  readonly recipe: string | null
  /** The worked example of the rejection's plain hint (`KovoRunRecipeCards.exampleFor`); `null`: none. */
  readonly example: ProveExampleCard | null
  /** The run's identical-rejection counts of this rejection (`ProveRejectRepeatCounter`); `null` on a confirmation. */
  readonly repeatCount: RejectRepeatCount | null
}

/**
 * A rejection's settlement diagnostics, projected from the outcome on every miss (never suppressed after the first):
 * the oracle's role contract when a required role tag is missing. The `--json` v2 document and the staged `p<N>.json` both carry this one projection.
 */
export interface ProveDiagnostics {
  /** `null`: the rejecting round carried every required role tag (or the settlement has no role contract). */
  readonly expectedRoles: ProofScriptExpectedRoles | null
  /** The rejecting round's computed per-exchange wire trace (role tag, sent keys, seen shape); `[]` on a confirm. */
  readonly trace: readonly string[]
  /** Every non-first universal candidate's own rejection facts (`[]`: a declared oracle or one candidate). */
  readonly candidateRejects: readonly ProveCandidateRejectWire[]
}

/** {@link ProveDiagnostics} of one outcome; `text` maps every script- or target-derived string (a privacy boundary). */
export function proveDiagnosticsOf(
  o: ProofScriptOutcome,
  text: (raw: string) => string,
): ProveDiagnostics {
  const roles = o.expectedRoles
  return {
    expectedRoles: roles === undefined || roles.missing.length === 0 ? null : roles,
    trace: (o.trace ?? []).map(text),
    candidateRejects: o.candidateRejects ?? [],
  }
}

/** The plain-text lines of {@link ProveDiagnostics} (`roles:`). */
function diagnosticLinesOf(d: ProveDiagnostics): string[] {
  const r = d.expectedRoles
  const list = (xs: readonly string[]): string => xs.join(',') || '[]'
  return [
    ...(r === null
      ? []
      : [
          `roles: missing=${list(r.missing)} required=${list(r.required)} present=${list(r.present)} ` +
            `settlement=${r.settlement}`,
        ]),
  ]
}

/** `kovo-run --prove --json` (v2): the one structured verdict the plain text is projected from. */
export interface ProveJsonV2 {
  readonly version: 2
  readonly header: string
  readonly disposition: ProveDispositionKind
  /** Whom the verdict settles its operation for (`actor`, `claim`: the route stays open for the rest). */
  readonly scope: ProveDispositionScope
  /** Why no Tier 1 claim accepts this shape (`null`: none ruled out); the plain text says it in `diagnosis:`. */
  readonly tier1Reach: ProveDisposition['tier1Reach']
  readonly reasonCode: string | null
  readonly operationKey: string | null
  readonly receiptId: string | null
  /** Every other claim the same rounds confirmed, each a finding with its own receipt (`[]`: one claim). */
  readonly alsoConfirmed: readonly { readonly oracle: string; readonly receiptId: string | null }[]
  readonly kernel: ProveKernelFields | null
  readonly timeline: readonly ProveTimelineRow[]
  readonly codeFrame: readonly string[]
  readonly why: readonly string[]
  readonly fix: readonly string[]
  /** The rejection's typed fact in plain English (`null`: no typed fact, or one its own hint already explains). */
  readonly diagnosis: string | null
  readonly example: ProveExampleCard | null
  readonly diagnostics: ProveDiagnostics
  /** `afterEach` cleanup failures of every round, one line each (`renderCleanupWarningLine`). */
  readonly cleanup: readonly string[]
  /** The outcome's host `hint` lines (a confirmed verdict's duplicate fact; a rejection's settlement + host facts). */
  readonly hint: readonly string[]
  /** The rejecting rounds' buffered `console.*` lines, `r<N>> `-prefixed. */
  readonly console: readonly string[]
  readonly escalation: ProofConfirmEscalation | PolicySealedEscalation | null
  readonly repeatCount: RejectRepeatCount | null
  readonly recipe: string | null
  readonly saved: string
  readonly truncation: TruncationState
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const stringsOf = (v: unknown): readonly string[] | null =>
  Array.isArray(v) && v.every(x => typeof x === 'string') ? v : null

/** One typed-fact field as `key=value`: a scalar verbatim, an array / object as compact JSON. */
const factFieldOf = (key: string, v: unknown): string =>
  `${key}=${v === null || typeof v !== 'object' ? String(v) : JSON.stringify(v)}`

/** Every field of a tagged record but its `kind` tag, as `key=value` (verbatim, absent fields skipped). */
const operandsOf = (r: Readonly<Record<string, unknown>>): string[] =>
  Object.entries(r).flatMap(([k, v]) =>
    k === 'kind' || v === undefined ? [] : [factFieldOf(k, v)],
  )

/**
 * The kernel fields of the wire witness (structural read; a field of another shape renders as absent). Operands and
 * unmet codes can carry target-derived leaves, so each crosses the `text` privacy boundary.
 */
function kernelFieldsOf(
  facts: ProveRejectionFactsWire | undefined,
  text: (raw: string) => string,
): ProveKernelFields | null {
  if (facts === undefined) return null
  // `core` erases a gap to its slot; the wire still carries the verify-owned union.
  const gaps = (facts as ProveRejectionFacts).contractGaps.map(contractGapIdOf)
  const w: Readonly<Record<string, unknown>> | null = facts.witness
  if (w === null)
    return gaps.length === 0
      ? null
      : { witness: 'none', code: null, cause: null, causeOperands: [], unmet: null, gaps }
  // A `primitive` witness has no obligation cause: the failed primitive is the cause, its closed reason the operand.
  const cause =
    w['kind'] === 'primitive' ? { kind: w['primitive'], reason: w['reason'] } : w['cause']
  const tagged = isRecord(cause) && typeof cause['kind'] === 'string' ? cause : null
  return {
    witness: String(w['kind']),
    code: typeof w['code'] === 'string' ? w['code'] : null,
    cause: tagged === null ? null : String(tagged['kind']),
    causeOperands: tagged === null ? [] : operandsOf(tagged).map(text),
    unmet: stringsOf(w['unmet'])?.map(text) ?? null,
    gaps,
  }
}

/**
 * The rejection's typed `RoundRejectFacts` (a `typed_fact` witness, or the settlement fact an `obligation` witness
 * carries) as one `fact <kind> key=value ...` line: every field the settlement recorded, verbatim (leaves were
 * scrubbed, redacted and clipped at the rejection boundary). `[]` when the witness carries no typed fact.
 */
function factLinesOf(facts: ProveRejectionFactsWire | undefined): string[] {
  const w: unknown = facts?.witness
  const fact = isRecord(w) ? w['fact'] : null
  if (!isRecord(fact) || typeof fact['kind'] !== 'string') return []
  return [[`fact ${fact['kind']}`, ...operandsOf(fact)].join(' ')]
}

/**
 * The plain-English hint of a rejection's typed fact (`null`: a confirmation, no typed fact, or none for its kind).
 * `core` erases the witness to its discriminant; the outcome still carries the verify-owned union.
 */
export function rejectHintOf(o: ProofScriptOutcome): PlainRejectHint | null {
  if (o.confirmed) return null
  const witness = (o.rejectionFacts as ProveRejectionFacts | undefined)?.witness ?? null
  if (witness === null || !('fact' in witness)) return null
  return witness.fact ? plainRejectHintOf(witness.fact) : null
}

function timelineOf(view: ProveTextView, s: DiagTextSanitizer): ProveTimelineRow[] {
  const diff = view.outcome.roundDiff
  return view.exchanges.map((ex, i) => ({
    step: i + 1,
    exchangeId: ex.exchangeId,
    method: ex.method,
    path: s.text(ex.path),
    status: ex.status,
    diverged:
      diff !== undefined && diff.step === i + 1
        ? { r1Status: diff.r1Status, r2Status: diff.r2Status }
        : null,
  }))
}

/** The host typecheck frame, else the rejection's script span, else the thrown line (no caret without a column). */
function codeFrameOf(view: ProveTextView, s: DiagTextSanitizer): readonly string[] {
  const o = view.outcome
  if (o.typeError !== undefined) return o.typeError.codeFrame
  const span = o.unsatDiagnostic?.span ?? null
  const at =
    span !== null
      ? { line: span.line, column: span.col ?? 0 }
      : o.errorLine !== undefined
        ? { line: o.errorLine, column: 0 }
        : null
  return at === null ? [] : scriptCodeFrameOf(view.script, at, s.text)
}

/** Whom a verdict narrower than its operation speaks for: ` scope=actor persona=<p|->`, a claim's ` owners=<o,..|->` too. */
function scopeTokenOf(scope: ProveDispositionScope): string {
  switch (scope.kind) {
    case 'actor':
      return ` scope=actor persona=${scope.persona ?? '-'}`
    case 'claim':
      return ` scope=claim persona=${scope.persona ?? '-'} owners=${scope.attestedOwners.join(',') || '-'}`
    case 'operation':
    case 'no_round':
      return ''
    default:
      return assertNever(scope, 'ProveDispositionScope')
  }
}

function whyOf(view: ProveTextView, factWhy: readonly string[]): string[] {
  const o = view.outcome
  if (view.disposition.kind === 'confirmed') return []
  const thrown = o.errorClass === undefined ? '' : ` ${o.errorClass}`
  const line = o.errorLine === undefined ? '' : ` at line ${o.errorLine}`
  const scope = scopeTokenOf(view.disposition.scope)
  return [
    `stage ${o.failedStage ?? 'settlement'} reason ${proveReasonTokenOf(view.disposition.reasonCode)}${thrown}${line}${scope}`,
    ...(o.typeError === undefined ? [] : [o.typeError.headline]),
    ...factWhy,
  ]
}

const consoleLinesOf = (o: ProofScriptOutcome): readonly string[] =>
  o.console === undefined
    ? []
    : [...o.console.round1.map(l => `r1> ${l}`), ...o.console.round2.map(l => `r2> ${l}`)]

/** `--json` v2: every field of the verdict (the plain text renders exactly this document). */
export function buildProveJsonV2(view: ProveTextView): ProveJsonV2 {
  const d = view.disposition
  const o = view.outcome
  const s = diagTextSanitizerOf([], undefined)
  const route = { oracle: o.oracle, mode: view.mode, round: o.round }
  const header: ProveHeader =
    d.kind === 'confirmed'
      ? { kind: d.kind, ...route }
      : { kind: d.kind, reasonCode: d.reasonCode, ...route }
  const timeline = timelineOf(view, s)
  const codeFrame = codeFrameOf(view, s)
  const diagnosis = rejectHintOf(o)?.diagnosis ?? null
  return {
    version: 2,
    header: formatProveHeader(header),
    disposition: d.kind,
    scope: d.scope,
    tier1Reach: d.tier1Reach,
    reasonCode: d.reasonCode,
    operationKey: dispositionKeyOf(d),
    receiptId: d.kind === 'confirmed' ? (o.receiptId ?? null) : null,
    alsoConfirmed: (o.additionalConfirmations ?? []).map(({ oracle, receiptId = null }) => ({
      oracle,
      receiptId,
    })),
    kernel: d.kind === 'confirmed' ? null : kernelFieldsOf(o.rejectionFacts, s.text),
    timeline,
    codeFrame,
    why: whyOf(view, factLinesOf(o.rejectionFacts).map(s.text)),
    fix: d.kind === 'confirmed' ? [] : [...(o.typeError?.next ?? [])],
    diagnosis: diagnosis === null ? null : s.text(diagnosis),
    example: view.example,
    diagnostics: proveDiagnosticsOf(o, s.text),
    cleanup: (o.cleanupWarnings ?? []).map(w => s.text(renderCleanupWarningLine(w))),
    // A type error's own headline / frame / next lines already are its preflight hint.
    hint: o.hint === undefined || o.typeError !== undefined ? [] : o.hint.split('\n').map(s.text),
    console: consoleLinesOf(o).map(s.text),
    escalation: o.escalation ?? o.sealedEscalation ?? null,
    repeatCount: d.kind === 'confirmed' ? null : view.repeatCount,
    recipe: view.recipe,
    saved: `${MOUNTS.scratch.target}/exchanges/p${view.savedSeq}.{js,out,json}`,
    truncation: s.truncation(),
  }
}

function kernelLine(k: ProveKernelFields): string {
  const fields = [
    `witness=${k.witness}`,
    ...(k.code === null ? [] : [`code=${k.code}`]),
    ...(k.cause === null ? [] : [`cause=${k.cause}`]),
    ...k.causeOperands.map(op => `cause.${op}`),
    ...(k.unmet === null ? [] : [`unmet=${k.unmet.join(',') || '[]'}`]),
    ...(k.gaps.length === 0 ? [] : [`gaps=${k.gaps.join(',')}`]),
  ]
  return `kernel: ${fields.join(' ')}`
}

/** One non-first universal candidate's rejection: `candidate: <oracle> reason=<code> stage=<s> [kernel ...] [fact ...]`. */
function candidateLineOf(c: ProveCandidateRejectWire, text: (raw: string) => string): string {
  const k = kernelFieldsOf(c.facts, text)
  return [
    `candidate: ${c.oracle} reason=${proveReasonTokenOf(c.reasonCode)} stage=${c.failedStage ?? 'settlement'}`,
    ...(k === null ? [] : [kernelLine(k).slice('kernel: '.length)]),
    ...factLinesOf(c.facts).map(text),
  ].join(' ')
}

/** `repeat: sameRoute=<n|-> crossRoute=<n> distinctRoutes=<n>`: printed once a rejection repeats run-wide. */
const repeatLine = (r: RejectRepeatCount): string =>
  `repeat: sameRoute=${r.sameRoute ?? '-'} crossRoute=${r.crossRoute} distinctRoutes=${r.distinctRoutes}`

/** `example:` and the indented script on its first hit in the conversation, else one line pointing back to it. */
const exampleLinesOf = (e: ProveExampleCard): readonly string[] =>
  e.kind === 'full'
    ? [`example: ${e.id}`, ...e.script.split('\n').map(l => `  ${l}`)]
    : [`example: ${e.id} is shown in p${e.savedSeq} above`]

/** The compact plain-text verdict: a line-for-line projection of {@link buildProveJsonV2}. */
export function renderProveRunPlainText(view: ProveTextView): string {
  const doc = buildProveJsonV2(view)
  const s = diagTextSanitizerOf([], undefined)
  return [
    doc.header,
    // Front-loaded diagnosis: `why:` / `fix:` start on line 2 and `hint:` precedes every evidence block (`head` previews).
    ...doc.why.map(l => `why: ${l}`),
    ...doc.fix.map(l => `fix: ${l}`),
    ...(doc.diagnosis === null ? [] : [`diagnosis: ${doc.diagnosis}`]),
    ...diagnosticLinesOf(doc.diagnostics),
    ...(doc.receiptId === null ? [] : [`receipt: ${doc.receiptId}`]),
    ...doc.alsoConfirmed.map(c => `also confirmed: ${c.oracle} receipt: ${c.receiptId ?? 'none'}`),
    ...doc.hint.map(l => `hint: ${l}`),
    ...(doc.example === null ? [] : exampleLinesOf(doc.example)),
    ...doc.cleanup,
    ...(doc.kernel === null ? [] : [kernelLine(doc.kernel)]),
    ...doc.diagnostics.candidateRejects.map(c => candidateLineOf(c, s.text)),
    ...(doc.codeFrame.length === 0 ? [] : ['frame:', ...doc.codeFrame.map(l => `  ${l}`)]),
    ...renderProveWireTimelineLines(doc.timeline, doc.diagnostics.trace),
    ...(doc.console.length === 0 ? [] : ['console:', ...doc.console.map(l => `  ${l}`)]),
    ...(doc.escalation === null ? [] : [`escalation: ${JSON.stringify(doc.escalation)}`]),
    ...(doc.repeatCount === null || doc.repeatCount.crossRoute < 2
      ? []
      : [repeatLine(doc.repeatCount)]),
    ...(doc.truncation.kind === 'clipped'
      ? [`truncated: ${doc.truncation.bytes} bytes past ${doc.truncation.ceiling}`]
      : []),
    ...(doc.recipe === null ? [] : [`recipe: ${doc.recipe}`]),
    `saved: ${doc.saved}`,
  ].join('\n')
}

/** `kovo-run --prove` stdout: the plain-text verdict, or the `--json` v2 document when the worker opted in. */
export function renderProveRunText(view: ProveTextView, output: KovoRunProveOutput): string {
  return output === 'json'
    ? JSON.stringify(buildProveJsonV2(view), null, 2)
    : renderProveRunPlainText(view)
}
