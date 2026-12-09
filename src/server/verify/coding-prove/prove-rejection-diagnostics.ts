/**
 * Structured rejection diagnostics for `CodingProveHost` proof scripts (`layer: verify`).
 *
 * Pure formatters over the host-recorded round exchanges of a rejected `--prove` run, so the author can fix the
 * script in one turn instead of re-running blind:
 *   - `trace`: one compact line per exchange of ANY status
 *     (`#1 persona [role] METHOD path -> status subtype | sent:[keys] seen:[keys] ct:"…" loc:"…" body:…`) carrying
 *     JSON / query KEYS, statuses and the raw-wire facts: the response `Content-Type`, the `Location` header, and a
 *     response excerpt (`body:{path=value, …}` scalar leaves of a JSON body, else the collapsed tag-stripped text).
 *     Each line is scrubbed on its own by the round's exact-value mint scrub (minted plaintext -> handle, the same
 *     scrubber as the round's console buffer and response frames), then credential-shape redaction;
 *   - `roundDiff`: Round 1 settled but Round 2 diverged -> the first step whose status changed (`201 -> 409`);
 *   - `expectedRoles`: the role tags the oracle's host settlement looks for vs the tags the round carried;
 *   - `literalIdLint`: id-like path segments hard-coded in the script text that no earlier response of the same
 *     round returned (the classic Round 2 replay bug: Round 1's created id pasted into the script);
 *   - `console` (both rounds, already mint-scrubbed by the round's console buffer; never duplicated into `hint`) and
 *     `errorLine` / `errorSource`;
 *   - a 3-part `ProveDiagnostic` (`code` / `observed` / `expected` / `fix`) appended to `hint` (`observed` renders as
 *     `recorded:`, the host's own facts — never an id the host guessed): `observed` is pure
 *     host counts of the rejecting round (exchanges, personas, role tags, statuses, mint kinds — never values), and
 *     `fix` is derived from the structured facts above (missing role tags, literal ids, Round 2 divergence).
 *
 * Every line is clipped to the console line budget (`PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes`, clips counted).
 */
import type {
  ProofScriptErrorClass,
  ProofScriptExpectedRoles,
  ProofScriptInput,
  ProofScriptLiteralIdLint,
  ProofScriptOutcome,
  ProofScriptRoundDiff,
} from '../../core/ports/kovo-scan-runtime.ts'
import { redact } from '../../redact.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { withProveNotes, type ProveScriptNote } from './prove-sandbox-api.ts'

/** One host-recorded round exchange (raw script-authored request + resolved wire request + response). */
export interface RecordedProveExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathAndQuery: string
  readonly query: Readonly<Record<string, string>>
  readonly rawRequestUrl: string
  readonly rawRequestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly requestJson: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly responseJson: unknown
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint: string | null
  readonly roleTag?: string
  readonly usedHandles: readonly string[]
}

/** One rejected proof round: structured codes and the round's host-recorded exchanges (never bodies). */
export interface CodingProveRejection {
  readonly oracle: string
  readonly mode: string | null
  readonly round: 1 | 2
  readonly reasonCode: string
  readonly failedStage: string | null
  readonly probe: {
    readonly exchangeId: string
    readonly origin: string
    readonly method: string
    readonly path: string
  } | null
  readonly exchangeIds: readonly string[]
}

/** A round's (non-confirmed) settlement result as the diagnostics see it. */
export interface RejectedRoundResult {
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  readonly hint?: string | undefined
  /** 1-based script line of a script / compile error. */
  readonly errorLine?: number | undefined
}

export const probeExchangeOf = (exchanges: readonly RecordedProveExchange[]) =>
  exchanges.find(e => e.roleTag === 'probe') ?? exchanges.at(-1)

/** Structured rejection of one round: the probe-tagged (else last) host exchange names the rejected operation. */
export function roundRejection(
  input: ProofScriptInput,
  round: 1 | 2,
  r: RejectedRoundResult,
  exchanges: readonly RecordedProveExchange[],
): CodingProveRejection {
  const probe = probeExchangeOf(exchanges)
  return {
    oracle: input.oracle,
    mode: input.mode ?? null,
    round,
    reasonCode: r.reasonCode,
    failedStage: r.failedStage ?? null,
    probe: probe
      ? {
          exchangeId: probe.exchangeId,
          origin: probe.origin,
          method: probe.method,
          path: probe.pathAndQuery,
        }
      : null,
    exchangeIds: exchanges.map(e => e.exchangeId),
  }
}

type Clip = (text: string) => string

function clipperOf(onCounter: ((name: string) => void) | undefined): Clip {
  return text => {
    const c = clipUtf8(text, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
    if (c.clippedBytes === 0) return c.text
    onCounter?.('coding_prove.diagnostics_line_clipped')
    return `${c.text}… [+${c.clippedBytes} bytes]`
  }
}

/** Top-level key shape of a parsed JSON value: object keys, `[n]` for arrays, `[]` otherwise. */
function keyShapeOf(value: unknown): string {
  if (Array.isArray(value)) return `[${value.length}]`
  if (value !== null && typeof value === 'object') return `[${Object.keys(value).join(',')}]`
  return '[]'
}

/** The response header `name` (case-insensitive), `undefined` when absent. */
function headerOf(headers: Readonly<Record<string, string>>, name: string): string | undefined {
  const key = Object.keys(headers).find(k => k.toLowerCase() === name)
  return key === undefined ? undefined : headers[key]
}

/** Media subtype of the response `content-type` (`json`, `html`, `x-component`), `-` when absent. */
function mediaTypeOf(headers: Readonly<Record<string, string>>): string {
  const media = (headerOf(headers, 'content-type') ?? '').split(';')[0]!.trim()
  if (!media) return '-'
  const sub = media.split('/')[1] ?? media
  return sub.split('+').at(-1) ?? sub
}

/** Script-authored pathname (mint HANDLES, never minted plaintexts); the resolved path when unparseable. */
function scriptPathOf(ex: RecordedProveExchange): string {
  try {
    return new URL(ex.rawRequestUrl, ex.origin).pathname
  } catch {
    return ex.path
  }
}

/** Request JSON object keys (non-object bodies contribute none). */
function requestKeysOf(value: unknown): string[] {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? Object.keys(value)
    : []
}

const isJsonScalar = (v: unknown): boolean =>
  v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

const formatScalar = (v: unknown): string => (typeof v === 'string' ? JSON.stringify(v) : String(v))

/**
 * Scalar leaves of a JSON response body as `path=value` in breadth-first order (top-level code / message first,
 * nested paths after), stopping once the console line budget is filled (the trace line clip then counts it).
 */
function jsonLeavesOf(root: object): string {
  const budget = PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes
  const paths = new WeakMap<object, string>([[root, '']])
  const leaves: string[] = []
  let bytes = 0
  const walk = walkJsonBfs(root, node => {
    const base = paths.get(node) ?? ''
    for (const [key, value] of Object.entries(node)) {
      const path = base ? `${base}.${key}` : key
      if (value !== null && typeof value === 'object') {
        if (!paths.has(value)) paths.set(value, path)
        continue
      }
      if (!isJsonScalar(value)) continue
      const leaf = `${path}=${formatScalar(value)}`
      leaves.push(leaf)
      bytes += leaf.length + 2
      if (bytes >= budget) return true
    }
    return false
  })
  return `{${leaves.join(', ')}${walk.exhausted ? ', …walk_exhausted' : ''}}`
}

/** Collapsed response text; markup media drops tags first (`[^<>]` keeps the target-controlled scan linear). */
function plainTextOf(ex: RecordedProveExchange): string {
  const media = mediaTypeOf(ex.responseHeaders)
  const text =
    media === 'html' || media === 'xml'
      ? ex.responseBody.replace(/<[^<>]*>/g, ' ')
      : ex.responseBody
  const collapsed = text.replace(/\s+/g, ' ').trim()
  return collapsed ? JSON.stringify(collapsed) : ''
}

/** Response excerpt of any status: JSON scalar leaves, a JSON scalar, else the collapsed text (empty when none). */
function bodyExcerptOf(ex: RecordedProveExchange): string {
  const json = ex.responseJson
  if (json !== null && typeof json === 'object') {
    const leaves = jsonLeavesOf(json)
    return leaves === '{}' ? '' : leaves
  }
  return isJsonScalar(json) ? formatScalar(json) : plainTextOf(ex)
}

/**
 * Raw-wire tags of one exchange (` ct:"…" loc:"…" body:…`, each only when present), every value passed through
 * `wire` (the round's exact-value mint scrub, then credential-shape redaction) before the line clip.
 */
function wireTagsOf(ex: RecordedProveExchange, wire: (text: string) => string): string {
  const contentType = headerOf(ex.responseHeaders, 'content-type')?.trim()
  const location = headerOf(ex.responseHeaders, 'location')?.trim()
  const body = bodyExcerptOf(ex)
  return [
    contentType ? ` ct:${wire(JSON.stringify(contentType))}` : '',
    location ? ` loc:${wire(JSON.stringify(location))}` : '',
    body ? ` body:${wire(body)}` : '',
  ].join('')
}

/**
 * One compact line per exchange of a round. `scrub` is that round's exact-value mint scrub (minted plaintext ->
 * handle; the same scrubber as the round's console buffer and script-facing response frames), applied per exchange.
 */
export function traceOf(
  exchanges: readonly RecordedProveExchange[],
  clip: Clip,
  scrub: (text: string) => string,
): string[] {
  const wire = (text: string): string => redact(scrub(text))
  return exchanges.map((ex, i) => {
    const sentKeys = [...Object.keys(ex.query), ...requestKeysOf(ex.requestJson)]
    const line =
      `#${i + 1} ${ex.actorPersona} [${ex.roleTag ?? '-'}] ${ex.method} ${scriptPathOf(ex)} -> ` +
      `${ex.status} ${mediaTypeOf(ex.responseHeaders)} | sent:[${sentKeys.join(',')}] ` +
      `seen:${keyShapeOf(ex.responseJson)}${wireTagsOf(ex, wire)}`
    return clip(line)
  })
}

/** First step whose status (or presence) differs between a settled Round 1 and a rejected Round 2. */
export function roundDiffOf(
  r1: readonly RecordedProveExchange[],
  r2: readonly RecordedProveExchange[],
): ProofScriptRoundDiff | undefined {
  for (let i = 0; i < Math.max(r1.length, r2.length); i += 1) {
    const [a, b] = [r1[i], r2[i]]
    if (a && b && a.status === b.status) continue
    const at = b ?? a!
    return {
      step: i + 1,
      persona: at.actorPersona,
      method: at.method,
      path: scriptPathOf(at),
      r1Status: a?.status ?? null,
      r2Status: b?.status ?? null,
    }
  }
  return undefined
}

/**
 * Role tags each host settlement reads (`prove-host.ts` `settle*`); each entry lists the tags that satisfy it.
 * Untagged exchanges may still be inferred by the host, so `missing` is advisory, never a verdict.
 */
const SETTLEMENT_ROLE_TAGS: Readonly<Record<string, readonly (readonly string[])[]>> = {
  tenancy: [['victimSetup'], ['probe']],
  intra_tenant_rbac: [['probe'], ['privilegedControl', 'control']],
  // Same-exchange compute_expr settles on the minted handles alone (no role tag); `mode: 'stored'` reads `afterRead`.
  compute_expr: [],
  query_differential: [['baseline']],
  terminal: [],
}

const STORED_COMPUTE_EXPR_ROLE_TAGS: readonly (readonly string[])[] = [['afterRead']]

export function expectedRolesOf(
  oracle: string,
  exchanges: readonly RecordedProveExchange[],
  mode: string | undefined,
): ProofScriptExpectedRoles {
  const settlement = resolveOracleRoute(oracle)?.settlement ?? 'terminal'
  const table =
    settlement === 'compute_expr' && mode === 'stored'
      ? STORED_COMPUTE_EXPR_ROLE_TAGS
      : (SETTLEMENT_ROLE_TAGS[settlement] ?? [])
  const present = [...new Set(exchanges.flatMap(e => (e.roleTag ? [e.roleTag] : [])))]
  return {
    settlement,
    required: table.map(alts => alts.join('|')),
    present,
    missing: table.filter(alts => !alts.some(t => present.includes(t))).map(a => a.join('|')),
  }
}

/**
 * A path segment with an identifier SHAPE (structural, never a name/word match): it carries a digit and is either
 * all hex / digits / dashes (numeric ids, UUIDs, hex ids) or long enough to be an opaque token (cuid / slug-id),
 * which keeps short version prefixes (`v1`) out.
 */
function isIdLikeSegment(segment: string): boolean {
  return /\d/.test(segment) && (/^[0-9a-f-]+$/i.test(segment) || segment.length >= 8)
}

/**
 * Id-like segments of each script-authored request path that appear verbatim in the script text yet never
 * appeared in an earlier response of the same round (host mint handles are excluded: they are substituted).
 */
export function literalIdLintOf(
  script: string,
  exchanges: readonly RecordedProveExchange[],
): ProofScriptLiteralIdLint[] {
  const out: ProofScriptLiteralIdLint[] = []
  const reported = new Set<string>()
  exchanges.forEach((ex, i) => {
    const rawPath = scriptPathOf(ex)
    // Raw (still percent-encoded) segments: an id literal is compared exactly as the script wrote it.
    for (const segment of rawPath.split('/')) {
      if (!isIdLikeSegment(segment) || segment.startsWith('__KOVO_MINT_')) continue
      if (reported.has(segment) || !script.includes(segment)) continue
      if (exchanges.slice(0, i).some(prev => prev.responseBody.includes(segment))) continue
      reported.add(segment)
      out.push({ step: i + 1, segment, path: rawPath })
    }
  })
  return out
}

/** Settlement codes whose usual root cause is persona choreography (anonymous setup / probe, no peer tenant). */
const PERSONA_CHOREOGRAPHY_CODES: ReadonlySet<string> = new Set([
  'invalid_tenant_attribution',
  'unminted_or_untrusted_canary',
  'missing_cross_tenant_probe',
  'missing_host_victim_canary',
  'victim_canary_not_owner_sent',
  'victim_owner_not_tenant_attributed',
  'unminted_mutation_canary',
])

/** Configured run persona metadata the fix hint may name (ids + tenants only, never credentials). */
export interface ProvePersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly authenticated: boolean
}

/**
 * Append the configured authenticated personas (ids + tenants) to a rejected cross-tenant round when its code is a
 * persona-attribution failure or its `probe` tag sits on an unauthenticated exchange. Facts only: the role-slot
 * contract lives in `expectedRoles`; never carries tokens, cookies, or header values.
 */
export function withTenantPersonaHint<
  R extends {
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly hint?: string | undefined
  },
>(result: R, exchanges: readonly RecordedProveExchange[], personas: Iterable<ProvePersonaView>): R {
  if (result.confirmed) return result
  const probe = exchanges.find(e => e.roleTag === 'probe')
  const unauthProbe = probe !== undefined && probe.credentialFingerprint === null
  if (!unauthProbe && !PERSONA_CHOREOGRAPHY_CODES.has(result.reasonCode)) return result
  const authed = [...personas].filter(p => p.authenticated && p.tenant)
  const listed = authed.map(p => `${p.id} (tenant ${p.tenant})`).join(', ') || 'none'
  const tenants = new Set(authed.map(p => p.tenant)).size
  const peerNote =
    tenants < 2 ? '; no two authenticated personas in distinct tenants are configured' : ''
  const line = `persona fix (${result.reasonCode}): authenticated personas: ${listed}${peerNote}; anonymous is only the public control`
  return { ...result, hint: result.hint ? `${result.hint}\n${line}` : line }
}

/** One round's host-recorded facts the rejection diagnostics read. */
export interface RejectedRoundRecord {
  readonly exchanges: readonly RecordedProveExchange[]
  /** Distinct kinds of the round's host mint ledger (kinds only, never handles or plaintexts). */
  readonly mintKinds: readonly string[]
  /** The round's console buffer snapshot (already mint-scrubbed by that buffer). */
  readonly console: readonly string[]
  /** The round's exact-value mint scrub (`scrubMintedSecretsFromBody` bound to that round's state). */
  readonly scrub: (text: string) => string
}

/** Which round rejected: Round 2 only ever rejects after Round 1 settled, so it carries both records. */
export type RejectedProofRounds =
  | { readonly round: 1; readonly round1: RejectedRoundRecord }
  | {
      readonly round: 2
      readonly round1: RejectedRoundRecord
      readonly round2: RejectedRoundRecord
    }

export type RejectedProofRunContext = RejectedProofRounds & {
  readonly input: ProofScriptInput
  readonly result: RejectedRoundResult
  readonly notes: ReadonlyMap<string, ProveScriptNote>
  readonly onCounter: ((name: string) => void) | undefined
}

/**
 * A 3-part structured diagnostic of a failed `--prove`: the exact `code`, what the host `observed` (counts and
 * tags only, never bodies or secrets), what the oracle `expected`, and concrete `fix` lines.
 */
export interface ProveDiagnostic {
  readonly code: string
  readonly observed: string
  readonly expected: string
  readonly fix: readonly string[]
  /** 1-based script line the diagnostic points at (pre-flight lint / script errors). */
  readonly errorLine?: number
}

/** `[a:2,b:1]` histogram in first-seen order. */
function histogramOf(values: readonly string[]): string {
  const counts = new Map<string, number>()
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1)
  return `[${[...counts].map(([k, n]) => `${k}:${n}`).join(',')}]`
}

/** Host-recorded counts of one round (`exchanges=6, personas=[..], roles=[untagged:6], statuses=[200:6], ...`). */
function roundObservationOf(record: RejectedRoundRecord): string {
  const ex = record.exchanges
  return [
    `exchanges=${ex.length}`,
    `personas=${histogramOf(ex.map(e => e.actorPersona))}`,
    `roles=${histogramOf(ex.map(e => e.roleTag ?? 'untagged'))}`,
    `statuses=${histogramOf(ex.map(e => String(e.status)))}`,
    `mints=[${record.mintKinds.join(',')}]`,
  ].join(', ')
}

/** Fix lines derived from the structured rejection facts (never from reason-code text). */
function fixLinesOf(
  input: ProofScriptInput,
  r: RejectedRoundResult,
  roles: ProofScriptExpectedRoles,
  lint: readonly ProofScriptLiteralIdLint[],
  diff: ProofScriptRoundDiff | undefined,
): string[] {
  const lines = roles.missing.map(
    tag =>
      `tag the step that plays ${tag}: kovo.http(persona, 'METHOD /path', { role: '${tag.split('|')[0]}' })`,
  )
  for (const l of lint) {
    lines.push(
      `step ${l.step}: ${l.segment} is hard-coded; read it from this round's setup response instead`,
    )
  }
  if (diff) {
    lines.push(
      `Round 2 step ${diff.step} ${diff.method ?? ''} ${diff.path ?? ''} went ${diff.r1Status ?? '-'} -> ` +
        `${diff.r2Status ?? '-'}: create fresh state in every round (mint per round, no Round 1 ids)`,
    )
  }
  if (r.errorLine !== undefined) {
    lines.push(`fix script line ${r.errorLine} (errorSource), then re-run`)
  }
  if (lines.length === 0) lines.push(`supply the missing fact the hint names for ${r.reasonCode}`)
  lines.push(`re-run: kovo-run --prove ${input.oracle}${input.mode ? ` --mode ${input.mode}` : ''}`)
  return lines
}

/** The `hint`-embedded text of a `ProveDiagnostic`, each line clipped to the console line budget. */
function renderProveDiagnostic(d: ProveDiagnostic, clip: Clip): string {
  return [
    `diagnostic ${d.code}${d.errorLine !== undefined ? ` (line ${d.errorLine})` : ''}`,
    clip(`  recorded: ${d.observed}`),
    clip(`  expected: ${d.expected}`),
    ...d.fix.map((line, i) => clip(`  ${i === 0 ? 'fix:' : '    '} ${line}`)),
  ].join('\n')
}

/** Render a pre-flight `ProveDiagnostic` with the host's console line budget. */
export function renderPreflightDiagnostic(
  d: ProveDiagnostic,
  onCounter: ((name: string) => void) | undefined,
): string {
  return renderProveDiagnostic(d, clipperOf(onCounter))
}

/** The rejected `ProofScriptOutcome`: `hint` (result hint + notes + diagnostic) plus the structured fields. */
export function rejectedProofOutcome(ctx: RejectedProofRunContext): ProofScriptOutcome {
  const { input, result: r } = ctx
  const clip = clipperOf(ctx.onCounter)
  const rejecting = ctx.round === 2 ? ctx.round2 : ctx.round1
  const diff = ctx.round === 2 ? roundDiffOf(ctx.round1.exchanges, ctx.round2.exchanges) : undefined
  const lint = literalIdLintOf(input.script, rejecting.exchanges)
  const roles = expectedRolesOf(input.oracle, rejecting.exchanges, input.mode)
  const diagnostic = renderProveDiagnostic(
    {
      code: r.reasonCode,
      observed: `round ${ctx.round}: ${roundObservationOf(rejecting)}`,
      expected:
        `${roles.settlement} settlement; role tags [${roles.required.join(', ')}]; ` +
        `missing [${roles.missing.join(', ')}]`,
      fix: fixLinesOf(input, r, roles, lint, diff),
      ...(r.errorLine !== undefined ? { errorLine: r.errorLine } : {}),
    },
    clip,
  )
  const withDiagnostic = r.hint ? `${r.hint}\n${diagnostic}` : diagnostic
  const hint = withProveNotes(withDiagnostic, ctx.notes) ?? withDiagnostic
  const source = r.errorLine !== undefined ? input.script.split('\n')[r.errorLine - 1] : undefined
  return {
    confirmed: false,
    oracle: input.oracle,
    round: ctx.round,
    ...(r.pathTemplate ? { pathTemplate: r.pathTemplate } : {}),
    ...(r.failedStage ? { failedStage: r.failedStage } : {}),
    reasonCode: r.reasonCode,
    ...(r.errorClass ? { errorClass: r.errorClass } : {}),
    hint,
    trace: traceOf(rejecting.exchanges, clip, rejecting.scrub),
    ...(diff ? { roundDiff: diff } : {}),
    expectedRoles: roles,
    ...(lint.length > 0 ? { literalIdLint: lint } : {}),
    console: {
      round1: [...ctx.round1.console],
      round2: ctx.round === 2 ? [...ctx.round2.console] : [],
    },
    ...(r.errorLine !== undefined ? { errorLine: r.errorLine } : {}),
    ...(source !== undefined ? { errorSource: clip(source.trim()) } : {}),
  }
}
