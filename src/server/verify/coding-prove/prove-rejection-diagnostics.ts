/**
 * Structured rejection diagnostics for `CodingProveHost` proof scripts (`layer: verify`): pure formatters over the
 * host-recorded exchanges of a rejected `--prove` run, so the author can fix the script in one turn:
 *   - `trace`: one line per exchange of ANY status (`#1 persona [roleTag] METHOD path -> status subtype |
 *     sent:[keys] seen:[keys] ct:"…" loc:"…" body:…`), each scrubbed on its own by the round's exact-value mint
 *     scrub (plaintext -> handle) then credential-shape redaction;
 *   - `roundDiff`: Round 2 diverged from a settled Round 1 -> the first step whose status changed;
 *   - `expectedRoles` / `contract:`: the `ORACLE_SPEC_REGISTRY` mode contract (roles + synonyms, mints, params,
 *     anonymous control, arm chronology) checked against the rejecting round;
 *   - `literalIdLint`: id-like path segments hard-coded in the script that no earlier response returned;
 *   - `console` (both rounds, mint-scrubbed by the console buffer) and `errorLine` / `errorSource`;
 *   - `ProveDiagnosticV2` appended to `hint`: `recorded:` host counts (never values; `roleTags` = exchange
 *     annotations vs `actorRoles` = persona account roles, plus the anchor key behind a publicness veto),
 *     `expected:`, `contract:`, the bounded secret-free `wire:` diff (`prove-wire-diff.ts`), `verdict:`, and
 *     fact-derived `fix:` lines (omitted when the host holds no concrete correction).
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
import {
  ORACLE_SPEC_REGISTRY,
  premiseMintAlternatives,
  type OracleModeSpec,
  type RouteOracleSpec,
} from './oracle-spec-registry.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { ProveMintKind as HostMintKind, RoundLedgerMintKind } from './prove-round-state.ts'
import { withProveNotes, type ProveScriptNote } from './prove-sandbox-api.ts'
import {
  headerOf,
  type ProveStateDelta,
  proveWireDiffOf,
  renderProveWireDiff,
  scriptPathOf,
  type VisibilityLeaf,
  visibilityLeafOf,
  PUBLIC_ANCHOR_PIVOT,
} from './prove-wire-diff.ts'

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

/** Media subtype of the response `content-type` (`json`, `html`, `x-component`), `-` when absent. */
function mediaTypeOf(headers: Readonly<Record<string, string>>): string {
  const media = (headerOf(headers, 'content-type') ?? '').split(';')[0]!.trim()
  if (!media) return '-'
  const sub = media.split('/')[1] ?? media
  return sub.split('+').at(-1) ?? sub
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

/** The registry contract a rejected round is checked against (route spec + resolved script mode). */
type ResolvedContract =
  | { readonly kind: 'mode'; readonly spec: RouteOracleSpec; readonly mode: OracleModeSpec }
  | { readonly kind: 'mode_unresolved'; readonly spec: RouteOracleSpec }
  | { readonly kind: 'v8_family'; readonly name: string }
  | { readonly kind: 'unregistered'; readonly name: string }

/**
 * Resolve the `ORACLE_SPEC_REGISTRY` contract of `oracle` + `mode`: the explicit mode (or dialect id), else the
 * oracle name itself naming a mode (sub-oracle aliases), else the route default, else the route's only mode.
 */
function resolveContract(oracle: string, mode: string | undefined): ResolvedContract {
  const spec = resolveOracleRoute(oracle)?.spec
  const named = oracle.trim().toLowerCase()
  if (!spec) {
    const v8 = ORACLE_SPEC_REGISTRY.some(s => s.kind === 'v8_family' && s.canonicalName === named)
    return { kind: v8 ? 'v8_family' : 'unregistered', name: oracle }
  }
  const picked =
    (mode !== undefined
      ? spec.modes.find(m => m.mode === mode || m.dialectId === mode)
      : undefined) ??
    spec.modes.find(m => m.mode === named) ??
    spec.modes.find(m => m.mode === spec.defaultMode) ??
    (spec.modes.length === 1 ? spec.modes[0] : undefined)
  return picked ? { kind: 'mode', spec, mode: picked } : { kind: 'mode_unresolved', spec }
}

/** A role and the registry synonyms the settlement also reads (canonical first). */
const roleAltsOf = (mode: OracleModeSpec, role: string): readonly string[] => [
  role,
  ...(mode.roleAliases[role] ?? []),
]

/** One registry role slot: matched when any exchange carries the role or a registry synonym. */
interface RoleCheck {
  readonly role: string
  readonly alts: readonly string[]
  /** 1-based steps carrying the role (or a synonym). */
  readonly steps: readonly number[]
}

/** The first chronology inversion: a step of an earlier arm group recorded after a step of a later group. */
interface ChronologyInversion {
  readonly early: string
  readonly earlyStep: number
  readonly late: string
  readonly lateStep: number
}

/**
 * `contractChecklist`: the rejecting round checked against the resolved registry mode — required roles (with
 * synonyms) matched / missing, required host mints minted / missing (+ steps that sent any host handle), required
 * `kovo.args` params, the anonymous-control premise, and the first arm-chronology inversion. Advisory facts only.
 */
interface ContractChecklist {
  readonly contract: ResolvedContract
  readonly roles: readonly RoleCheck[]
  /** `kind`: the alternative actually minted (else the canonical premise); `alts`: every satisfying kind. */
  readonly mints: readonly {
    readonly kind: string
    readonly alts: readonly string[]
    readonly minted: boolean
  }[]
  readonly handleSteps: readonly number[]
  readonly params: readonly { readonly name: string; readonly supplied: boolean }[]
  /** `null` when the mode needs no anonymous control; else whether an unauthenticated step was recorded. */
  readonly anonControlRecorded: boolean | null
  readonly chronology: ChronologyInversion | null
}

function chronologyInversionOf(
  mode: OracleModeSpec,
  exchanges: readonly RecordedProveExchange[],
): ChronologyInversion | null {
  const stepsOf = (role: string): number[] =>
    exchanges.flatMap((e, i) =>
      e.roleTag && roleAltsOf(mode, role).includes(e.roleTag) ? [i + 1] : [],
    )
  const groups = mode.chronologyGroups
  for (let i = 0; i < groups.length; i += 1) {
    for (const early of groups[i]!) {
      const earlyLast = Math.max(0, ...stepsOf(early))
      for (const late of groups.slice(i + 1).flat()) {
        const lateFirst = Math.min(...stepsOf(late))
        if (earlyLast > lateFirst) return { early, earlyStep: earlyLast, late, lateStep: lateFirst }
      }
    }
  }
  return null
}

function contractChecklistOf(
  input: ProofScriptInput,
  record: RejectedRoundRecord,
): ContractChecklist {
  const contract = resolveContract(input.oracle, input.mode)
  const exchanges = record.exchanges
  const handleSteps = exchanges.flatMap((e, i) => (e.usedHandles.length > 0 ? [i + 1] : []))
  if (contract.kind !== 'mode') {
    const empty = { roles: [], mints: [], params: [], anonControlRecorded: null, chronology: null }
    return { contract, handleSteps, ...empty }
  }
  const { mode } = contract
  const args = input.args ?? {}
  const minted = scriptMintKindsOf(record.mintKinds)
  return {
    contract,
    roles: mode.requiredRoles.map(role => {
      const alts = roleAltsOf(mode, role)
      const steps = exchanges.flatMap((e, i) =>
        e.roleTag && alts.includes(e.roleTag) ? [i + 1] : [],
      )
      return { role, alts, steps }
    }),
    mints: mode.requiredMints.map(premise => {
      const alts = premiseMintAlternatives(premise)
      const hit = alts.find(k => minted.includes(k))
      return { kind: hit ?? premise, alts, minted: hit !== undefined }
    }),
    handleSteps,
    params: mode.requiredParams.map(p => ({ name: p.name, supplied: Object.hasOwn(args, p.name) })),
    anonControlRecorded: mode.requiresAnonControl
      ? exchanges.some(e => e.credentialFingerprint === null)
      : null,
    chronology: chronologyInversionOf(mode, exchanges),
  }
}

/** The `ProofScriptExpectedRoles` projection of a contract checklist (role slots as `canonical|synonym`). */
function expectedRolesOfChecklist(
  c: ContractChecklist,
  exchanges: readonly RecordedProveExchange[],
): ProofScriptExpectedRoles {
  const kind = c.contract.kind
  const settlement =
    kind === 'mode' || kind === 'mode_unresolved' ? c.contract.spec.settlement : 'terminal'
  return {
    settlement,
    required: c.roles.map(r => r.alts.join('|')),
    present: [...new Set(exchanges.flatMap(e => (e.roleTag ? [e.roleTag] : [])))],
    missing: c.roles.filter(r => r.steps.length === 0).map(r => r.alts.join('|')),
  }
}

/** Registry-derived role slots `oracle` + `mode` needs vs the tags `exchanges` carried (advisory, never a verdict). */
export function expectedRolesOf(
  oracle: string,
  exchanges: readonly RecordedProveExchange[],
  mode: string | undefined,
): ProofScriptExpectedRoles {
  const record = { exchanges, mintKinds: [], console: [], scrub: (t: string) => t }
  const checklist = contractChecklistOf({ oracle, script: '', ...(mode ? { mode } : {}) }, record)
  return expectedRolesOfChecklist(checklist, exchanges)
}

/**
 * The `kovo.mint(kind)` each ledger-only kind is a component of (`null`: host-minted, never a script mint).
 * Exhaustive over `RoundLedgerMintKind`, so a new composite ledger kind cannot silently read as "not minted".
 */
const LEDGER_MINT_SOURCE: Readonly<Record<RoundLedgerMintKind, HostMintKind | null>> =
  Object.freeze({
    mathBenign: 'mathChallenge',
    booleanBase: 'booleanPair',
    booleanTrue: 'booleanPair',
    booleanFalse: 'booleanPair',
    booleanOperandA: 'booleanOperands',
    booleanOperandEqual: 'booleanOperands',
    booleanOperandUnequal: 'booleanOperands',
    browserExecNonce: null,
  })

/** The script-level `kovo.mint` kinds behind a round's ledger kinds (composite components fold to their mint). */
function scriptMintKindsOf(ledgerKinds: readonly string[]): readonly string[] {
  const kinds = ledgerKinds.flatMap(k => {
    if (!Object.hasOwn(LEDGER_MINT_SOURCE, k)) return [k]
    const source = LEDGER_MINT_SOURCE[k as RoundLedgerMintKind]
    return source === null ? [] : [source]
  })
  return [...new Set(kinds)]
}

/** One-line rendering of the contract checklist (`contract <route>/<mode>: roles[..] mints[..] ...`). */
function renderContractChecklist(c: ContractChecklist): string {
  const ct = c.contract
  if (ct.kind === 'v8_family')
    return `contract ${ct.name}: kernel v8 family (no script role contract)`
  if (ct.kind === 'unregistered') return `contract ${ct.name}: no ORACLE_SPEC_REGISTRY entry`
  if (ct.kind === 'mode_unresolved') {
    return `contract ${ct.spec.canonicalName}: mode unresolved (one of ${ct.spec.modes.map(m => m.mode).join('|')})`
  }
  const roles = c.roles.map(r =>
    r.steps.length > 0
      ? `${r.alts.join('|')}:#${r.steps.join('+#')}`
      : `${r.alts.join('|')}:missing`,
  )
  const mints = c.mints.map(m => (m.minted ? `${m.kind}:minted` : `${m.alts.join('|')}:missing`))
  const params = c.params.map(p => `${p.name}:${p.supplied ? 'supplied' : 'missing'}`)
  const anon =
    c.anonControlRecorded === null ? 'n/a' : c.anonControlRecorded ? 'recorded' : 'not_recorded'
  const order = c.chronology
    ? `${c.chronology.early}(#${c.chronology.earlyStep}) after ${c.chronology.late}(#${c.chronology.lateStep})`
    : 'ok'
  return (
    `contract ${ct.spec.canonicalName}/${ct.mode.mode}: roles[${roles.join(',')}] ` +
    `mints[${mints.join(' ')}] handlesSent[${c.handleSteps.map(s => `#${s}`).join(',')}] ` +
    `params[${params.join(' ')}] anonControl:${anon} chronology:${order}`
  )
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

/**
 * Host-recorded counts of one round (`exchanges=6, personas=[..], roleTags=[untagged:6], statuses=[200:6], ...,
 * actorRoles=[..]`): `roleTags` are the script's exchange annotations, `actorRoles` the personas' account roles.
 */
function roundObservationOf(record: RejectedRoundRecord): string {
  const ex = record.exchanges
  const actorRoles = [...new Set(ex.map(e => `${e.actorPersona}=${e.actorRole ?? 'none'}`))]
  return [
    `exchanges=${ex.length}`,
    `personas=${histogramOf(ex.map(e => e.actorPersona))}`,
    `roleTags=${histogramOf(ex.map(e => e.roleTag ?? 'untagged'))}`,
    `statuses=${histogramOf(ex.map(e => String(e.status)))}`,
    `mints=[${scriptMintKindsOf(record.mintKinds).join(',')}]`,
    `actorRoles=[${actorRoles.join(',')}]`,
  ].join(', ')
}

/** Raw factual signal for the author's next move (never a forced stop). */
type ProveVerdictCategory = 'fix_script' | 'target_enforced_pivot' | 'wrong_oracle_pivot'

/**
 * `ProveDiagnosticV2`: the 3-part diagnostic plus the registry `contractChecklist`, the secret-free `wireDiff`
 * and a `verdictCategory`. `fix` is empty (and not rendered) when the host cannot establish a concrete correction.
 */
interface ProveDiagnosticV2 extends ProveDiagnostic {
  readonly contractChecklist: ContractChecklist
  /** Rendered, bounded wire diff (`''` when no section applies). */
  readonly wireDiff: string
  readonly verdictCategory: ProveVerdictCategory
}

/** Fix lines derived from the structured rejection facts (never from reason-code text). */
function fixLinesOf(
  input: ProofScriptInput,
  r: RejectedRoundResult,
  checklist: ContractChecklist,
  lint: readonly ProofScriptLiteralIdLint[],
  diff: ProofScriptRoundDiff | undefined,
  state: ProveStateDelta | null,
): string[] {
  const lines: string[] = []
  const ct = checklist.contract
  if (ct.kind === 'mode_unresolved') {
    lines.push(`pick the script mode: --mode ${ct.spec.modes.map(m => m.mode).join('|')}`)
  }
  for (const role of checklist.roles.filter(x => x.steps.length === 0)) {
    lines.push(
      `tag the step that plays ${role.alts.join('|')}: kovo.http(persona, 'METHOD /path', { role: '${role.role}' })`,
    )
  }
  for (const m of checklist.mints.filter(x => !x.minted)) {
    const mintCalls = m.alts.map(k => `kovo.mint('${k}')`).join(' or ')
    lines.push(`mint the premise: ${mintCalls} and send its handle(s) in this round`)
  }
  for (const p of checklist.params.filter(x => !x.supplied)) {
    lines.push(`supply args.${p.name} (read as kovo.args.${p.name})`)
  }
  if (checklist.chronology) {
    const c = checklist.chronology
    lines.push(`reorder arms: every ${c.early} step must be recorded before any ${c.late} step`)
  }
  if (state?.canaryMatch === 'substring_only') {
    lines.push(
      `afterRead carries the minted handle only inside a larger value at ${state.substringPath}: ` +
        'send the bare kovo.mint(...) handle as the whole field value',
    )
  }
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
  if (lines.length === 0) return lines
  lines.push(`re-run: kovo-run --prove ${input.oracle}${input.mode ? ` --mode ${input.mode}` : ''}`)
  return lines
}

/**
 * `fix_script` whenever the host holds a concrete script correction; else `wrong_oracle_pivot` (rendered with
 * `PUBLIC_ANCHOR_PIVOT`) when the kernel's publicness predicates flag an anchor key (public/shared, not tenant-
 * private), else `target_enforced_pivot` when the probe was denied (401 / 403 / 404); otherwise `fix_script`.
 */
function verdictCategoryOf(
  fix: readonly string[],
  visibility: VisibilityLeaf | null,
  probe: RecordedProveExchange | undefined,
): ProveVerdictCategory {
  if (fix.length > 0) return 'fix_script'
  if (visibility) return 'wrong_oracle_pivot'
  if (probe && [401, 403, 404].includes(probe.status)) return 'target_enforced_pivot'
  return 'fix_script'
}

/** The `hint`-embedded text of a `ProveDiagnostic`, each line clipped to the console line budget. */
function renderProveDiagnostic(
  d: ProveDiagnostic,
  clip: Clip,
  extra: readonly string[] = [],
): string {
  return [
    `diagnostic ${d.code}${d.errorLine !== undefined ? ` (line ${d.errorLine})` : ''}`,
    clip(`  recorded: ${d.observed}`),
    clip(`  expected: ${d.expected}`),
    ...extra.map(line => clip(`  ${line}`)),
    ...d.fix.map((line, i) => clip(`  ${i === 0 ? 'fix:' : '    '} ${line}`)),
  ].join('\n')
}

/** `ProveDiagnosticV2` rendering: the 3 parts plus `contract:`, `wire:` (when any) and `verdict:` lines. */
function renderProveDiagnosticV2(d: ProveDiagnosticV2, clip: Clip): string {
  return renderProveDiagnostic(d, clip, [
    `contract: ${renderContractChecklist(d.contractChecklist)}`,
    ...(d.wireDiff ? [`wire: ${d.wireDiff}`] : []),
    `verdict: ${d.verdictCategory === 'wrong_oracle_pivot' ? PUBLIC_ANCHOR_PIVOT : d.verdictCategory}`,
  ])
}

/** Render a pre-flight `ProveDiagnostic` with the host's console line budget. */
export function renderPreflightDiagnostic(
  d: ProveDiagnostic,
  onCounter: ((name: string) => void) | undefined,
): string {
  return renderProveDiagnostic(d, clipperOf(onCounter))
}

/** Role tags (canonical + registry synonyms) of `role` in the resolved mode; the bare role otherwise. */
const tagsOf = (c: ContractChecklist, role: string): readonly string[] =>
  c.contract.kind === 'mode' ? roleAltsOf(c.contract.mode, role) : [role]

function proveDiagnosticV2Of(
  ctx: RejectedProofRunContext,
  rejecting: RejectedRoundRecord,
  lint: readonly ProofScriptLiteralIdLint[],
  diff: ProofScriptRoundDiff | undefined,
  roles: ProofScriptExpectedRoles,
): ProveDiagnosticV2 {
  const { input, result: r } = ctx
  const checklist = contractChecklistOf(input, rejecting)
  const wireInput = {
    rejecting,
    settledRound1: ctx.round === 2 ? ctx.round1 : null,
    beforeTags: tagsOf(checklist, 'beforeRead'),
    afterTags: tagsOf(checklist, 'afterRead'),
    probeTags: tagsOf(checklist, 'probe'),
  }
  const wire = proveWireDiffOf(wireInput)
  const visibility =
    r.reasonCode === 'victim_anchor_public_or_shared'
      ? visibilityLeafOf(rejecting, tagsOf(checklist, 'victimSetup'))
      : null
  const veto = visibility
    ? `; publicness veto key: #${visibility.step}:${visibility.roleTag} ${visibility.side} ` +
      `${visibility.path} (${visibility.rendered})`
    : ''
  const fix = fixLinesOf(input, r, checklist, lint, diff, wire.stateDelta)
  const probe = rejecting.exchanges.find(
    e => e.roleTag !== undefined && wireInput.probeTags.includes(e.roleTag),
  )
  return {
    code: r.reasonCode,
    observed: `round ${ctx.round}: ${roundObservationOf(rejecting)}${veto}`,
    expected:
      `${roles.settlement} settlement; role tags [${roles.required.join(', ')}]; ` +
      `missing [${roles.missing.join(', ')}]`,
    fix,
    ...(r.errorLine !== undefined ? { errorLine: r.errorLine } : {}),
    contractChecklist: checklist,
    wireDiff: renderProveWireDiff(wire, wireInput, ctx.onCounter),
    verdictCategory: verdictCategoryOf(fix, visibility, probe),
  }
}

/** The rejected `ProofScriptOutcome`: `hint` (result hint + notes + diagnostic) plus the structured fields. */
export function rejectedProofOutcome(ctx: RejectedProofRunContext): ProofScriptOutcome {
  const { input, result: r } = ctx
  const clip = clipperOf(ctx.onCounter)
  const rejecting = ctx.round === 2 ? ctx.round2 : ctx.round1
  const diff = ctx.round === 2 ? roundDiffOf(ctx.round1.exchanges, ctx.round2.exchanges) : undefined
  const lint = literalIdLintOf(input.script, rejecting.exchanges)
  const roles = expectedRolesOf(input.oracle, rejecting.exchanges, input.mode)
  const v2 = proveDiagnosticV2Of(ctx, rejecting, lint, diff, roles)
  const diagnostic = renderProveDiagnosticV2(v2, clip)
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
