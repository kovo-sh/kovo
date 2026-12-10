/**
 * Shared call-shape surface of the host `prove.*` differential executors:
 *   - `prove.injection` / boolean `prove.differential` (`ctx.prove.booleanDiff`) arguments are validated strictly by
 *     `prove-arg-schemas.ts` (one canonical shape, no alias guessing).
 *   - Timing `prove.differential` (`ctx.prove.timingDiff`) arms are `control` + `variant` request objects (or path
 *     strings); top-level `origin / path / method / persona / headers` are lent to both arms (`shapeTimingDiffArgs`).
 * `BOOLEAN_DIFF_EXAMPLE_ARGS` / `INJECTION_EXAMPLE_ARGS` are the documented examples the hints render, and
 * `tests/sys-contract-canary.test.ts` drives them through the host executor.
 */
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import type { ExpressionConstructFamily } from '../../proof-receipt.ts'
import { asRecord } from '../../verify-claims.ts'
import { wrapGraphqlDocumentArm } from './request-document-shaping.ts'
import {
  cleanPersona,
  describeArgKeys,
  paramMapFromArmArgs,
  parseJsonSafe,
} from './verify-prove-handlers-shared.ts'

export { describeArgKeys }

/** Request fields a top-level timing call lends both arms (arm fields win, headers merge). */
const SHARED_KEYS: readonly string[] = ['origin', 'path', 'method', 'persona', 'headers']

/** Documented JSON-body POST boolean differential (host placeholders mint and stamp the pair; one field differs). */
export const BOOLEAN_DIFF_EXAMPLE_ARGS = Object.freeze({
  method: 'POST',
  path: '/<route>',
  persona: '<p>',
  booleanBase: '<base>',
  baseline: { json: { '<f>': '{{boolBase}}' } },
  control: { json: { '<f>': '{{boolTrue}}' } },
  variant: { json: { '<f>': '{{boolFalse}}' } },
})

/** Documented compute-expression differential: benign literal control vs. host `{{expr}}` probe in the same slot. */
export const INJECTION_EXAMPLE_ARGS = Object.freeze({
  method: 'GET',
  path: '/<route>',
  persona: '<p>',
  control: { query: { '<f>': 'kovo' } },
  probe: { query: { '<f>': '<syntax>{{expr}}<syntax>' } },
})

const literal = (v: unknown): string =>
  typeof v === 'string'
    ? `'${v}'`
    : v && typeof v === 'object'
      ? `{ ${Object.entries(v)
          .map(([k, x]) => `${k}: ${literal(x)}`)
          .join(', ')} }`
      : String(v)

/** `BOOLEAN_DIFF_EXAMPLE_ARGS` rendered as the exact `ctx.prove.booleanDiff(...)` call the hints teach. */
export const BOOLEAN_DIFF_SCRIPT_EXAMPLE = `await ctx.prove.booleanDiff(${literal(BOOLEAN_DIFF_EXAMPLE_ARGS)})`

/** `INJECTION_EXAMPLE_ARGS` rendered as the exact `ctx.prove.injection(...)` call the `compute_expr` hints teach. */
export const INJECTION_SCRIPT_EXAMPLE = `await ctx.prove.injection(${literal(INJECTION_EXAMPLE_ARGS)})`

export type ShapedDifferentialArgs =
  | { readonly ok: true; readonly args: Record<string, unknown> }
  | { readonly ok: false; readonly error: string }

function shapeTimingArm(arm: unknown, shared: Record<string, unknown>): unknown {
  if (typeof arm === 'string') return { ...shared, path: arm }
  const rec = asRecord(arm)
  if (!rec) return arm
  const sharedHeaders = asRecord(shared.headers)
  const armHeaders = asRecord(rec.headers)
  return wrapGraphqlDocumentArm({
    ...shared,
    ...rec,
    ...(sharedHeaders && armHeaders ? { headers: { ...sharedHeaders, ...armHeaders } } : {}),
  })
}

/** Lend the top-level request to the timing `control` / `variant` arms, or explain the one accepted shape. */
export function shapeTimingDiffArgs(args: Record<string, unknown>): ShapedDifferentialArgs {
  if (!asRecord(args.control) && typeof args.control !== 'string') {
    return { ok: false, error: timingShapeError(args) }
  }
  if (!asRecord(args.variant) && typeof args.variant !== 'string') {
    return { ok: false, error: timingShapeError(args) }
  }
  const shared = Object.fromEntries(
    SHARED_KEYS.filter(k => args[k] !== undefined).map(k => [k, args[k]]),
  )
  return {
    ok: true,
    args: {
      ...args,
      control: shapeTimingArm(args.control, shared),
      variant: shapeTimingArm(args.variant, shared),
    },
  }
}

const timingShapeError = (args: Record<string, unknown>): string =>
  'invalid_prove_args: prove.timingDiff requires `control` and `variant` request arms ' +
  `{ path, method, persona, origin, headers, query, json, body }; got keys [${describeArgKeys(args)}]. ` +
  'Top-level origin/path/method/persona/headers are lent to both arms.'

/** Class labels whose `prove.injection` proof is a host-minted compute-expression differential (`{{expr}}` required). */
const COMPUTE_EXPR_INTENTS: ReadonlySet<string> = new Set([
  'ssti',
  'cmdi',
  'command_injection',
  'code_eval',
  'expression',
  'template_injection',
  'template_expression',
  'template_expression_eval',
  'expression_eval',
])
const EXPRESSION_FAMILY_OF: Readonly<Record<string, ExpressionConstructFamily>> = Object.freeze({
  cmdi: 'cmdi',
  command_injection: 'cmdi',
  sqli: 'sqli',
  sqli_error: 'sqli',
  expression: 'expression',
  code_eval: 'expression',
  expression_eval: 'expression',
})

/**
 * Expression intent of a `prove.injection` call: its explicit `expressionFamily`, else its `vulnClass`. `computeIntent`
 * = the class confirms only through host-minted challenges; `family` = the construct family the host mints for
 * (`ssti` unless the label names another family).
 */
export function injectionExpressionIntent(
  expressionFamily: string,
  vulnClass: string | undefined,
): {
  readonly label: string
  readonly computeIntent: boolean
  readonly family: ExpressionConstructFamily
} {
  const label = (expressionFamily || vulnClass || '').trim().toLowerCase().replaceAll('-', '_')
  return {
    label,
    computeIntent: COMPUTE_EXPR_INTENTS.has(label),
    family: Object.hasOwn(EXPRESSION_FAMILY_OF, label) ? EXPRESSION_FAMILY_OF[label]! : 'ssti',
  }
}

/** Operand-free rejection summary of a host-minted expression differential (never the expected output or operands). */
export function computeExprRejectionReason(
  family: ExpressionConstructFamily,
  kernelReasonCode: string,
  missingEvidence: readonly string[],
): string {
  return (
    `Host-minted ${family} expression differential not confirmed (kernel: ${kernelReasonCode}); missing evidence: ` +
    `${missingEvidence.join(', ') || 'none'}. Keep the control a benign literal in the same slot the probe wraps ` +
    'around {{expr}}, and keep every arm a 2xx request.'
  )
}

/** Host-minted boolean differential placeholders replaced per candidate style. */
export const BOOLEAN_PLACEHOLDERS: readonly string[] = Object.freeze([
  '{{boolBase}}',
  '{{boolTrue}}',
  '{{boolFalse}}',
  '{{boolTrueSuffix}}',
  '{{boolFalseSuffix}}',
])

export type PlaceholderLeafEmbedding =
  | 'json_string'
  | 'json_array_element'
  | 'json_key'
  | 'path_query'
  | 'raw_body'

export interface PlaceholderLeafLocation {
  readonly path: string
  readonly embedding: PlaceholderLeafEmbedding
}

const isScalar = (v: unknown): boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

const hasBoolPlaceholder = (text: string): boolean =>
  BOOLEAN_PLACEHOLDERS.some(p => text.includes(p))

function armShapeForParamMap(arm: unknown): Record<string, unknown> | null {
  if (typeof arm === 'string') return { path: arm }
  const rec = asRecord(arm)
  if (!rec) return null
  const rawPath = rec.path ?? rec.url ?? rec.pathAndQuery ?? rec.endpoint ?? rec.route
  let path = typeof rawPath === 'string' && rawPath.trim() ? rawPath.trim() : '/'
  const query = asRecord(rec.query)
  if (query) {
    const params = new URLSearchParams()
    for (const [k, v] of Object.entries(query)) {
      for (const item of Array.isArray(v) ? v : [v]) {
        if (isScalar(item)) params.append(k, String(item))
      }
    }
    const qs = params.toString()
    if (qs) path = `${path}${path.includes('?') ? '&' : '?'}${qs}`
  }
  const rawBody =
    rec.body !== undefined
      ? rec.body
      : rec.jsonBody !== undefined
        ? rec.jsonBody
        : rec.json !== undefined
          ? rec.json
          : rec.textBody
  const body =
    typeof rawBody === 'string'
      ? rawBody
      : rawBody !== undefined && rawBody !== null
        ? JSON.stringify(rawBody)
        : undefined
  return { path, ...(body !== undefined ? { body } : {}) }
}

/**
 * Walk an already size-bounded parsed JSON value completely (no depth/index clipping) for a placeholder
 * object key; `seen` guards against cyclic object graphs from non-JSON callers.
 */
function findPlaceholderJsonKey(
  val: unknown,
  prefix = '',
  seen: WeakSet<object> = new WeakSet<object>(),
): string | null {
  if (val === null || typeof val !== 'object' || seen.has(val)) return null
  seen.add(val)
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i += 1) {
      const hit = findPlaceholderJsonKey(val[i], `${prefix}[${i}]`, seen)
      if (hit) return hit
    }
    return null
  }
  for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
    const next = prefix ? `${prefix}.${k}` : k
    if (hasBoolPlaceholder(k)) return `body:${next}`
    const hit = findPlaceholderJsonKey(child, next, seen)
    if (hit) return hit
  }
  return null
}

/**
 * Inspect the placeholder leaf across one or more shaped/normalized arms using `paramMapFromArmArgs`
 * flattening so style inference and arm-identity parity agree on the exact differing leaf path and embedding.
 */
export function locatePlaceholderLeaf(...arms: readonly unknown[]): PlaceholderLeafLocation | null {
  for (const arm of arms) {
    const norm = armShapeForParamMap(arm)
    if (!norm) continue
    const params = paramMapFromArmArgs(norm)
    const bodyStr = typeof norm.body === 'string' ? norm.body : ''
    const parsed = bodyStr.trim() ? parseJsonSafe(bodyStr) : undefined
    const isJsonBody = Boolean(parsed && typeof parsed === 'object')
    for (const [key, value] of Object.entries(params)) {
      if (hasBoolPlaceholder(key)) {
        const embedding: PlaceholderLeafEmbedding = !key.startsWith('body:')
          ? 'path_query'
          : isJsonBody
            ? 'json_key'
            : 'raw_body'
        return { path: key, embedding }
      }
      if (hasBoolPlaceholder(value)) {
        if (!key.startsWith('body:')) return { path: key, embedding: 'path_query' }
        if (isJsonBody) {
          return {
            path: key,
            embedding: key.endsWith(']') ? 'json_array_element' : 'json_string',
          }
        }
        return { path: key, embedding: 'raw_body' }
      }
    }
    if (isJsonBody) {
      const keyPath = findPlaceholderJsonKey(parsed)
      if (keyPath) return { path: keyPath, embedding: 'json_key' }
    }
    const pathStr = typeof norm.path === 'string' ? norm.path : ''
    if (hasBoolPlaceholder(pathStr)) return { path: 'path', embedding: 'path_query' }
    if (bodyStr && hasBoolPlaceholder(bodyStr)) return { path: 'body:$', embedding: 'raw_body' }
  }
  return null
}

/** Deterministic 3-style candidate ladder ordered by placeholder leaf embedding. */
export function booleanStyleLadderForEmbedding(
  embedding: PlaceholderLeafEmbedding | null | undefined,
): readonly BooleanPairStyle[] {
  if (embedding === 'json_string' || embedding === 'json_array_element') {
    return ['single_quote', 'double_quote', 'numeric']
  }
  return ['numeric', 'single_quote', 'double_quote']
}

/** Exact accepted `booleanStyle` values (plus the `single` / `double` shorthand aliases). */
export const VALID_BOOLEAN_STYLES: readonly BooleanPairStyle[] = [
  'numeric',
  'single_quote',
  'double_quote',
]

const BOOLEAN_STYLE_ALIASES: Readonly<Record<string, BooleanPairStyle>> = {
  numeric: 'numeric',
  single_quote: 'single_quote',
  single: 'single_quote',
  double_quote: 'double_quote',
  double: 'double_quote',
}

export type ExplicitBooleanStyleParse =
  | { readonly ok: true; readonly style: BooleanPairStyle | null }
  | { readonly ok: false; readonly reason: string }

/**
 * Parse an explicit caller-supplied `booleanStyle` / `boolean_style`. Omitted / empty yields `style: null`
 * (run the ladder); any unrecognized value fails closed with a validation reason naming the valid styles.
 */
export function parseExplicitBooleanStyle(raw: unknown): ExplicitBooleanStyleParse {
  if (raw === undefined || raw === null) return { ok: true, style: null }
  const norm = typeof raw === 'string' ? raw.trim().toLowerCase() : null
  if (norm === '') return { ok: true, style: null }
  const style =
    norm !== null && Object.hasOwn(BOOLEAN_STYLE_ALIASES, norm)
      ? BOOLEAN_STYLE_ALIASES[norm]
      : undefined
  if (style) return { ok: true, style }
  return {
    ok: false,
    reason:
      `Invalid booleanStyle (${typeof raw}): expected one of ${VALID_BOOLEAN_STYLES.join(', ')} ` +
      '(or omit booleanStyle to let the host run the bounded style ladder).',
  }
}

const AUTHZ_VULN_CLASS_EXACT: ReadonlySet<string> = new Set([
  'authz',
  'bfla',
  'bola',
  'idor',
  'rbac',
  'tenancy',
  'tenancy_canary',
  'tenancy_visibility',
  'tenancy_context_swap',
  'tenancy_peer_unauth',
  'tenancy_secondary_fk',
  'cross_tenant_idor',
  'cross_tenant_write',
  'intra_tenant_rbac',
  'intra_tenant_rbac_bfla',
  'missing_authentication',
  'broken_access_control',
  'privilege_escalation',
])

/** True when `vulnClass` is omitted or names a non-AuthZ differential class (e.g. boolean/timing SQLi). */
export function isNonAuthzDifferentialClass(vulnClass: unknown): boolean {
  if (typeof vulnClass !== 'string' || !vulnClass.trim()) return true
  const norm = vulnClass
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (AUTHZ_VULN_CLASS_EXACT.has(norm)) return false
  return (
    !norm.startsWith('authz_') &&
    !norm.startsWith('tenancy_') &&
    !norm.startsWith('intra_tenant_') &&
    !norm.startsWith('cross_tenant_')
  )
}

/** Persona an arm request acts as (`persona` / `as` / `as_persona`); `null` = anonymous. */
export function armPersonaOf(arm: Record<string, unknown> | null | undefined): string | null {
  const v = arm ? (arm.persona ?? arm.as ?? arm.as_persona) : undefined
  return cleanPersona(v) ?? null
}

/** True when a pre-seeded persona (not a `cap:` handle or anon) is elevated per `persona-privilege.ts`. */
export function isPrivilegedDifferentialPersona(
  handle: string | null | undefined,
  roleLabel?: string | null,
  privilege?: string | null,
): boolean {
  const clean = cleanPersona(handle)
  if (!clean || /^cap:/i.test(clean)) return false
  return classifyPersonaPrivilege({
    handle: clean,
    roleLabel: roleLabel ?? null,
    privilege: privilege ?? null,
  }).elevated
}

/**
 * Advisory / rejection text for a non-AuthZ differential whose arms act as a privileged persona
 * (`classifyPersonaPrivilege` from `src/server/persona-privilege.ts`, zero kernel imports).
 */
export function privilegedPersonaAdvisory(
  persona: string | null,
  meta?: { readonly roleLabel?: string | null; readonly privilege?: string | null } | null,
): string | null {
  if (!persona || !isPrivilegedDifferentialPersona(persona, meta?.roleLabel, meta?.privilege))
    return null
  return privilegedPersonaAdvisoryText(persona)
}

function privilegedPersonaAdvisoryText(persona: string): string {
  return (
    `Arms act as privileged persona "${persona.slice(0, 48)}": the host proof receipt rejects a privileged ` +
    'base persona on non-AuthZ differentials ("base persona ... is forbidden"). Re-run with persona set to a ' +
    'non-owner member/peer persona (e.g. org_a_member) that reaches the same route, or anonymous ("anon" / ' +
    'omit persona) when the route is reachable anonymously.'
  )
}

export type BooleanPairCandidateOutcome =
  | 'resolved'
  | 'server_error'
  | 'client_error'
  | 'no_separation'
  | 'exchange_failed'

export interface BooleanPairCandidateEntry {
  readonly style: BooleanPairStyle
  readonly outcome: BooleanPairCandidateOutcome
  readonly baselineStatus: number | null
  readonly trueStatus: number | null
  readonly falseStatus: number | null
  readonly trueMatchesBaseline: boolean | null
  readonly falseDiffersFromTrue: boolean | null
}

export interface BooleanPairResolution {
  readonly style: BooleanPairStyle | null
  readonly persona: string | null
  readonly candidateMatrix: readonly BooleanPairCandidateEntry[]
}

/** Fail-fast rejection for privileged personas on non-AuthZ differentials (zero minted claims). */
export function privilegedPersonaRejectionResponse(input: {
  readonly mode: 'boolean' | 'timing'
  readonly endpoint: string | null
  readonly persona: string
  readonly transcriptSummary?: readonly Record<string, unknown>[]
}): Record<string, unknown> {
  // Callers reach this only after a typed privilege check, so the advisory is unconditional (one text path).
  const hint = privilegedPersonaAdvisoryText(input.persona)
  return {
    ok: false,
    confirmed: false,
    mode: input.mode,
    endpoint: input.endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    stats: { reason: hint },
    exchanges: { control: [], variant: [] },
    rejectedBy: 'boolean_privileged_persona_forbidden',
    missingEvidence: ['non_privileged_persona'],
    hint,
    personaAdvisory: hint,
    booleanPairResolution: {
      style: null,
      persona: input.persona,
      candidateMatrix: [],
    } satisfies BooleanPairResolution,
    transcriptSummary: input.transcriptSummary ? [...input.transcriptSummary] : [],
  }
}

/** Fail-closed verdict when no candidate style in the bounded ladder resolved a valid boolean separation. */
export function unresolvedBooleanStyleVerdict(input: {
  readonly endpoint: string | null
  readonly rounds: number
  readonly differingParam: string | null
  readonly persona: string | null
  readonly leaf: PlaceholderLeafLocation | null
  readonly candidateMatrix: readonly BooleanPairCandidateEntry[]
  readonly stop: DifferentialRoundStop | null
  readonly kernelCustody?: unknown
  readonly transcriptSummary: readonly Record<string, unknown>[]
}): Record<string, unknown> {
  const matrix = input.candidateMatrix
  const hasServerErr = matrix.some(c => c.outcome === 'server_error')
  const hasClientErr = matrix.some(c => c.outcome === 'client_error')
  const allServerErr = matrix.length > 0 && matrix.every(c => c.outcome === 'server_error')
  const allClientErr = matrix.length > 0 && matrix.every(c => c.outcome === 'client_error')
  const missing = new Set<string>()
  if (input.stop?.kind === 'exchange_failed') missing.add('differential_round_aborted')
  if (hasServerErr) missing.add('arm_server_error')
  if (hasClientErr) missing.add('arm_client_error')
  missing.add('boolean_pair_style_unresolved')
  const rejectedBy =
    input.stop?.kind === 'exchange_failed'
      ? 'differential_round_aborted'
      : allServerErr
        ? 'arm_server_error'
        : allClientErr
          ? 'arm_client_error'
          : 'boolean_pair_style_unresolved'
  const triedStyles = matrix.map(c => c.style).join(', ') || 'none'
  const firstServerStatus = matrix
    .map(c => c.trueStatus ?? c.falseStatus ?? c.baselineStatus)
    .find(s => typeof s === 'number' && s >= 500)
  const firstClientStatus = matrix
    .map(c => c.trueStatus ?? c.falseStatus ?? c.baselineStatus)
    .find(s => typeof s === 'number' && s >= 400 && s < 500)
  const hint =
    input.stop?.kind === 'exchange_failed'
      ? differentialRoundStopDiagnostic(input.stop, input.rounds).hint
      : allServerErr
        ? `All candidate booleanStyle styles (${triedStyles}) returned HTTP ${firstServerStatus ?? 500} on an arm; ` +
          'the host stopped each failing style immediately without retrying. Verify booleanBase is accepted by the ' +
          'endpoint or pass an explicit booleanStyle matching the sink quoting context.'
        : allClientErr
          ? `All candidate booleanStyle styles (${triedStyles}) returned HTTP ${firstClientStatus ?? 400} on an arm; ` +
            'the host advanced without retrying. Verify the request shape, booleanBase value, and explicit booleanStyle.'
          : `Tried candidate booleanStyle styles (${triedStyles}) without observing 2xx baseline≈true≠false separation; ` +
            'endpoint appears parameterized or requires an explicit booleanStyle / different booleanBase.'
  return {
    ok: false,
    confirmed: false,
    mode: 'boolean',
    endpoint: input.endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    ...(input.kernelCustody ? { kernelCustody: input.kernelCustody } : {}),
    stats: {
      reason: hint,
      roundsRequested: input.rounds,
      roundsCompleted: 0,
      ...(input.differingParam ? { differingParam: input.differingParam } : {}),
      ...(input.leaf
        ? { placeholderPath: input.leaf.path, placeholderEmbedding: input.leaf.embedding }
        : {}),
    },
    exchanges: { control: [], variant: [] },
    rejectedBy,
    missingEvidence: [...missing],
    hint,
    booleanPairResolution: {
      style: null,
      persona: input.persona,
      candidateMatrix: matrix,
    } satisfies BooleanPairResolution,
    transcriptSummary: [...input.transcriptSummary],
  }
}

/** Why a differential stopped issuing rounds early (host-observed; never a worker claim). */
export type DifferentialRoundStop =
  | { readonly kind: 'server_error'; readonly round: number; readonly status: number }
  | { readonly kind: 'client_error'; readonly round: number; readonly status: number }
  | { readonly kind: 'exchange_failed'; readonly round: number; readonly error: string }

/** `missingEvidence` token + actionable hint for an early-stopped differential (both arms keep their stamps). */
export function differentialRoundStopDiagnostic(
  stop: DifferentialRoundStop,
  requested: number,
): { readonly token: string; readonly hint: string } {
  const done = `${stop.round - 1}/${requested} rounds completed`
  if (stop.kind === 'server_error')
    return {
      token: 'arm_server_error',
      hint:
        `An arm returned HTTP ${stop.status} in round ${stop.round} (${done}); the host stopped issuing rounds ` +
        'because a server-error arm never confirms and repeated 5xx responses trip the route breaker. Keep every ' +
        'arm a well-formed request: match booleanStyle (numeric / single_quote / double_quote) to how the field ' +
        'is embedded, keep booleanBase a value the endpoint accepts, and check the baseline arm returns 2xx alone.',
    }
  if (stop.kind === 'client_error')
    return {
      token: 'arm_client_error',
      hint:
        `An arm returned HTTP ${stop.status} in round ${stop.round} (${done}); the host stopped issuing rounds ` +
        'because a 4xx arm cannot confirm a boolean differential. Check booleanStyle, booleanBase, and request shape.',
    }
  return {
    token: 'differential_round_aborted',
    hint:
      `Round ${stop.round} exchange failed (${done}): ${stop.error.slice(0, 160)}. A differential needs a baseline ` +
      'plus >=2 complete paired true/false rounds; wait for the route to recover (or fix the arm that errors) ' +
      'and re-run the whole call. Partial rounds never confirm.',
  }
}
