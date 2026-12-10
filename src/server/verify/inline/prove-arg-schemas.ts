/**
 * Strict canonical argument schemas for `prove.injection` (`ctx.prove.injection`) and the boolean
 * `prove.differential` (`ctx.prove.booleanDiff`). One accepted shape per call, no alias guessing:
 *   - Request arms are objects with exactly the fields `path, method, persona, origin, headers, query, json, body`.
 *     Top-level `path / method / persona / origin / headers` are lent to every arm (arm fields win, headers merge).
 *   - `prove.injection`: `control` + `probe` arms (benign literal vs host `{{expr}}` / `{{operandA}}` / `{{operandB}}`).
 *   - `prove.booleanDiff`: explicit `control` + `variant` (+ optional `baseline`) arms, OR one concrete `template` arm
 *     plus a `slot` path decoded through `BidirectionalSlotCodec` (`query.<key>` or JSON `body.<path>` leaves).
 * Unknown fields, bare-string / bare-body arms, percent-encoded placeholders and URL fragments fail with a 1-line
 * `invalid_prove_args` message naming the canonical fields, plus a canonical call example. Accepted arms still pass
 * the host custody invariants (`checkArmIdentityParity`, `verifyBooleanArmBaseParity`, `encodeQueryHashInPath`).
 */
import {
  verifyBooleanArmBaseParity,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import type { ExpressionConstructFamily } from '../../proof-receipt.ts'
import { BidirectionalSlotCodec, type SlotTree } from '../../protocol/slot-codec.ts'
import {
  checkArmIdentityParity,
  normalizeArmTarget,
  paramMapFromArmArgs,
} from './verify-prove-handlers-shared.ts'

export type ProveArgSchemaResult<T> =
  | { readonly ok: true; readonly canonical: T }
  | {
      readonly ok: false
      readonly code: 'invalid_prove_args'
      readonly message: string
      readonly canonicalExample: string
    }

export type ProveQueryScalar = string | number | boolean
export type ProveQueryValue = ProveQueryScalar | readonly ProveQueryScalar[]

export type ProveArmBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'text'; readonly value: string }

export interface CanonicalProveArm {
  readonly origin: string | null
  readonly path: string
  readonly method: string
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
  readonly query: Readonly<Record<string, ProveQueryValue>>
  readonly body: ProveArmBody
}

export interface CanonicalInjectionArgs {
  readonly control: CanonicalProveArm
  readonly probe: CanonicalProveArm
  /** The single flattened parameter (`paramMapFromArmArgs` key) where control and probe differ. */
  readonly differingParam: string
  readonly vulnClass: string | null
  readonly expressionFamily: ExpressionConstructFamily | null
  readonly session: string | null
  readonly message: string | null
}

export interface CanonicalBooleanDiffArgs {
  readonly source: 'arms' | 'template_slot'
  readonly baseline: CanonicalProveArm | null
  readonly control: CanonicalProveArm
  readonly variant: CanonicalProveArm
  readonly differingParam: string
  readonly booleanBase: string | null
  readonly booleanStyle: BooleanPairStyle | null
  readonly rounds: number | null
  readonly minSimilarityDelta: number | null
  readonly minDeltaTokens: number | null
  readonly maxSimilarity: number | null
  readonly vulnClass: string | null
  readonly session: string | null
  readonly message: string | null
}

export const INJECTION_CANONICAL_EXAMPLE =
  "await ctx.prove.injection({ method: 'GET', path: '/<route>', persona: '<p>', " +
  "control: { query: { '<f>': 'kovo' } }, probe: { query: { '<f>': '<syntax>{{expr}}<syntax>' } } })"

export const BOOLEAN_DIFF_CANONICAL_EXAMPLE =
  "await ctx.prove.booleanDiff({ method: 'POST', path: '/<route>', persona: '<p>', booleanBase: '<base>', " +
  "baseline: { json: { '<f>': '{{boolBase}}' } }, control: { json: { '<f>': '{{boolTrue}}' } }, " +
  "variant: { json: { '<f>': '{{boolFalse}}' } } }) | template form: { method: 'GET', path: '/<route>', " +
  "template: { query: { '<f>': '<base>' } }, slot: 'query.<f>' }"

const ARM_FIELDS: readonly string[] = Object.freeze([
  'path',
  'method',
  'persona',
  'origin',
  'headers',
  'query',
  'json',
  'body',
])
const SHARED_FIELDS: readonly string[] = Object.freeze([
  'path',
  'method',
  'persona',
  'origin',
  'headers',
])
const INJECTION_FIELDS: readonly string[] = Object.freeze([
  'control',
  'probe',
  ...SHARED_FIELDS,
  'vulnClass',
  'expressionFamily',
  'session',
  'message',
])
const BOOLEAN_DIFF_FIELDS: readonly string[] = Object.freeze([
  'mode',
  'control',
  'variant',
  'baseline',
  'template',
  'slot',
  ...SHARED_FIELDS,
  'booleanBase',
  'booleanStyle',
  'rounds',
  'minSimilarityDelta',
  'minDeltaTokens',
  'maxSimilarity',
  'vulnClass',
  'session',
  'message',
])
const EXPR_TOKENS: readonly string[] = Object.freeze(['{{expr}}', '{{operandA}}', '{{operandB}}'])
const BOOL_TOKENS: readonly string[] = Object.freeze([
  '{{boolBase}}',
  '{{boolTrue}}',
  '{{boolFalse}}',
  '{{boolTrueSuffix}}',
  '{{boolFalseSuffix}}',
])
const EXPRESSION_FAMILIES: readonly ExpressionConstructFamily[] = Object.freeze([
  'ssti',
  'cmdi',
  'sqli',
  'expression',
])
const BOOLEAN_STYLES: readonly BooleanPairStyle[] = Object.freeze([
  'numeric',
  'single_quote',
  'double_quote',
])

const codec = new BidirectionalSlotCodec()

class InvalidProveArgs extends Error {}

const invalid = (message: string): InvalidProveArgs => new InvalidProveArgs(message)

/** Run a schema body; only `InvalidProveArgs` becomes a typed rejection, every other error propagates. */
function runSchema<T>(op: string, example: string, body: () => T): ProveArgSchemaResult<T> {
  try {
    return { ok: true, canonical: body() }
  } catch (err) {
    if (!(err instanceof InvalidProveArgs)) throw err
    return {
      ok: false,
      code: 'invalid_prove_args',
      message: `${op}: ${err.message}`.replace(/[\r\n]+/g, ' '),
      canonicalExample: example,
    }
  }
}

const plainRecord = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

const isQueryScalar = (v: unknown): v is ProveQueryScalar =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v)) || typeof v === 'boolean'

const describeValue = (v: unknown): string =>
  v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v

function rejectUnknownFields(
  rec: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const unknown = Object.keys(rec).find(k => rec[k] !== undefined && !allowed.includes(k))
  if (unknown === undefined) return
  throw invalid(
    `unknown field ${JSON.stringify(unknown)} in ${label}; canonical fields: ${allowed.join(', ')}`,
  )
}

function optionalString(raw: unknown, label: string): string | null {
  if (raw === undefined) return null
  if (typeof raw !== 'string' || !raw.trim()) {
    throw invalid(`${label} must be a non-empty string, got ${describeValue(raw)}`)
  }
  return raw.trim()
}

function optionalNumber(raw: unknown, label: string, integer: boolean): number | null {
  if (raw === undefined) return null
  const ok =
    typeof raw === 'number' && (integer ? Number.isInteger(raw) && raw > 0 : Number.isFinite(raw))
  if (!ok) throw invalid(`${label} must be a ${integer ? 'positive integer' : 'finite number'}`)
  return raw
}

function oneOf<T extends string>(raw: unknown, allowed: readonly T[], label: string): T | null {
  if (raw === undefined) return null
  const hit = allowed.find(v => v === raw)
  if (hit === undefined) throw invalid(`${label} must be exactly one of ${allowed.join(', ')}`)
  return hit
}

/** Encode `#` as `%23` inside the query part (`?` before `#`) so URL parsing never truncates a probe at a fragment. */
export function encodeQueryHashInPath(path: string): string {
  const q = path.indexOf('?')
  if (q < 0) return path
  const head = path.slice(0, q + 1)
  return (
    head +
    path
      .slice(q + 1)
      .split('#')
      .join('%23')
  )
}

function pathQueryKeys(path: string): Set<string> {
  const q = path.indexOf('?')
  return new Set(q < 0 ? [] : new URLSearchParams(path.slice(q + 1)).keys())
}

function parsePath(raw: unknown, label: string): string | null {
  if (raw === undefined) return null
  if (typeof raw !== 'string' || !raw.startsWith('/')) {
    throw invalid(`${label} must be a string starting with '/' (put scheme+host in origin)`)
  }
  const q = raw.indexOf('?')
  const hash = raw.indexOf('#')
  if (hash >= 0 && (q < 0 || hash < q)) {
    throw invalid(`${label} contains a URL fragment '#'; fragments are never sent`)
  }
  return encodeQueryHashInPath(raw)
}

function parseMethod(raw: unknown, label: string): string | null {
  if (raw === undefined) return null
  if (typeof raw !== 'string' || !/^[A-Za-z]+$/.test(raw.trim())) {
    throw invalid(`${label} must be an HTTP method token such as GET or POST`)
  }
  return raw.trim().toUpperCase()
}

function parseOrigin(raw: unknown, label: string): string | null {
  if (raw === undefined) return null
  if (typeof raw !== 'string' || !/^https?:\/\/[^/?#\s]+$/i.test(raw)) {
    throw invalid(`${label} must be a scheme+host origin like https://host:port with no path`)
  }
  return raw
}

function parseHeaders(raw: unknown, label: string): Record<string, string> {
  if (raw === undefined) return {}
  const rec = plainRecord(raw)
  const bad = rec ? Object.entries(rec).find(([k, v]) => !k.trim() || typeof v !== 'string') : null
  if (!rec || bad)
    throw invalid(`${label} must be an object of non-empty header names to string values`)
  return { ...(rec as Record<string, string>) }
}

function parseQuery(raw: unknown, label: string): Record<string, ProveQueryValue> {
  if (raw === undefined) return {}
  const rec = plainRecord(raw)
  if (!rec)
    throw invalid(`${label} must be an object of param names to scalar or scalar-array values`)
  for (const [k, v] of Object.entries(rec)) {
    const ok = isQueryScalar(v) || (Array.isArray(v) && v.every(isQueryScalar))
    if (!ok) throw invalid(`${label}.${k} must be a string, number, boolean, or an array of them`)
  }
  return { ...(rec as Record<string, ProveQueryValue>) }
}

function parseBody(rec: Record<string, unknown>, label: string): ProveArmBody {
  if (rec.json !== undefined && rec.body !== undefined) {
    throw invalid(`${label} sets both json and body; send exactly one body carrier`)
  }
  if (rec.json !== undefined) {
    if (rec.json === null || typeof rec.json !== 'object') {
      throw invalid(`${label}.json must be an object or array; use body for raw text`)
    }
    return { kind: 'json', value: rec.json }
  }
  if (rec.body !== undefined) {
    if (typeof rec.body !== 'string') {
      throw invalid(`${label}.body must be a raw string; send structured payloads as json`)
    }
    return { kind: 'text', value: rec.body }
  }
  return { kind: 'none' }
}

interface SharedRequest {
  readonly path: string | null
  readonly method: string | null
  readonly persona: string | null
  readonly origin: string | null
  readonly headers: Record<string, string>
}

function parseShared(args: Record<string, unknown>): SharedRequest {
  return {
    path: parsePath(args.path, 'path'),
    method: parseMethod(args.method, 'method'),
    persona: optionalString(args.persona, 'persona'),
    origin: parseOrigin(args.origin, 'origin'),
    headers: parseHeaders(args.headers, 'headers'),
  }
}

function parseArm(raw: unknown, label: string, shared: SharedRequest): CanonicalProveArm {
  const rec = plainRecord(raw)
  if (!rec) {
    throw invalid(
      `${label} must be a request object { ${ARM_FIELDS.join(', ')} }, got ${describeValue(raw)}`,
    )
  }
  rejectUnknownFields(rec, ARM_FIELDS, label)
  const path = parsePath(rec.path, `${label}.path`) ?? shared.path
  if (path === null) throw invalid(`${label}.path is missing; set path on the arm or at top level`)
  const query = parseQuery(rec.query, `${label}.query`)
  const clash = Object.keys(query).find(k => pathQueryKeys(path).has(k))
  if (clash !== undefined) {
    throw invalid(`${label} sets query param ${JSON.stringify(clash)} in both path and query`)
  }
  return {
    origin: parseOrigin(rec.origin, `${label}.origin`) ?? shared.origin,
    path,
    method: parseMethod(rec.method, `${label}.method`) ?? shared.method ?? 'GET',
    persona: optionalString(rec.persona, `${label}.persona`) ?? shared.persona,
    headers: { ...shared.headers, ...parseHeaders(rec.headers, `${label}.headers`) },
    query,
    body: parseBody(rec, label),
  }
}

function collectStrings(value: unknown, out: string[], seen: WeakSet<object>): void {
  if (typeof value === 'string') {
    out.push(value)
    return
  }
  if (value === null || typeof value !== 'object' || seen.has(value)) return
  seen.add(value)
  for (const [k, child] of Object.entries(value)) {
    out.push(k)
    collectStrings(child, out, seen)
  }
}

/** Placeholders are matched verbatim; a percent-encoded `%7B%7Bexpr%7D%7D` never reaches host rendering. */
function rejectEncodedPlaceholders(
  arm: CanonicalProveArm,
  label: string,
  tokens: readonly string[],
): void {
  const strings: string[] = [arm.path]
  collectStrings({ headers: arm.headers, query: arm.query, body: arm.body }, strings, new WeakSet())
  for (const s of strings) {
    const decoded = s.replace(/%7b/gi, '{').replace(/%7d/gi, '}')
    const token = tokens.find(t => decoded.includes(t) && !s.includes(t))
    if (token !== undefined) {
      throw invalid(
        `${label} carries a percent-encoded ${token}; write the raw placeholder and pass params as a query object`,
      )
    }
  }
}

/** Canonical arm -> the request record `normalizeArmTarget` / the HTTP broker accept. */
export function canonicalArmRequest(arm: CanonicalProveArm): Record<string, unknown> {
  return {
    ...(arm.origin !== null ? { origin: arm.origin } : {}),
    path: arm.path,
    method: arm.method,
    ...(arm.persona !== null ? { persona: arm.persona } : {}),
    ...(Object.keys(arm.headers).length > 0 ? { headers: { ...arm.headers } } : {}),
    ...(Object.keys(arm.query).length > 0 ? { query: { ...arm.query } } : {}),
    ...(arm.body.kind === 'json' ? { json: arm.body.value } : {}),
    ...(arm.body.kind === 'text' ? { body: arm.body.value } : {}),
  }
}

const normalizedArm = (defaultOrigin: string | undefined, arm: CanonicalProveArm) =>
  normalizeArmTarget(defaultOrigin, canonicalArmRequest(arm))

/** Host arm identity parity over canonical arms; returns the single differing flattened parameter. */
function requireArmIdentity(
  defaultOrigin: string | undefined,
  a: CanonicalProveArm,
  b: CanonicalProveArm,
  pair: string,
): string {
  const parity = checkArmIdentityParity(
    defaultOrigin,
    normalizedArm(defaultOrigin, a),
    normalizedArm(defaultOrigin, b),
  )
  if (parity.ok) return parity.differingParam
  throw invalid(
    `arm identity parity (${pair}): ${parity.reason}; keep every field identical except the one injected slot`,
  )
}

/** Validate a `prove.injection` call into canonical `control` / `probe` arms that pass arm identity parity. */
export function validateInjectionArgs(
  rawArgs: Record<string, unknown>,
  defaultOrigin: string | undefined,
): ProveArgSchemaResult<CanonicalInjectionArgs> {
  return runSchema('prove.injection', INJECTION_CANONICAL_EXAMPLE, () => {
    rejectUnknownFields(rawArgs, INJECTION_FIELDS, 'prove.injection args')
    if (rawArgs.control === undefined || rawArgs.probe === undefined) {
      throw invalid(
        'requires both control and probe request arms (benign literal vs {{expr}} slot)',
      )
    }
    const shared = parseShared(rawArgs)
    const control = parseArm(rawArgs.control, 'control', shared)
    const probe = parseArm(rawArgs.probe, 'probe', shared)
    rejectEncodedPlaceholders(control, 'control', EXPR_TOKENS)
    rejectEncodedPlaceholders(probe, 'probe', EXPR_TOKENS)
    return {
      control,
      probe,
      differingParam: requireArmIdentity(defaultOrigin, control, probe, 'control vs probe'),
      vulnClass: optionalString(rawArgs.vulnClass, 'vulnClass'),
      expressionFamily: oneOf(rawArgs.expressionFamily, EXPRESSION_FAMILIES, 'expressionFamily'),
      session: optionalString(rawArgs.session, 'session'),
      message: optionalString(rawArgs.message, 'message'),
    }
  })
}

function parseBooleanBase(raw: unknown): string | null {
  if (raw === undefined) return null
  if (typeof raw === 'number' && Number.isFinite(raw)) return String(raw)
  if (typeof raw === 'string' && raw.trim()) return raw
  throw invalid(
    'booleanBase must be a non-empty scalar string or finite number (the concrete base value)',
  )
}

function queryRecordOf(tree: SlotTree): Record<string, ProveQueryValue> {
  const out: Record<string, ProveQueryValue> = {}
  for (const e of tree.framing.queryEntries) {
    const cur = out[e.key]
    out[e.key] = cur === undefined ? e.value : [...(Array.isArray(cur) ? cur : [cur]), e.value]
  }
  return out
}

/** Render one template arm with `token` in `slot`: a single `query.<key>` entry or a JSON `body.<path>` leaf. */
function renderSlotArm(
  template: CanonicalProveArm,
  tree: SlotTree,
  slot: string,
  token: string,
): CanonicalProveArm {
  const node = tree.nodes.get(slot)
  if (node?.location === 'query') {
    const key = slot.slice('query.'.length)
    const hits = tree.framing.queryEntries.filter(e => e.key === key)
    if (hits.length === 1 && hits[0]!.jsonRoot === undefined) {
      return {
        ...template,
        path: tree.framing.pathOnly,
        query: { ...queryRecordOf(tree), [key]: token },
      }
    }
  }
  if (node?.location === 'body' && tree.format === 'json') {
    const root = codec.patchSlot(tree, slot, token).framing.jsonRoot
    if (root !== null && typeof root === 'object')
      return { ...template, body: { kind: 'json', value: root } }
  }
  throw invalid(
    `slot ${JSON.stringify(slot)} is a ${tree.format} ${node?.location ?? 'unknown'} carrier; ` +
      'template+slot supports one query.<key> entry or a JSON body.<path> leaf, else send control/variant arms',
  )
}

interface ExpandedTemplate {
  readonly baseline: CanonicalProveArm
  readonly control: CanonicalProveArm
  readonly variant: CanonicalProveArm
  readonly booleanBase: string
}

/** Decode the concrete template through `BidirectionalSlotCodec` and render base / true / false arms at `slot`. */
function expandTemplateSlot(
  template: CanonicalProveArm,
  slot: string,
  explicitBase: string | null,
): ExpandedTemplate {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(template.query)) {
    for (const item of Array.isArray(v) ? v : [v]) qs.append(k, String(item))
  }
  const sep = template.path.includes('?') ? '&' : '?'
  const tree = codec.decode({
    method: template.method,
    path: qs.size > 0 ? `${template.path}${sep}${qs.toString()}` : template.path,
    headers: template.headers,
    ...(template.body.kind === 'json' ? { body: JSON.stringify(template.body.value) } : {}),
    ...(template.body.kind === 'text' ? { body: template.body.value } : {}),
  })
  const node = tree.nodes.get(slot)
  if (!node || node.kind !== 'scalar' || !node.mutable) {
    throw invalid(
      `slot ${JSON.stringify(slot)} is not a mutable scalar leaf of template; name it query.<key> or body.<json.path>`,
    )
  }
  const base = node.value === null || node.value === undefined ? '' : String(node.value)
  if (!base.trim())
    throw invalid('template slot value is empty; put the concrete base value in the slot')
  if (BOOL_TOKENS.some(t => base.includes(t))) {
    throw invalid('template slot must hold the concrete base value, not a {{bool*}} placeholder')
  }
  if (explicitBase !== null && explicitBase !== base) {
    throw invalid(
      `booleanBase ${JSON.stringify(explicitBase)} differs from template slot value ${JSON.stringify(base)}; ` +
        'omit booleanBase or make them equal',
    )
  }
  return {
    baseline: renderSlotArm(template, tree, slot, '{{boolBase}}'),
    control: renderSlotArm(template, tree, slot, '{{boolTrue}}'),
    variant: renderSlotArm(template, tree, slot, '{{boolFalse}}'),
    booleanBase: base,
  }
}

/** Baseline may differ from control/variant only at the injected slot (or equal one of them there). */
function requireBaselineIdentity(
  defaultOrigin: string | undefined,
  baseline: CanonicalProveArm,
  control: CanonicalProveArm,
  variant: CanonicalProveArm,
  differingParam: string,
): void {
  const nb = normalizedArm(defaultOrigin, baseline)
  for (const other of [control, variant]) {
    const parity = checkArmIdentityParity(defaultOrigin, nb, normalizedArm(defaultOrigin, other))
    if (parity.ok && parity.differingParam === differingParam) return
  }
  throw invalid(
    `arm identity parity (baseline): baseline must match control and variant on every field except ${differingParam}`,
  )
}

/** Kernel base-value parity over the differing leaf values (opposite predicates share one base). */
function requireBooleanBaseParity(
  defaultOrigin: string | undefined,
  arms: { readonly control: CanonicalProveArm; readonly variant: CanonicalProveArm },
  baseline: CanonicalProveArm | null,
  differingParam: string,
): void {
  const leaf = (arm: CanonicalProveArm): string =>
    paramMapFromArmArgs(normalizedArm(defaultOrigin, arm))[differingParam] ?? ''
  const baselineValue = baseline ? leaf(baseline) : undefined
  const parity = verifyBooleanArmBaseParity({
    controlValue: leaf(arms.control),
    variantValue: leaf(arms.variant),
    ...(baselineValue !== undefined ? { baselineValue } : {}),
  })
  if (!parity.ok) throw invalid(`boolean base parity: ${parity.reason}`)
}

/**
 * Validate a `prove.booleanDiff` call into canonical `baseline? / control / variant` arms: explicit arms, or a
 * concrete `template` + `slot` rendered through `BidirectionalSlotCodec`. Both forms pass the same parity checks.
 */
export function validateBooleanDiffArgs(
  rawArgs: Record<string, unknown>,
  defaultOrigin: string | undefined,
): ProveArgSchemaResult<CanonicalBooleanDiffArgs> {
  return runSchema('prove.booleanDiff', BOOLEAN_DIFF_CANONICAL_EXAMPLE, () => {
    rejectUnknownFields(rawArgs, BOOLEAN_DIFF_FIELDS, 'prove.booleanDiff args')
    if (rawArgs.mode !== undefined && rawArgs.mode !== 'boolean') {
      throw invalid("mode must be 'boolean' (use ctx.prove.timingDiff for timing differentials)")
    }
    const shared = parseShared(rawArgs)
    const explicitBase = parseBooleanBase(rawArgs.booleanBase)
    const hasArms = [rawArgs.control, rawArgs.variant, rawArgs.baseline].some(v => v !== undefined)
    const hasTemplate = rawArgs.template !== undefined || rawArgs.slot !== undefined
    if (hasArms === hasTemplate) {
      throw invalid(
        'send either control + variant (+ optional baseline) arms, or template + slot — exactly one form',
      )
    }
    let source: CanonicalBooleanDiffArgs['source'] = 'arms'
    let control: CanonicalProveArm
    let variant: CanonicalProveArm
    let baseline: CanonicalProveArm | null = null
    let booleanBase = explicitBase
    if (hasTemplate) {
      const slot = optionalString(rawArgs.slot, 'slot')
      if (slot === null || rawArgs.template === undefined)
        throw invalid('template form needs both template and slot')
      const template = parseArm(rawArgs.template, 'template', shared)
      rejectEncodedPlaceholders(template, 'template', BOOL_TOKENS)
      const expanded = expandTemplateSlot(template, slot, explicitBase)
      control = expanded.control
      variant = expanded.variant
      baseline = expanded.baseline
      booleanBase = expanded.booleanBase
      source = 'template_slot'
    } else {
      if (rawArgs.control === undefined || rawArgs.variant === undefined) {
        throw invalid(
          'requires both control and variant request arms ({{boolTrue}} vs {{boolFalse}} slot)',
        )
      }
      control = parseArm(rawArgs.control, 'control', shared)
      variant = parseArm(rawArgs.variant, 'variant', shared)
      baseline =
        rawArgs.baseline === undefined ? null : parseArm(rawArgs.baseline, 'baseline', shared)
      for (const [label, arm] of [
        ['control', control],
        ['variant', variant],
        ['baseline', baseline],
      ] as const) {
        if (arm) rejectEncodedPlaceholders(arm, label, BOOL_TOKENS)
      }
    }
    const differingParam = requireArmIdentity(defaultOrigin, control, variant, 'control vs variant')
    if (baseline) requireBaselineIdentity(defaultOrigin, baseline, control, variant, differingParam)
    requireBooleanBaseParity(defaultOrigin, { control, variant }, baseline, differingParam)
    return {
      source,
      baseline,
      control,
      variant,
      differingParam,
      booleanBase,
      booleanStyle: oneOf(rawArgs.booleanStyle, BOOLEAN_STYLES, 'booleanStyle'),
      rounds: optionalNumber(rawArgs.rounds, 'rounds', true),
      minSimilarityDelta: optionalNumber(rawArgs.minSimilarityDelta, 'minSimilarityDelta', false),
      minDeltaTokens: optionalNumber(rawArgs.minDeltaTokens, 'minDeltaTokens', false),
      maxSimilarity: optionalNumber(rawArgs.maxSimilarity, 'maxSimilarity', false),
      vulnClass: optionalString(rawArgs.vulnClass, 'vulnClass'),
      session: optionalString(rawArgs.session, 'session'),
      message: optionalString(rawArgs.message, 'message'),
    }
  })
}
