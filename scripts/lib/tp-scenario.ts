/**
 * C103-W0-A (M1): closed-vocabulary `TpScenario` ADT + canonical, content-addressed codec.
 *
 * A TP scenario file is `<bodyHash16>.json`. Every leaf is drawn from a closed vocabulary below (no free strings, no
 * arbitrary numbers: `v` is the literal `2`, `pk` is an enum), so a scenario carries zero target-app identifiers.
 *
 * `decodeTpScenarioBytes` is the SOLE authority for admitting a scenario:
 *   1. strict UTF-8 (fatal decoder, BOM kept so it fails the JSON grammar),
 *   2. strict RFC 8259 JSON parse that rejects duplicate object keys,
 *   3. validation of every field against the runtime vocabulary tuples,
 *   4. `bodyHash16(scenario) === stem` (hash excludes `status`; `twins`/`wire` are order-normalised, so promotion
 *      `tdd_target -> active` keeps the stem and semantic duplicates collide),
 *   5. exact byte equality with `serializeCanonical(scenario)`.
 * Diagnostics are a fixed error code + a JSON path built ONLY from schema field names and array indices; untrusted
 * input strings are never echoed.
 */
import { createHash } from 'node:crypto'

// ---- closed vocabularies (runtime tuples are the authority; types derive from them) -----------------------------

export const TP_FAMILIES = [
  'blind_exec',
  'browser_exec',
  'conserved_balance',
  'flow_canary',
  'header_contract',
  'intra_rbac',
  'jwt_oauth_bypass',
  'mixed_op_race',
  'oob_custody',
  'repeated_transition',
  'status_differential',
  'stream_wire_event',
  'temporal_revocation',
  'tenancy_canary',
] as const
export type TpFamily = (typeof TP_FAMILIES)[number]

export const DEFECT_IDS = [
  'blind-eval',
  'canary-flow',
  'conservation-burst',
  'conserved-read',
  'cross-tenant-delete',
  'foreign-event',
  'forged-credential',
  'missing-role-gate',
  'mixed-op-race',
  'oob-callback',
  'oob-readback',
  'open-redirect',
  'reflected-script',
  'repeated-transition',
  'revoked-credential-replay',
  'stored-script',
  'strict-read',
  'write',
] as const
export type DefectId = (typeof DEFECT_IDS)[number]

export const SUBSTRATE_IDS = [
  'form-post',
  'graphql',
  'json-rest',
  'rsc-flight',
  'websocket',
] as const
export type SubstrateId = (typeof SUBSTRATE_IDS)[number]

/** Per-axis closed level sets: a level is admitted only under the axis that declares it. */
export const WIRE_AXIS_LEVELS = {
  createStyle: ['form-urlencoded', 'json', 'multipart', 'text-plain-json'],
  denialShape: ['ok-empty', 'ok-error-envelope', 'status-403', 'status-404'],
  idEcho: ['body', 'location-header', 'none'],
  idLocation: ['canonical', 'format-suffix', 'header', 'nested-tenant', 'query', 'slug-suffix'],
} as const
export type WireAxis = keyof typeof WIRE_AXIS_LEVELS
export type WireLevelOf<A extends WireAxis> = (typeof WIRE_AXIS_LEVELS)[A][number]
export type WireLevel = WireLevelOf<WireAxis>
export type WireLevels = { readonly [A in WireAxis]?: WireLevelOf<A> }

export const PK_SHAPES = ['composite-tenant', 'hex16', 'int-seq', 'slug', 'uuid-v4'] as const
export type PkShape = (typeof PK_SHAPES)[number]

export const ROLE_TOPOLOGIES = [
  'member-admin',
  'owner-outsider',
  'privileged-writer',
  'single-principal',
  'tenant-admin-cross',
  'two-tenant-peers',
] as const
export type RoleTopology = (typeof ROLE_TOPOLOGIES)[number]

export const CLEAN_DELTAS = [
  'atomic-transaction',
  'deny-403',
  'deny-404',
  'egress-allowlist',
  'expression-inert',
  'field-redaction',
  'output-encoding',
  'owner-predicate',
  'redirect-allowlist',
  'revocation-check',
  'role-gate',
  'signature-verification',
  'single-use-transition',
  'subscription-scope',
  'tenant-scoped-query',
] as const
export type CleanDelta = (typeof CLEAN_DELTAS)[number]

/**
 * The Proof-GT top kernel reject buckets (kernel reject-code spelling): a `tdd_target` scenario seeded against one of
 * them is the anonymized red case the kernel rejects today for exactly that reason.
 */
export const PROOF_GT_REJECT_BUCKETS = [
  'canary_absent_from_probe_data',
  'collection_audience_unscoped',
  'intervening_share_or_grant',
  'missing_role_restriction_premise',
  'missing_same_object_anon_control',
  'oob_external_blind_webhook_only',
  'victim_anchor_public_or_shared',
  'victim_object_binding_missing',
  'xss_stored_privileged_writer',
] as const
export type ProofGtRejectBucket = (typeof PROOF_GT_REJECT_BUCKETS)[number]

/** Scenario-level TDD bucket: why a `tdd_target` scenario is not yet confirmed by the untouched kernel. */
export const SCENARIO_REJECT_CODES = [
  'control_not_isolated',
  'host_order_unproven',
  'no_victim_witness',
  'readback_missing',
  'wire_ambiguous',
  ...PROOF_GT_REJECT_BUCKETS,
] as const
export type RejectCode = (typeof SCENARIO_REJECT_CODES)[number]

export type ScenarioStatus =
  | { readonly kind: 'active' }
  | { readonly kind: 'tdd_target'; readonly bucket: RejectCode }

export interface TpScenario {
  readonly v: 2
  readonly family: TpFamily
  readonly defect: DefectId
  readonly substrate: SubstrateId
  readonly wire: WireLevels
  readonly pk: PkShape
  readonly roles: RoleTopology
  readonly twins: readonly [CleanDelta, ...CleanDelta[]]
  readonly status: ScenarioStatus
}

// ---- fixed diagnostics ----------------------------------------------------------------------------------------------

export const TP_SCENARIO_ERROR_CODES = [
  'invalid_stem',
  'invalid_utf8',
  'json_syntax',
  'json_nesting',
  'duplicate_key',
  'expected_object',
  'expected_array',
  'expected_string',
  'unknown_key',
  'missing_key',
  'unsupported_version',
  'not_in_vocabulary',
  'empty_twins',
  'duplicate_twin',
  'stem_mismatch',
  'non_canonical',
] as const
export type TpScenarioErrorCode = (typeof TP_SCENARIO_ERROR_CODES)[number]

/** `path` is built only from schema field names + array indices: never from untrusted input. */
export interface TpScenarioDecodeError {
  readonly code: TpScenarioErrorCode
  readonly path: string
}

export type TpScenarioDecodeResult =
  | { readonly ok: true; readonly scenario: TpScenario; readonly bodyHash16: string }
  | { readonly ok: false; readonly error: TpScenarioDecodeError }

export function formatTpScenarioDecodeError(error: TpScenarioDecodeError): string {
  return `tp-scenario ${error.code} at ${error.path}`
}

class DecodeFailure extends Error {
  readonly code: TpScenarioErrorCode
  readonly path: string
  constructor(code: TpScenarioErrorCode, path: string) {
    super(formatTpScenarioDecodeError({ code, path }))
    this.code = code
    this.path = path
  }
}

// ---- strict unique-key JSON parser ------------------------------------------------------------------------------------

type JsonValue = string | number | boolean | null | readonly JsonValue[] | JsonObject
interface JsonObject {
  readonly [key: string]: JsonValue
}

/**
 * The scenario schema has exactly two container levels (root object -> `wire`/`twins`/`status`); anything deeper can
 * never validate, so the parser rejects it structurally instead of recursing on untrusted nesting.
 */
const SCENARIO_SCHEMA_CONTAINER_DEPTH = 2

function isJsonWhitespace(c: string): boolean {
  return c === ' ' || c === '\t' || c === '\n' || c === '\r'
}

function isDigit(c: string | undefined): boolean {
  return c !== undefined && c >= '0' && c <= '9'
}

const JSON_SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
}

class StrictJsonParser {
  private i = 0
  private readonly s: string
  constructor(s: string) {
    this.s = s
  }

  parseDocument(): JsonValue {
    const value = this.parseValue(0)
    this.skipWs()
    if (this.i !== this.s.length) throw new DecodeFailure('json_syntax', '$')
    return value
  }

  private skipWs(): void {
    while (this.i < this.s.length && isJsonWhitespace(this.s[this.i]!)) this.i++
  }

  private fail(): never {
    throw new DecodeFailure('json_syntax', '$')
  }

  private parseValue(depth: number): JsonValue {
    this.skipWs()
    const c = this.s[this.i]
    if (c === '{' || c === '[') {
      if (depth >= SCENARIO_SCHEMA_CONTAINER_DEPTH) throw new DecodeFailure('json_nesting', '$')
      return c === '{' ? this.parseObject(depth + 1) : this.parseArray(depth + 1)
    }
    if (c === '"') return this.parseString()
    if (c === '-' || isDigit(c)) return this.parseNumber()
    for (const [word, value] of [
      ['true', true],
      ['false', false],
      ['null', null],
    ] as const) {
      if (this.s.startsWith(word, this.i)) {
        this.i += word.length
        return value
      }
    }
    return this.fail()
  }

  private parseObject(depth: number): JsonObject {
    this.i++ // '{'
    const out: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>
    this.skipWs()
    if (this.s[this.i] === '}') {
      this.i++
      return out
    }
    for (;;) {
      this.skipWs()
      if (this.s[this.i] !== '"') this.fail()
      const key = this.parseString()
      if (Object.hasOwn(out, key)) throw new DecodeFailure('duplicate_key', '$')
      this.skipWs()
      if (this.s[this.i] !== ':') this.fail()
      this.i++
      out[key] = this.parseValue(depth)
      this.skipWs()
      const sep = this.s[this.i++]
      if (sep === '}') return out
      if (sep !== ',') this.fail()
    }
  }

  private parseArray(depth: number): JsonValue[] {
    this.i++ // '['
    const out: JsonValue[] = []
    this.skipWs()
    if (this.s[this.i] === ']') {
      this.i++
      return out
    }
    for (;;) {
      out.push(this.parseValue(depth))
      this.skipWs()
      const sep = this.s[this.i++]
      if (sep === ']') return out
      if (sep !== ',') this.fail()
    }
  }

  private parseString(): string {
    this.i++ // opening quote
    let out = ''
    for (;;) {
      const c = this.s[this.i++]
      if (c === undefined) return this.fail()
      if (c === '"') return out
      if (c < ' ') this.fail()
      if (c !== '\\') {
        out += c
        continue
      }
      const e = this.s[this.i++]
      if (e !== undefined && Object.hasOwn(JSON_SIMPLE_ESCAPES, e)) {
        out += JSON_SIMPLE_ESCAPES[e]
        continue
      }
      if (e !== 'u') this.fail()
      const hex = this.s.slice(this.i, this.i + 4)
      if (
        hex.length !== 4 ||
        ![...hex].every(h => isDigit(h) || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F'))
      ) {
        this.fail()
      }
      out += String.fromCharCode(Number.parseInt(hex, 16))
      this.i += 4
    }
  }

  private parseNumber(): number {
    const start = this.i
    if (this.s[this.i] === '-') this.i++
    if (this.s[this.i] === '0') this.i++
    else if (isDigit(this.s[this.i])) while (isDigit(this.s[this.i])) this.i++
    else this.fail()
    if (this.s[this.i] === '.') {
      this.i++
      if (!isDigit(this.s[this.i])) this.fail()
      while (isDigit(this.s[this.i])) this.i++
    }
    if (this.s[this.i] === 'e' || this.s[this.i] === 'E') {
      this.i++
      if (this.s[this.i] === '+' || this.s[this.i] === '-') this.i++
      if (!isDigit(this.s[this.i])) this.fail()
      while (isDigit(this.s[this.i])) this.i++
    }
    return Number(this.s.slice(start, this.i))
  }
}

// ---- schema validation ----------------------------------------------------------------------------------------------

function isJsonObject(v: JsonValue): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function expectObject(v: JsonValue, path: string, keys: readonly string[]): JsonObject {
  if (!isJsonObject(v)) throw new DecodeFailure('expected_object', path)
  for (const k of Object.keys(v))
    if (!keys.includes(k)) throw new DecodeFailure('unknown_key', path)
  for (const k of keys)
    if (!Object.hasOwn(v, k)) throw new DecodeFailure('missing_key', `${path}.${k}`)
  return v
}

function expectVocab<T extends string>(v: JsonValue, path: string, vocab: readonly T[]): T {
  if (typeof v !== 'string') throw new DecodeFailure('expected_string', path)
  const hit = vocab.find(t => t === v)
  if (hit === undefined) throw new DecodeFailure('not_in_vocabulary', path)
  return hit
}

function isWireAxis(k: string): k is WireAxis {
  return Object.hasOwn(WIRE_AXIS_LEVELS, k)
}

function validateWire(v: JsonValue): WireLevels {
  if (!isJsonObject(v)) throw new DecodeFailure('expected_object', '$.wire')
  const entries: (readonly [WireAxis, WireLevel])[] = []
  for (const k of Object.keys(v)) {
    if (!isWireAxis(k)) throw new DecodeFailure('unknown_key', '$.wire')
    const levels: readonly WireLevel[] = WIRE_AXIS_LEVELS[k]
    entries.push([k, expectVocab(v[k]!, `$.wire.${k}`, levels)])
  }
  // Sound: each level was admitted only from its own axis's tuple above.
  return Object.fromEntries(entries) as WireLevels
}

function validateTwins(v: JsonValue): readonly [CleanDelta, ...CleanDelta[]] {
  if (!Array.isArray(v)) throw new DecodeFailure('expected_array', '$.twins')
  const twins = (v as readonly JsonValue[]).map((t, i) =>
    expectVocab(t, `$.twins[${i}]`, CLEAN_DELTAS),
  )
  const [first, ...rest] = twins
  if (first === undefined) throw new DecodeFailure('empty_twins', '$.twins')
  twins.forEach((t, i) => {
    if (twins.indexOf(t) !== i) throw new DecodeFailure('duplicate_twin', `$.twins[${i}]`)
  })
  return [first, ...rest]
}

function validateStatus(v: JsonValue): ScenarioStatus {
  if (!isJsonObject(v)) throw new DecodeFailure('expected_object', '$.status')
  const kind = expectVocab(v['kind'] ?? null, '$.status.kind', ['active', 'tdd_target'] as const)
  switch (kind) {
    case 'active':
      expectObject(v, '$.status', ['kind'])
      return { kind }
    case 'tdd_target': {
      const o = expectObject(v, '$.status', ['kind', 'bucket'])
      return { kind, bucket: expectVocab(o['bucket']!, '$.status.bucket', SCENARIO_REJECT_CODES) }
    }
  }
}

const SCENARIO_KEYS = [
  'v',
  'family',
  'defect',
  'substrate',
  'wire',
  'pk',
  'roles',
  'twins',
  'status',
] as const

function validateScenario(root: JsonValue): TpScenario {
  const o = expectObject(root, '$', SCENARIO_KEYS)
  if (typeof o['v'] !== 'number') throw new DecodeFailure('unsupported_version', '$.v')
  if (o['v'] !== 2) throw new DecodeFailure('unsupported_version', '$.v')
  return {
    v: 2,
    family: expectVocab(o['family']!, '$.family', TP_FAMILIES),
    defect: expectVocab(o['defect']!, '$.defect', DEFECT_IDS),
    substrate: expectVocab(o['substrate']!, '$.substrate', SUBSTRATE_IDS),
    wire: validateWire(o['wire']!),
    pk: expectVocab(o['pk']!, '$.pk', PK_SHAPES),
    roles: expectVocab(o['roles']!, '$.roles', ROLE_TOPOLOGIES),
    twins: validateTwins(o['twins']!),
    status: validateStatus(o['status']!),
  }
}

// ---- canonical form + content hash ----------------------------------------------------------------------------------

/** Order-normalised plain value: every object's keys sorted, `twins` sorted. */
function canonicalValue(scenario: TpScenario, withStatus: boolean): Record<string, unknown> {
  const wire: Record<string, string> = {}
  for (const axis of (Object.keys(scenario.wire) as WireAxis[]).sort()) {
    const level = scenario.wire[axis]
    if (level !== undefined) wire[axis] = level
  }
  const status: Record<string, string> =
    scenario.status.kind === 'tdd_target'
      ? { bucket: scenario.status.bucket, kind: 'tdd_target' }
      : { kind: 'active' }
  const body: Record<string, unknown> = {
    defect: scenario.defect,
    family: scenario.family,
    pk: scenario.pk,
    roles: scenario.roles,
    substrate: scenario.substrate,
    twins: [...scenario.twins].sort(),
    v: scenario.v,
    wire,
  }
  if (withStatus) body['status'] = status
  return Object.fromEntries(Object.entries(body).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

/** On-disk canonical bytes: sorted keys at every level, sorted twins, 2-space indent, trailing newline. */
export function serializeCanonical(scenario: TpScenario): string {
  return `${JSON.stringify(canonicalValue(scenario, true), null, 2)}\n`
}

/** First 16 hex chars of sha256 over the compact canonical body EXCLUDING `status` (the filename stem). */
export function bodyHash16(scenario: TpScenario): string {
  return createHash('sha256')
    .update(JSON.stringify(canonicalValue(scenario, false)))
    .digest('hex')
    .slice(0, 16)
}

function isHashStem(stem: string): boolean {
  return stem.length === 16 && [...stem].every(c => isDigit(c) || (c >= 'a' && c <= 'f'))
}

export function decodeTpScenarioBytes(stem: string, bytes: Uint8Array): TpScenarioDecodeResult {
  try {
    if (!isHashStem(stem)) throw new DecodeFailure('invalid_stem', '$')
    let text: string
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    } catch (err) {
      if (err instanceof TypeError) throw new DecodeFailure('invalid_utf8', '$')
      throw err
    }
    const scenario = validateScenario(new StrictJsonParser(text).parseDocument())
    const hash = bodyHash16(scenario)
    if (hash !== stem) throw new DecodeFailure('stem_mismatch', '$')
    if (serializeCanonical(scenario) !== text) throw new DecodeFailure('non_canonical', '$')
    return { ok: true, scenario, bodyHash16: hash }
  } catch (err) {
    if (err instanceof DecodeFailure)
      return { ok: false, error: { code: err.code, path: err.path } }
    throw err
  }
}
