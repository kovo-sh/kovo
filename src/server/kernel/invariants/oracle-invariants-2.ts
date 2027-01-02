import {
  compileSafeClaimRegex,
  MAX_CLAIM_REGEX_HAYSTACK,
  runUntrustedRegex,
} from '../../safe-regex.ts'
import * as JW from '../support/bounded-json-walk.ts'
import {
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY as UNREAD,
  type StepBody,
} from './impact-step-custody.ts'
import {
  flattenJson,
  flattenJsonPathExact,
  normalizeRequestCarrier,
} from '../../proof-kernel/reflection.ts'
import { tenantColumnValues } from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity, isPreCreationNonexistenceControl } from '../../v8-oracle-families.ts'
import { probeRecord, recordById, removedRow } from './readback-record-binding.ts'
import { someRecordCarries } from './impact-step-binding.ts'
import { victimPrivateObjectHandle } from '../support/entity-handle.ts'
import {
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
} from '../support/object-address.ts'
import type { ObjectScopePolarity, RequestAddressSurface } from '../support/object-address.ts'
import { foldRequestHeaders } from '../support/object-address-planes.ts'
import type {
  ImpactAssessment,
  ImpactStep,
  RegisteredCanaryMarker,
  RoleName,
  StructuredSecretFingerprint,
} from '../ir/oracle-invariants-types.ts'
import {
  isPriceField,
  type StateDelta,
  type GraphqlStepView,
  isMutatingMethod,
  isReadOnlyGraphqlRequest,
  stateDelta,
  isSuccess,
  actorTenants,
  actorsAreCrossTenant,
  matchRegisteredCanary,
  isProtectedField,
} from './oracle-invariants-1.ts'

/** Catalog prices in control reads (rejects echoes). C60-S10: walked to the registered ceilings; `null` = cut walk, every echo vetoed. */
export function collectCatalogPrices(steps: readonly ImpactStep[]): number[] | null {
  const out = new Set<number>()
  const walk = (v: unknown, prefix: string, depth: number, b: { n: number }): boolean => {
    if (!v || typeof v !== 'object') return true
    if (depth >= JW.KERNEL_JSON_WALK_MAX_DEPTH) return false
    const list = Array.isArray(v)
    for (const [key, child] of Object.entries(v as Record<string, unknown>)) {
      const path = list ? prefix : prefix ? `${prefix}.${key}` : key
      if (!list && Number.isFinite(child) && isPriceField(path)) out.add(child as number)
      if (++b.n > JW.KERNEL_JSON_WALK_MAX_NODES || !walk(child, path, depth + 1, b)) return false
    }
    return true
  }
  for (const step of steps)
    if (step.arm !== 'probe' && !walk(step.json, '', 0, { n: 0 })) return null
  return [...out]
}

// --- Readback / persistence discovery ---

export interface PersistenceProof {
  persisted: boolean
  fresh: boolean
  reason: string
  before: ImpactStep | null
  after: ImpactStep | null
  delta: StateDelta | null
  /** C-BIND-2A: the probe object's fields as `before` / `after` serve it (the delta's path space). */
  beforeFields: Map<string, string>
  afterFields: Map<string, string>
}

export function isDeleteStep(step: GraphqlStepView): boolean {
  return (
    isMutatingMethod(step.method) &&
    (step.method ?? '').toUpperCase() === 'DELETE' &&
    !isReadOnlyGraphqlRequest(step)
  )
}

/** A fresh create has no same-object baseline: never credit `changed`/`removed` against an unrelated earlier read. */
export const freshDelta = (d: StateDelta): StateDelta => ({
  changed: [],
  added: [...d.changed, ...d.added],
  removed: [],
  deleted: false,
})

/** Probe-object delta between two bound reads (collection row, fresh create, or DELETE removal). */
export function probeDelta(
  steps: readonly ImpactStep[],
  probe: ImpactStep,
  before: ImpactStep,
  after: ImpactStep,
  fresh: boolean,
): StateDelta {
  const rec = probeRecord(steps, probe, after)
  if (!rec) {
    if (!flattensWhole(before.json) || !flattensWhole(after.json))
      return stateDelta({}, {}, after.status)
    const d = stateDelta(before.json, after.json, after.status)
    return fresh ? freshDelta(d) : d
  }
  const [rb, ra] = [recordById(before.json, rec.id), recordById(after.json, rec.id)]
  if (isDeleteStep(probe) && removedRow(rec, before, after))
    return { changed: [], added: [], removed: Object.keys(rb ?? {}), deleted: true }
  // Wholeness is read off the raw rows: `rb` / `ra` are already flattened, so a cut row would look whole here.
  const whole = (read: ImpactStep) => flattensWhole(rawRecordById(read.json, rec.id) ?? {})
  return (rec.fresh || (rb && ra && whole(before))) && whole(after)
    ? stateDelta(rec.fresh ? {} : rb, ra ?? {}, after.status)
    : stateDelta({}, {}, after.status)
}

/**
 * Audit 15 (A1): a credited delta needs both views flattened path-exact (`flattenJsonPathExact`). A view the walk
 * ceilings cut (or whose paths collide) could hide a field it still serves, so its delta credits nothing.
 */
export const flattensWhole = (view: unknown): boolean =>
  flattenJsonPathExact(view).kind === 'path_exact'

/**
 * Unflattened row of a single-array collection response whose own id equals `id`, or `null` when no unique row exists.
 * Checking `flattensWhole` against this raw row (never `recordById`'s already-flattened projection) prevents
 * pre-truncation from hiding node-budget, depth, or colliding-path loss.
 */
export const rawRecordById = (json: unknown, id: string): object | null => {
  const arrays: object[][] = []
  const stack: Array<readonly [unknown, number]> = [[json, 0]]
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!
    if (Array.isArray(v)) {
      const rows = v.filter(
        (el): el is object => !!el && typeof el === 'object' && !Array.isArray(el),
      )
      if (rows.length > 0) arrays.push(rows)
    } else if (v && typeof v === 'object' && depth < 2 && rootOwnId(v) === null) {
      for (const child of Object.values(v)) stack.push([child, depth + 1])
    }
  }
  if (arrays.length !== 1) return null
  const rows = arrays[0]!.filter(row => rootOwnId(row) === id)
  return rows.length === 1 ? rows[0]! : null
}

/** Own root record id (`id`/`_id`/`uuid`) of a plain JSON object, else null. */
export function rootOwnId(v: unknown): string | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null
  const rec = v as Record<string, unknown>
  for (const k of ['id', '_id', 'uuid']) {
    const x = rec[k]
    if (x !== undefined)
      return typeof x === 'string' || typeof x === 'number' ? String(x).trim() || null : null
  }
  return null
}

export function isControlWrite(c: ImpactStep): boolean {
  return c.arm === 'control' && isMutatingMethod(c.method) && isSuccess(c.status)
}

export function hasOracle(
  events: readonly string[] | undefined,
  kinds: readonly string[],
): boolean {
  if (!events?.length) return false
  const wanted = new Set(kinds)
  return events.some(event => wanted.has(event))
}

/** Reject patterns that would match anything or risk ReDoS (`R2-H-26` / `H-32`). */
function isSpecificCredentialPattern(pattern: unknown): pattern is string {
  if (typeof pattern !== 'string') return false
  const value = pattern.trim()
  if (value.length < 8 || value.length > 200) return false
  if (/\.\*|\.\+|\\s\*|\\s\+|\(\?/.test(value)) return false
  return compileSafeClaimRegex(value, { maxLength: 200 }).ok
}

/** Credential-shaped regex patterns matching probe and no control (`runUntrustedRegex`, `R2-H-26`); caller still checks boundary. */
export function credentialPatternEvidence(
  patterns: readonly string[] | null | undefined,
  probe: ImpactStep,
  controls: readonly ImpactStep[],
): string[] {
  if (!patterns?.length) return []
  const probeBody = typeof probe.body === 'string' ? probe.body : ''
  if (!probeBody) return []
  const controlBodies = controls
    .map(control => (typeof control.body === 'string' ? control.body : ''))
    .filter(Boolean)
  const matched: string[] = []
  for (const pattern of patterns) {
    if (!isSpecificCredentialPattern(pattern)) continue
    const probeRes = runUntrustedRegex(pattern.trim(), probeBody, {
      maxPatternLen: 200,
      maxHaystackLen: MAX_CLAIM_REGEX_HAYSTACK,
    })
    if (!probeRes.ok || !probeRes.matched) continue
    const seenInControl = controlBodies.some(controlBody => {
      const ctrlRes = runUntrustedRegex(pattern.trim(), controlBody, {
        maxPatternLen: 200,
        maxHaystackLen: MAX_CLAIM_REGEX_HAYSTACK,
      })
      // A truncated scan never saw the control's tail, so absence is unproven: fail closed as seen.
      return ctrlRes.ok && (ctrlRes.matched || ctrlRes.truncated)
    })
    if (seenInControl) continue
    matched.push(pattern)
  }
  return matched.slice(0, 4)
}

/**
 * Rotating CSRF/session/cookie field names that must never count as victim secret disclosure
 * (`H-17` / `R2-H-12`).
 */
const ROTATING_SESSION_FIELD_RE =
  /^(?:[a-z0-9_-]*[_-])?(?:x[-_]?)?(?:csrf|xsrf|set[-_]?cookie|cookie|cookies|session(?:[-_]?id)?|sid|jsessionid|phpsessid|anticsrf|authenticity[-_]?token|__host-[a-z0-9_-]*|__secure-[a-z0-9_-]*|state|nonce)(?:[-_]?(?:token|key|id|value|secret))?$/i

/**
 * True when a structured secret fingerprint originates from a non-header, non-rotating-session
 * body field and carries a substantive SHA-256 prefix (`H-17` / `R2-H-12`).
 */
export function isEligibleSecretFingerprint(
  fp: StructuredSecretFingerprint | null | undefined,
): boolean {
  if (!fp || typeof fp.sha256Prefix !== 'string') return false
  const digest = fp.sha256Prefix.trim()
  if (digest.length < 8) return false
  const kind = (fp.kind ?? '').trim().toLowerCase()
  if (kind === 'credential_header') return false
  const fieldPath = (fp.fieldPath ?? '').trim()
  if (!fieldPath) return false
  const lowerPath = fieldPath.toLowerCase()
  if (lowerPath === 'headers' || lowerPath.startsWith('headers.')) return false
  const segments = lowerPath.split(/[.\[\]]+/).filter(Boolean)
  if (segments.length === 0) return false
  for (const seg of segments) {
    if (ROTATING_SESSION_FIELD_RE.test(seg)) return false
  }
  return true
}

/**
 * Find eligible body-sourced structured secret fingerprints in `probe` that match a victim-held
 * secret value (never header/cookie/CSRF rotation, never self-echo, never anonymous/public values).
 */
export function findVictimDisclosedFingerprints(args: {
  probe: ImpactStep
  controls: readonly ImpactStep[]
  victimSecretFingerprints?: ReadonlyArray<string | StructuredSecretFingerprint> | null | undefined
  crossTenantOnly?: boolean
}): StructuredSecretFingerprint[] {
  const { probe, controls, victimSecretFingerprints, crossTenantOnly = false } = args
  const probeStructured = (probe.structuredSecretMatches ?? []).filter(isEligibleSecretFingerprint)
  if (probeStructured.length === 0) return []

  const probeHandle = probe.actor.handle?.toLowerCase() ?? null
  const probeTenants = actorTenants(probe.actor)

  // Any fingerprint served to an anonymous control is public, not a victim secret.
  const anonymousDigests = new Set<string>()
  for (const control of controls) {
    if (control.actor.handle !== null || !isSuccess(control.status)) continue
    for (const fp of control.structuredSecretMatches ?? []) {
      if (fp.sha256Prefix) anonymousDigests.add(fp.sha256Prefix.trim().toLowerCase())
    }
    for (const raw of control.secretMatches ?? []) {
      if (raw) anonymousDigests.add(raw.trim().toLowerCase())
    }
  }

  // Victim-held secret digest set: host-supplied victim fingerprints + entitled different-actor
  // control body fingerprints.
  const victimDigests = new Set<string>()
  for (const entry of victimSecretFingerprints ?? []) {
    if (typeof entry === 'string') {
      const digest = entry.trim().toLowerCase()
      if (digest.length >= 8) victimDigests.add(digest)
      continue
    }
    const digest = entry.sha256Prefix?.trim().toLowerCase() ?? ''
    if (digest.length < 8) continue
    if (entry.kind?.trim().toLowerCase() === 'credential_header') continue
    if (entry.fieldPath && !isEligibleSecretFingerprint(entry)) continue
    const ownerPersona = entry.ownerPersona?.trim().toLowerCase() ?? null
    if (ownerPersona !== null && probeHandle !== null && ownerPersona === probeHandle) continue
    const ownerTenant = entry.ownerTenant?.trim().toLowerCase() ?? null
    if (crossTenantOnly && ownerTenant !== null && probeTenants.has(ownerTenant)) continue
    victimDigests.add(digest)
  }

  for (const control of controls) {
    if (control.arm !== 'control' || !isSuccess(control.status)) continue
    const controlHandle = control.actor.handle?.toLowerCase() ?? null
    if (controlHandle === null) continue
    if (probeHandle !== null && controlHandle === probeHandle) continue
    if (crossTenantOnly && !actorsAreCrossTenant(control.actor, probe.actor)) continue
    for (const fp of control.structuredSecretMatches ?? []) {
      if (!isEligibleSecretFingerprint(fp)) continue
      const ownerPersona = fp.ownerPersona?.trim().toLowerCase() ?? null
      if (ownerPersona !== null && probeHandle !== null && ownerPersona === probeHandle) continue
      const ownerTenant = fp.ownerTenant?.trim().toLowerCase() ?? null
      if (crossTenantOnly && ownerTenant !== null && probeTenants.has(ownerTenant)) continue
      victimDigests.add(fp.sha256Prefix.trim().toLowerCase())
    }
  }

  if (victimDigests.size === 0) return []

  const matched: StructuredSecretFingerprint[] = []
  const seen = new Set<string>()
  for (const fp of probeStructured) {
    const digest = fp.sha256Prefix.trim().toLowerCase()
    if (seen.has(digest) || anonymousDigests.has(digest)) continue
    const ownerPersona = fp.ownerPersona?.trim().toLowerCase() ?? null
    if (ownerPersona !== null && probeHandle !== null && ownerPersona === probeHandle) continue
    const ownerTenant = fp.ownerTenant?.trim().toLowerCase() ?? null
    if (crossTenantOnly && ownerTenant !== null && probeTenants.has(ownerTenant)) continue
    if (!victimDigests.has(digest)) continue
    seen.add(digest)
    matched.push(fp)
  }
  return matched
}

// --- Authorization / BFLA ---

export interface AuthorizationAssessment extends ImpactAssessment {
  evidence: {
    probeRole?: RoleName | null
    requiredRole?: RoleName | null
    roleDifferential: boolean
    crossTenant: boolean
    boundaryControlDenied: boolean
    persisted: boolean
    changedFields: string[]
    disclosureFields: string[]
    credentialPatternMatched?: boolean
  }
}

const STRONG_OBJECT_ID_SEGMENT_RE =
  /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{8,}|:[a-z0-9_]+|\{[a-z0-9_]+\}|[a-z]{1,12}[_-][a-z0-9_-]*\d[a-z0-9_-]*|[a-z]{1,6}\d+)$/i
const PREFIXED_SLUG_OBJECT_ID_RE = /^[a-z]{2,6}[_-][a-z0-9]{3,}$/i
export const ROUTE_PREFIX_OR_VERSION_RE =
  /^(?:api|v\d+|api[-_]?v\d+|v\d+[-_](?:alpha|beta|rc)\d*)$/i
export const NON_OBJECT_SEGMENT_RE =
  /^(?:api|v\d+|api[-_]?v\d+|v\d+[-_](?:alpha|beta|rc)\d*|oauth2?|http2|2fa|utf[-_]?8|sha[-_]?256|base[-_]?64|health[-_]?check|sign[-_]?(?:in|up|out)|log[-_]?(?:in|out)|reset[-_]?password|forgot[-_]?password|api[-_]?keys?|webhook[-_]?test|feature[-_]?flags?|user[-_]?profile|audit[-_]?logs?|credit[-_]?cards?|payment[-_]?methods?|rate[-_]?limits?)$/i
const OBJECT_QUERY_PARAM_RE =
  /(?:^|[?&])(?:[a-z0-9_]*_?id|tenant|org|organization|account|user|owner|customer|email|slug|key|number|token|code|handle)=[^&]+/i
const GRAPHQL_OBJECT_KEY_RE =
  /^(?:[a-z0-9_]*_?id|tenant|org|organization|account|user|owner|customer|email|slug|key|number|token|code|handle)$/i
const GRAPHQL_INLINE_OBJECT_ARG_RE =
  /\(\s*[^)]*\b(?:[a-z0-9_]*_?id|tenant|org|organization|account|user|owner|customer|email|slug|key|number|token|code|handle)\s*:\s*(?:"[^"\s][^"]*"|\d+)/i
const GRAPHQL_VAR_OBJECT_ARG_RE =
  /\(\s*[^)]*\b(?:[a-z0-9_]*_?id|tenant|org|organization|account|user|owner|customer|email|slug|key|number|token|code|handle)\s*:\s*\$([A-Za-z_][A-Za-z0-9_]*)/gi

function hasNonEmptyScalar(val: unknown): boolean {
  return (
    (typeof val === 'string' && val.trim().length > 0) ||
    (typeof val === 'number' && Number.isFinite(val))
  )
}

/**
 * True when a request targets a specific object (concrete ID segment in the path, an explicit
 * identifier query parameter, or a read-only GraphQL query carrying an object-identifier argument
 * or variable) rather than a bare collection listing like `GET /api/v1/charges`.
 */
export function isObjectScopedRequest(
  step: Pick<ImpactStep, 'route' | 'pathAndQuery'> & Partial<Pick<ImpactStep, 'method'>> & StepBody,
): boolean {
  const json = stepBodyJson(step)
  if (
    step.method &&
    json &&
    json !== UNREAD &&
    isReadOnlyGraphqlRequest({ ...step, method: step.method })
  ) {
    const body = json as { query?: unknown; variables?: unknown }
    const vars =
      body.variables && typeof body.variables === 'object' && !Array.isArray(body.variables)
        ? (body.variables as Record<string, unknown>)
        : null
    if (vars) {
      for (const [key, val] of Object.entries(vars)) {
        if (GRAPHQL_OBJECT_KEY_RE.test(key) && hasNonEmptyScalar(val)) return true
      }
    }
    if (typeof body.query === 'string') {
      if (GRAPHQL_INLINE_OBJECT_ARG_RE.test(body.query)) return true
      if (vars) {
        // `matchAll` iterates a clone, so the module-level /g regex's `lastIndex` is never mutated.
        for (const match of body.query.matchAll(GRAPHQL_VAR_OBJECT_ARG_RE)) {
          if (hasNonEmptyScalar(vars[match[1]!])) return true
        }
      }
    }
  }
  const pathAndQuery = (step.pathAndQuery ?? step.route ?? '').trim()
  if (!pathAndQuery) return false
  const [pathname = '', query = ''] = pathAndQuery.split('?', 2)
  if (query && OBJECT_QUERY_PARAM_RE.test(`?${query}`)) return true
  const segments = pathname.split('/').filter(Boolean)
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!
    if (NON_OBJECT_SEGMENT_RE.test(seg)) continue
    if (STRONG_OBJECT_ID_SEGMENT_RE.test(seg)) return true
    if (
      i >= 1 &&
      PREFIXED_SLUG_OBJECT_ID_RE.test(seg) &&
      !ROUTE_PREFIX_OR_VERSION_RE.test(segments[i - 1]!)
    ) {
      return true
    }
  }
  return false
}

/**
 * C84-W2 (M4): the `object-address.ts` surface of one impact step's request. The body is the custody text
 * (`stepBodyText`); a body custody lost stays `pre_parsed_lossy` (undecidable). A body whose one custody reading
 * (`stepBodyJson`) is a JSON object or array declares JSON media when no request header names one (the reading every
 * other step-body consumer here uses); any other headerless body stays an untyped envelope (undecidable). No credential
 * name is attested on a step, so only the kernel credential floor drops header slots (their values still block
 * `does_not_address`).
 */
export function stepAddressSurface(
  step: Pick<ImpactStep, 'method' | 'route' | 'pathAndQuery'> & StepBody,
): RequestAddressSurface {
  const text = stepBodyText(step)
  const raw = step.requestHeaders ?? {}
  const reading = stepBodyJson(step)
  const irJson = typeof reading === 'object' && reading !== null
  const typed = Object.keys(raw).some(name => name.trim().toLowerCase() === 'content-type')
  return extractRequestAddressSurface({
    method: step.method,
    target: step.pathAndQuery ?? step.route ?? '',
    headers: foldRequestHeaders(
      irJson && !typed ? { ...raw, 'content-type': 'application/json' } : raw,
    ),
    attestedAuthHeaders: [],
    body: text === null ? { kind: 'pre_parsed_lossy' } : text || null,
  })
}

/**
 * C84-W2 (M4): whether a request surface addresses one wire-exhibited object id, collapsed by `objectScopeAdmits`:
 * `credit` only for a sole-target exact leaf, `veto` unless the request provably does not address it. A blank id
 * (`handle_not_attested`), a plane gap or a value collision is `undecidable` and fails closed in both directions; a
 * parent segment or write-body reference (`parent_ancestor`) never earns credit.
 */
export function surfaceAddressesObject(
  surface: RequestAddressSurface,
  id: string,
  polarity: ObjectScopePolarity,
): boolean {
  return objectScopeAdmits(touchOf(surface, victimPrivateObjectHandle(id)), polarity)
}

/** C84-W2 (M4): a read whose own response record (`rootOwnId`) is the sole object its request addresses (credit). */
export function readAddressesOwnRecord(step: ImpactStep): boolean {
  const id = rootOwnId(step.json)
  return id !== null && surfaceAddressesObject(stepAddressSurface(step), id, 'credit')
}

/**
 * A bare-collection probe discloses foreign data (not only own-tenant rows): a non-echoed foreign topology tenant value,
 * a foreign identity in an owner leaf, a foreign canary, or >= 2 tenants (topology or the own-tenant value's column).
 */
export function hasForeignTenantOrOwnerDisclosure(
  steps: readonly ImpactStep[],
  probe: ImpactStep,
  declaredResourceTenant?: string | null,
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
): boolean {
  if (probe.json === undefined || probe.json === null || typeof probe.json !== 'object')
    return false
  const flat = flattenJson(probe.json)
  if (flat.size === 0) return false
  const probeHandle = probe.actor.handle?.toLowerCase() ?? null
  const own = actorTenants(probe.actor) // C60-OI-5: own tenants never count as foreign; echoed non-own values are probe input
  const foreignTenants = new Set<string>()
  const foreignHandles = new Set<string>()
  if (declaredResourceTenant) {
    const t = declaredResourceTenant.trim().toLowerCase()
    if (t && !own.has(t)) foreignTenants.add(t)
  }
  for (const step of steps) {
    if (step === probe) continue
    const t = step.actor.tenant?.toLowerCase() ?? null
    const h = step.actor.handle?.toLowerCase() ?? null
    if (t && own.size > 0 && !own.has(t)) {
      foreignTenants.add(t)
      if (h && h !== probeHandle && actorsAreCrossTenant(step.actor, probe.actor))
        foreignHandles.add(h)
    }
  }
  const observedTenants = new Set<string>(),
    topologyTenants = new Set([
      ...foreignTenants,
      ...steps.flatMap(st => [...actorTenants(st.actor)]),
    ])
  const sentBody = stepBodyText(probe) // C60: a body lost to the record strips no echo, so it discloses nothing
  if (sentBody === null) return false
  const sent = normalizeRequestCarrier(
    { pathAndQuery: probe.pathAndQuery ?? probe.route ?? null, requestBody: sentBody },
    { strictJson: false },
  )
  // QA-1bca17393 p1: request header values (transport ones too: `Host`, `Referer`) are probe input; their echo never
  // discloses. A separate carrier, so a header `Content-Type` never re-parses (narrows) the body's echo components.
  const hdrs = normalizeRequestCarrier({ requestHeaders: probe.requestHeaders ?? null })
  const echo = [sent.combinedDecoded, hdrs.combinedDecoded, ...hdrs.transportHeaderComponents]
    .join('\n')
    .toLowerCase()
  for (const [path, rawValue] of flat) {
    const leaf = deRedactIdentity(
      path
        .replace(/\[\d+\]/g, '')
        .split('.')
        .pop() ?? '',
    )
    const val = deRedactIdentity(rawValue.trim())
    if (
      !val ||
      val === 'null' ||
      val === 'undefined' ||
      val === '0' ||
      val === 'false' ||
      val === 'true'
    )
      continue
    if (foreignTenants.has(val) && !echo.includes(val)) return true // value-grounded: no tenant field-name guessing
    if (
      topologyTenants.has(val) &&
      !foreignTenants.has(val) &&
      (own.has(val) || !echo.includes(val))
    )
      observedTenants.add(val) // an echoed non-own tenant (foreign or a peer's secondary) never counts
    if (OWNER_SCOPED_RE.test(leaf) && !echo.includes(val)) {
      if (foreignHandles.has(val) || foreignTenants.has(val)) return true
      // Audit 15 (A2): a tenant name only ever EQUALS a mailbox domain or one of its labels, never a substring of the
      // value (tenants `acme` / `art`: `bart@mail.test` names neither), so a renaming never flips the verdict.
      // Audit 15 P0 e3f4a7426935: only the whole domain, or a non-terminal label of >= 3 chars, names a foreign tenant. A
      // lone TLD label (`acmecorp.io` vs peer `io`) or a short label never does; any own-tenant label still vetoes.
      const at = val.lastIndexOf('@')
      if (own.size > 0 && at > 0) {
        const domain = val.slice(at + 1)
        const labels = domain.split('.')
        const names = new Set([domain, ...labels])
        const naming = new Set([domain, ...labels.slice(0, -1).filter(l => l.length >= 3)])
        if (![...own].some(t => names.has(t)) && [...foreignTenants].some(t => naming.has(t)))
          return true
      }
    }
    const matchedCanary =
      matchRegisteredCanary(rawValue, canaryMarkers) ?? matchRegisteredCanary(val, canaryMarkers)
    if (matchedCanary?.tenant && own.size > 0 && !own.has(matchedCanary.tenant)) {
      return true
    }
  }
  const hasForeign = (values: Iterable<string>): boolean => [...values].some(v => !own.has(v))
  const column = [...tenantColumnValues(probe.json, own)].filter(
    v => own.has(v) || !echo.includes(v),
  )
  return (
    (observedTenants.size >= 2 && hasForeign(observedTenants)) ||
    (column.length >= 2 && hasForeign(column))
  )
}

/**
 * A 404 returned on a different request path (a nonexistent/bogus-ID selectivity control) only proves the route rejects
 * unknown IDs — never that the probe actor is denied access to the real target object.
 */
export function isBogusIdSelectivity404(
  control: ImpactStep,
  success: ImpactStep,
  steps?: readonly ImpactStep[],
): boolean {
  // Every chain entry carries its citation index as the legacy untimed stamp (host spans ride the step); the control
  // takes its own entry's stamp, or `-1` (never orderable) when it is uncited.
  const entries = (steps ?? []).map((step, i) => ({
    exchangeId: step.id ?? `s${i}`,
    timestampMs: i,
    ...(step.origin !== undefined ? { origin: step.origin } : {}),
    step,
  }))
  const cited = entries.find(e => e.step === control)
  return (
    control.status === 404 &&
    ((control.pathAndQuery !== undefined &&
      success.pathAndQuery !== undefined &&
      control.pathAndQuery !== success.pathAndQuery) ||
      Boolean(
        steps &&
        isPreCreationNonexistenceControl(
          {
            exchangeId: control.id ?? 'ctrl',
            timestampMs: cited ? cited.timestampMs : -1,
            ...(control.origin !== undefined ? { origin: control.origin } : {}),
            step: control,
          },
          undefined,
          entries,
        ),
      ))
  )
}

/** B4: a control on a different concrete object path refuses only an unproven (possibly fabricated) entity unless the host observed that entity succeed. */
export function isUnprovenEntityControl(
  control: ImpactStep,
  target: ImpactStep,
  steps: readonly ImpactStep[],
): boolean {
  const pathOf = (st: ImpactStep): string =>
      (st.pathAndQuery ?? st.route ?? '').split('?')[0] ?? '',
    cp = pathOf(control),
    tp = pathOf(target)
  return Boolean(
    cp &&
    tp &&
    cp !== tp &&
    !steps.some(st => st !== control && isSuccess(st.status) && pathOf(st) === cp),
  )
}

/** Secret/credential leaves that stay a same-tenant read disclosure without a boundary control (org-shared
 *  fields such as `amountCents`, `title`, `body`, `createdBy`, `tenantId` are peer-readable). */
export const SAME_TENANT_SECRET_FIELD_RE =
  /^(?:[a-z0-9]+[_-])*(?:secret|api_?key|access_?token|password|hash|private_?note|ssn)$/i

export interface ReadDisclosureResult {
  satisfied: boolean
  fields: string[]
  reason: string
}

export const OWNER_SCOPED_RE =
  /^(?:[a-z0-9]+[_-])*(?:owner(?:_?id)?|tenant(?:_?id)?|user(?:_?id)?|email|username|created_?by|author)$/i
export const PRIVATE_DATA_RE =
  /^(?:[a-z0-9]+[_-])*(?:private(?:_?note)?|internal|secret|api_?key|access_?token|token|ssn|phone|address|note|text|body|content|message|title|email|subject|amount(?:_?cents)?|total|balance|credits?|number)$/i

/** Unwrap broker `[persona:<handle>:secret]` redaction tokens back to lowercase `<handle>` for identity binding. */
export function deRedactIdentity(value: string): string {
  return value.replace(/\[persona:([a-z0-9_.-]+):secret\]/gi, '$1').toLowerCase()
}

// --- Mass assignment ---

export interface MassAssignmentAssessment extends ImpactAssessment {
  evidence: {
    injected: string[]
    persisted: string[]
    protectedFields: string[]
    catalogSuppressed: string[]
  }
}

export const OWN_ID_KEYS = ['id', '_id', 'uuid'] as const
export type Pair = readonly [string, string]
export const scalarObj = (o: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null && typeof v !== 'object'))

export const walkHas = (v: unknown, pred: (s: string, k: string) => boolean): boolean => {
  let hit = false
  return (
    JW.walkJsonBounded(
      v,
      JW.leafVisitor((x, k) => {
        hit ||= pred(String(x), k)
      }),
    ).kind !== 'complete' || hit
  )
}
const carriesCaller = (obj: Record<string, unknown>, ct: Set<string>, ch: string | null) =>
  walkHas(obj, (s, k) => ct.has(s.toLowerCase()) || (!!ch && s === ch && isProtectedField(k))) ||
  (!!ch &&
    Object.entries(obj).some(
      ([k, v]) => isProtectedField(k) && !!v && typeof v === 'object' && walkHas(v, s => s === ch),
    ))
export function foreignCreateRecord(
  json: unknown,
  q: { p: Pair[]; ids: Pair[]; ms: string[]; ct: Set<string>; ch: string | null },
): boolean {
  if (!q.p.length || !q.ids.length || !q.ms.length) return false
  let hit = false
  const onObjectEnd = (obj: Record<string, unknown>) => {
    const flat = scalarObj(obj)
    const ms = (o: Pair) => q.ms.filter(m => m !== o[1])
    if (
      q.ids.some(o => someRecordCarries(flat, [...q.p, o], ms(o))) &&
      !carriesCaller(obj, q.ct, q.ch)
    )
      hit = true
  }
  return (
    JW.walkJsonBounded(
      json,
      JW.leafVisitor(() => undefined, { onObjectEnd }),
    ).kind === 'complete' && hit
  )
}
export const firstOriginGap = (steps: readonly ImpactStep[], probe: ImpactStep) =>
  steps
    .filter(s => s.arm === 'control')
    .map(c => evaluateOriginParity(c, probe))
    .find((r): r is Extract<ReturnType<typeof evaluateOriginParity>, { ok: false }> => !r.ok)

// --- Business logic / workflow integrity ---

export interface BusinessLogicAssessment extends ImpactAssessment {
  evidence: {
    persisted: boolean
    changedFields: string[]
    protectedFields: string[]
    repeatedTransition: boolean
    boundary: boolean
    oracleDeclared: boolean
    refusalControl?: boolean
    boundCrossed?: boolean
    citedWindowIncomplete?: boolean
    uncitedMutatingIds?: string[]
  }
}

export interface CitedWindowCompletenessResult {
  complete: boolean
  uncitedMutatingIds: string[]
}

export interface RepeatedTransitionNumericDelta {
  path: string
  before: number
  mid: number
  after: number
  delta1: number
  delta2: number
}

export interface RepeatedTransitionArrayDelta {
  parentPath: string
  addedPaths: string[]
  beforeCount: number
  midCount: number
  afterCount: number
  delta1: number
  delta2: number
}

export interface RepeatedTransitionCandidate {
  verified: boolean
  changedFields: string[]
  invariantFields: string[]
  firstStep: ImpactStep | null
  secondStep: ImpactStep | null
  beforeFirst: ImpactStep | null
  midRead: ImpactStep | null
  afterSecond: ImpactStep | null
  numericTransitions: RepeatedTransitionNumericDelta[]
  arrayTransitions: RepeatedTransitionArrayDelta[]
  citedWindowIncomplete: boolean
  uncitedMutatingIds: string[]
}
