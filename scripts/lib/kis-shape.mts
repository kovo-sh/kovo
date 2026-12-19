/**
 * C103-W1-E (M6 / seam edge E8): project one recorded real-OSS Kernel-Input Snapshot onto the closed `TpScenario`
 * vocabulary (`scripts/lib/tp-scenario.ts`).
 *
 * `projectKisToScenario(snapshot, verdict)` reads ONLY typed discriminants (capsule oracle, tenancy mode, claim roles,
 * persona equality, HTTP status / media type, where an object handle sits on the wire) and returns either a scenario
 * whose every leaf is a closed-vocabulary token, or the first axis it cannot map (`unmapped`, fail closed). No snapshot
 * string, number, case id, or hash ever reaches the output: every emitted leaf is a literal drawn from the vocabulary
 * tuples, and every mapped scenario is re-admitted by `decodeTpScenarioBytes` before it is returned.
 *
 * Off-git tooling only (`scripts/proof-gt-distill.mts`): never a finding, receipt, or verdict.
 */
import { headerCI } from '../../src/server/core/http/header-read.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { ProofGtReplayVerdict } from './proof-gt-cassette.mts'
import {
  bodyHash16,
  type CleanDelta,
  decodeTpScenarioBytes,
  type DefectId,
  type PkShape,
  type RoleTopology,
  SCENARIO_REJECT_CODES,
  type RejectCode,
  type ScenarioStatus,
  serializeCanonical,
  type SubstrateId,
  type TpFamily,
  type TpScenario,
  type WireAxis,
  type WireLevelOf,
  type WireLevels,
} from './tp-scenario.ts'

/** Every closed axis a projection can fail on (the `TpScenario` fields that are derived, not defaulted). */
export type ShapeAxis = WireAxis | 'defect' | 'substrate' | 'pk' | 'roles' | 'status'

export type ShapeProjection =
  | { readonly kind: 'mapped'; readonly scenario: TpScenario }
  | { readonly kind: 'unmapped'; readonly axis: ShapeAxis }

class Unmapped extends Error {
  readonly axis: ShapeAxis
  constructor(axis: ShapeAxis) {
    super(`kis-shape: unmapped ${axis}`)
    this.axis = axis
  }
}
const unmapped = (axis: ShapeAxis): never => {
  throw new Unmapped(axis)
}

// ---- family / defect (typed capsule discriminants only) -------------------------------------------------------------

interface FlawShape {
  readonly family: TpFamily
  readonly defect: DefectId
  /** Default clean deltas; a realizing substrate substitutes the deltas its app actually restores. */
  readonly twins: readonly [CleanDelta, ...CleanDelta[]]
}

const TENANCY_DEFECT_OF_MODE: Readonly<Record<string, DefectId>> = {
  read: 'strict-read',
  write: 'write',
  secondary_fk_write: 'write',
  delete: 'cross-tenant-delete',
}

/** Exchange-fact capsules only: every other capsule family has no closed exchange-shape mapping yet. */
function flawShapeOf(s: KernelInputSnapshotV1): FlawShape {
  if (
    s.scenario !== undefined ||
    s.browserExec !== undefined ||
    s.headerContract !== undefined ||
    s.oobCustody !== undefined ||
    s.causal !== undefined
  ) {
    return unmapped('defect')
  }
  if (s.oracle === 'tenancy_canary' || s.oracle === 'matrix_sweep') {
    const mode = s.claims.mode
    const defect =
      mode !== undefined && Object.hasOwn(TENANCY_DEFECT_OF_MODE, mode)
        ? TENANCY_DEFECT_OF_MODE[mode]!
        : unmapped('defect')
    return { family: 'tenancy_canary', defect, twins: ['tenant-scoped-query'] }
  }
  if (s.oracle === 'access_control' || s.oracle === 'intra_tenant_rbac_bfla') {
    return { family: 'intra_rbac', defect: 'missing-role-gate', twins: ['role-gate'] }
  }
  if (s.oracle === 'flow_canary') {
    return { family: 'flow_canary', defect: 'canary-flow', twins: ['tenant-scoped-query'] }
  }
  return unmapped('defect')
}

// ---- roles (persona equality only; role names are never read as semantics) -----------------------------------------

function rolesOf(family: TpFamily, probe: KisFact, victim: KisFact): RoleTopology {
  const pt = probe.actorTenant
  const vt = victim.actorTenant
  if (pt === null || vt === null || probe.actorPersona === victim.actorPersona)
    return unmapped('roles')
  if (pt !== vt) return family === 'intra_rbac' ? unmapped('roles') : 'two-tenant-peers'
  const pr = probe.actorRole ?? null
  const vr = victim.actorRole ?? null
  if (family === 'intra_rbac' && pr !== null && vr !== null && pr !== vr) return 'member-admin'
  return unmapped('roles')
}

// ---- status (replay verdict) ----------------------------------------------------------------------------------------

function isRejectCode(v: string): v is RejectCode {
  return (SCENARIO_REJECT_CODES as readonly string[]).includes(v)
}

function statusOf(verdict: ProofGtReplayVerdict): ScenarioStatus {
  switch (verdict.kind) {
    case 'confirmed':
      return { kind: 'active' }
    case 'rejected': {
      const r = verdict.rejectReason
      return isRejectCode(r) ? { kind: 'tdd_target', bucket: r } : unmapped('status')
    }
    case 'unreplayable':
      return unmapped('status')
    default:
      return assertNever(verdict)
  }
}

function assertNever(x: never): never {
  throw new Error(`kis-shape: unhandled variant ${typeof x}`)
}

// ---- Residual Heuristic (Debt): wire-shape classifier ---------------------------------------------------------------
// Residual Heuristic (Debt): delete once KIS capture stamps host WireLeafFormat + claim roles directly.
// Everything from here to the end of the section re-derives, from recorded wire bytes, facts the host already knew at
// capture time (codec, create style, where the object handle sits, the denial dialect, the handle's PK shape). It reads
// only HTTP-level structure (status, media type, URL segments, JSON leaves), never an app word.

const mediaTypeOf = (headers: KisFact['requestHeaders'] | undefined): string =>
  headerCI(headers ?? null, 'content-type')
    .split(';')[0]!
    .trim()
    .toLowerCase()

const hasBody = (f: KisFact): boolean =>
  f.requestBody !== undefined && f.requestBody !== null && f.requestBody !== ''

function parsedJson(
  text: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) }
  } catch {
    // A non-JSON body is a classification outcome (no JSON leaves), not an error to surface.
    return { ok: false }
  }
}

function requestIsGraphqlJson(f: KisFact): boolean {
  const body =
    typeof f.requestBody === 'string'
      ? parsedJson(f.requestBody)
      : { ok: true as const, value: f.requestBody }
  if (!body.ok) return false
  const v = body.value
  return typeof v === 'object' && v !== null && typeof Reflect.get(v, 'query') === 'string'
}

/** The wire codec the probe was served over (`SubstrateId`). */
function substrateOf(probe: KisFact): SubstrateId {
  if (probe.status === 101) return 'websocket'
  const req = hasBody(probe) ? mediaTypeOf(probe.requestHeaders) : ''
  if (req === 'application/graphql') return 'graphql'
  if (req === 'application/json') return requestIsGraphqlJson(probe) ? 'graphql' : 'json-rest'
  if (req === 'application/x-www-form-urlencoded' || req === 'multipart/form-data')
    return 'form-post'
  if (req !== '') return unmapped('substrate')
  const res = mediaTypeOf(probe.responseHeaders)
  if (res === 'application/graphql-response+json') return 'graphql'
  if (res === 'application/json') return 'json-rest'
  if (res === 'text/x-component') return 'rsc-flight'
  if (res === 'text/html') return 'form-post'
  return unmapped('substrate')
}

function createStyleOf(create: KisFact): WireLevelOf<'createStyle'> {
  const t = mediaTypeOf(create.requestHeaders)
  if (t === 'application/json') return 'json'
  if (t === 'application/x-www-form-urlencoded') return 'form-urlencoded'
  if (t === 'multipart/form-data') return 'multipart'
  if (
    t === 'text/plain' &&
    typeof create.requestBody === 'string' &&
    parsedJson(create.requestBody).ok
  )
    return 'text-plain-json'
  return unmapped('createStyle')
}

/** Every string / finite-number leaf of a JSON value (numbers in their canonical decimal spelling). */
function jsonLeaves(value: unknown): Set<string> {
  const out = new Set<string>()
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string') out.add(v)
    else if (typeof v === 'number' && Number.isFinite(v)) out.add(String(v))
    else if (Array.isArray(v)) stack.push(...v)
    else if (typeof v === 'object' && v !== null) stack.push(...Object.values(v))
  }
  return out
}

function bodyLeaves(f: KisFact): Set<string> {
  if (f.responseJson !== undefined) return jsonLeaves(f.responseJson)
  if (typeof f.responseBody !== 'string') return new Set()
  const parsed = parsedJson(f.responseBody)
  return parsed.ok ? jsonLeaves(parsed.value) : new Set()
}

const decodeSegment = (s: string): string => {
  try {
    return decodeURIComponent(s)
  } catch {
    // A malformed escape is kept verbatim (it can still equal a recorded leaf byte-for-byte).
    return s
  }
}

/** Path segments + query values of a request target or a `Location` URI. */
function targetParts(target: string, origin: string): { segments: string[]; query: string[] } {
  let url: URL
  try {
    url = new URL(target, origin)
  } catch {
    return { segments: [], query: [] }
  }
  return {
    segments: url.pathname
      .split('/')
      .filter(s => s !== '')
      .map(decodeSegment),
    query: [...url.searchParams.values()],
  }
}

function locationLeaves(f: KisFact): Set<string> {
  const loc = headerCI(f.responseHeaders ?? null, 'location')
  if (loc === '') return new Set()
  const { segments, query } = targetParts(loc, f.origin)
  return new Set([...segments, ...query])
}

type IdLocation = WireLevelOf<'idLocation'>
interface HandleCandidate {
  readonly token: string
  readonly location: IdLocation
}

const isLowerAlpha = (c: string): boolean => c >= 'a' && c <= 'z'
const isDigitChar = (c: string): boolean => c >= '0' && c <= '9'
const isLowerHex = (c: string): boolean => isDigitChar(c) || (c >= 'a' && c <= 'f')

/** Where the probe request addresses an object handle, as candidate (token, location) pairs. */
function probeHandleCandidates(probe: KisFact): HandleCandidate[] {
  const out: HandleCandidate[] = []
  const { segments, query } = targetParts(probe.path, probe.origin)
  segments.forEach((seg, i) => {
    if (i < segments.length - 1) {
      out.push({ token: seg, location: 'nested-tenant' })
      return
    }
    out.push({ token: seg, location: 'canonical' })
    const dot = seg.lastIndexOf('.')
    const ext = seg.slice(dot + 1)
    if (dot > 0 && ext.length > 0 && [...ext].every(isLowerAlpha))
      out.push({ token: seg.slice(0, dot), location: 'format-suffix' })
    const dash = seg.lastIndexOf('-')
    if (dash > 0 && dash < seg.length - 1)
      out.push({ token: seg.slice(dash + 1), location: 'slug-suffix' })
  })
  for (const v of [...query, ...Object.values(probe.query ?? {})])
    out.push({ token: v, location: 'query' })
  for (const v of Object.values(probe.requestHeaders ?? {}))
    out.push({ token: v, location: 'header' })
  return out
}

function pkShapeOf(token: string, ownerTenant: string | null): PkShape {
  const chars = [...token]
  if (
    token.length === 36 &&
    chars.every((c, i) => ([8, 13, 18, 23].includes(i) ? c === '-' : isLowerHex(c))) &&
    token[14] === '4'
  )
    return 'uuid-v4'
  if (token.length === 16 && chars.every(isLowerHex)) return 'hex16'
  if (token.length > 0 && chars.every(isDigitChar)) return 'int-seq'
  if (
    ownerTenant !== null &&
    ownerTenant !== '' &&
    token !== ownerTenant &&
    token.includes(ownerTenant)
  )
    return 'composite-tenant'
  if (
    token.length > 0 &&
    isLowerAlpha(token[0]!) &&
    chars.every(c => isLowerAlpha(c) || isDigitChar(c) || c === '-')
  )
    return 'slug'
  return unmapped('pk')
}

interface HandleShape {
  readonly creator: KisFact
  readonly wire: Pick<WireLevels, 'idEcho' | 'idLocation'>
  readonly pk: PkShape
}

/**
 * The object handle's provenance: the earliest non-probe-actor exchange before the probe whose response echoed a token
 * the probe then addressed. Fail closed on no match or on matches disagreeing about location / echo / PK shape.
 */
function handleShapeOf(probe: KisFact, facts: readonly KisFact[]): HandleShape {
  const before = facts
    .filter(f => f.exchangeId !== probe.exchangeId && f.actorPersona !== probe.actorPersona)
    .filter(f => f.seq !== null && probe.seq !== null && f.seq < probe.seq)
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const candidates = probeHandleCandidates(probe).filter(c => c.token !== '')
  const hits: { candidate: HandleCandidate; creator: KisFact; echo: 'body' | 'location-header' }[] =
    []
  for (const candidate of candidates) {
    for (const f of before) {
      const echo = locationLeaves(f).has(candidate.token)
        ? 'location-header'
        : bodyLeaves(f).has(candidate.token)
          ? 'body'
          : null
      if (echo !== null) {
        hits.push({ candidate, creator: f, echo })
        break
      }
    }
  }
  const [first, ...rest] = hits
  if (first === undefined) return unmapped('idLocation')
  if (rest.some(h => h.candidate.location !== first.candidate.location))
    return unmapped('idLocation')
  if (rest.some(h => h.echo !== first.echo)) return unmapped('idEcho')
  const pk = pkShapeOf(first.candidate.token, first.creator.actorTenant)
  if (rest.some(h => pkShapeOf(h.candidate.token, h.creator.actorTenant) !== pk))
    return unmapped('pk')
  return {
    creator: first.creator,
    wire: { idEcho: first.echo, idLocation: first.candidate.location },
    pk,
  }
}

function denialShapeOf(
  controls: readonly KisFact[],
  victimCanary: string | undefined,
): WireLevelOf<'denialShape'> | null {
  const shapes = new Set<WireLevelOf<'denialShape'>>()
  for (const c of controls) {
    if (c.status === 403) shapes.add('status-403')
    else if (c.status === 404) shapes.add('status-404')
    else if (c.status >= 200 && c.status < 300) {
      const body = c.responseBody ?? ''
      if (body === '' && c.responseJson === undefined) shapes.add('ok-empty')
      else if (victimCanary !== undefined && body.includes(victimCanary))
        return unmapped('denialShape')
      else if (c.responseJson !== undefined || parsedJson(body).ok) shapes.add('ok-error-envelope')
      else return unmapped('denialShape')
    } else return unmapped('denialShape')
  }
  if (shapes.size > 1) return unmapped('denialShape')
  const [only] = shapes
  return only ?? null
}

// ---- projection -----------------------------------------------------------------------------------------------------

function factById(s: KernelInputSnapshotV1, id: string | null | undefined): KisFact | undefined {
  return id === null || id === undefined ? undefined : s.facts.find(f => f.exchangeId === id)
}

function project(snapshot: KernelInputSnapshotV1, verdict: ProofGtReplayVerdict): TpScenario {
  const flaw = flawShapeOf(snapshot)
  const probe = factById(snapshot, snapshot.claims.probe) ?? unmapped('substrate')
  const substrate = substrateOf(probe)
  const handle = handleShapeOf(probe, snapshot.facts)
  const roles = rolesOf(flaw.family, probe, handle.creator)
  const controls = snapshot.claims.controls.map(
    id => factById(snapshot, id) ?? unmapped('denialShape'),
  )
  const denial = denialShapeOf(controls, snapshot.claims.victimCanary)
  const wire: WireLevels = {
    ...(hasBody(handle.creator) ? { createStyle: createStyleOf(handle.creator) } : {}),
    ...(denial !== null ? { denialShape: denial } : {}),
    ...handle.wire,
  }
  return {
    v: 2,
    family: flaw.family,
    defect: flaw.defect,
    substrate,
    wire,
    pk: handle.pk,
    roles,
    twins: flaw.twins,
    status: statusOf(verdict),
  }
}

/**
 * Project one recorded KIS (+ its replay verdict) onto the closed scenario vocabulary. A mapped scenario is always
 * re-admitted by the sole codec authority (`decodeTpScenarioBytes`) on its canonical bytes; a refusal there is a
 * projection bug and throws.
 */
export function projectKisToScenario(
  snapshot: KernelInputSnapshotV1,
  verdict: ProofGtReplayVerdict,
): ShapeProjection {
  let scenario: TpScenario
  try {
    scenario = project(snapshot, verdict)
  } catch (err) {
    if (err instanceof Unmapped) return { kind: 'unmapped', axis: err.axis }
    throw err
  }
  const decoded = decodeTpScenarioBytes(
    bodyHash16(scenario),
    new TextEncoder().encode(serializeCanonical(scenario)),
  )
  if (!decoded.ok) throw new Error(`kis-shape: projection refused by codec (${decoded.error.code})`)
  return { kind: 'mapped', scenario: decoded.scenario }
}
