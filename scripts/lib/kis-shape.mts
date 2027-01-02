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
import { isCrudMutationMethod } from '../../src/server/core/http/crud-methods.ts'
import { headerCI } from '../../src/server/core/http/header-read.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { isAnonymousKisFact } from '../../src/server/verify/policy-corroboration/wire-request.ts'
import { kisPayloadOf, kisQueryPairsOf } from '../../src/server/verify/replay/kis-capsule-arms.ts'
import type { KisCausalProofInput } from '../../src/server/verify/replay/kis-causal-capsule.ts'
import type { KisScenarioCapsule } from '../../src/server/verify/replay/kis-extended-capsules.ts'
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

const tenancyShape = (defect: DefectId): FlawShape => ({
  family: 'tenancy_canary',
  defect,
  twins: ['tenant-scoped-query'],
})
const ROLE_SHAPE: FlawShape = {
  family: 'intra_rbac',
  defect: 'missing-role-gate',
  twins: ['role-gate'],
}

/** A causal capsule by its closed `family` (and, where one family settles several boundaries, its own discriminant). */
function causalFlawShapeOf(c: KisCausalProofInput): FlawShape {
  switch (c.family) {
    case 'tenancy_canary':
      return tenancyShape('write')
    case 'tenancy_numeric_delta':
      return { family: 'conserved_balance', defect: 'write', twins: ['tenant-scoped-query'] }
    case 'intra_tenant_rbac':
      return ROLE_SHAPE
    case 'small_domain_transition':
      return 'crossTenant' in c ? tenancyShape('write') : ROLE_SHAPE
    case 'sensitive_disclosure':
      return c.boundary.dimension === 'cross_tenant'
        ? tenancyShape('strict-read')
        : c.boundary.dimension === 'intra_tenant_role'
          ? ROLE_SHAPE
          : unmapped('defect')
    case 'repeated_transition':
      return {
        family: 'repeated_transition',
        defect: 'repeated-transition',
        twins: ['single-use-transition'],
      }
    case 'mixed_op_race':
      return { family: 'mixed_op_race', defect: 'mixed-op-race', twins: ['atomic-transaction'] }
    case 'temporal_revocation':
      return {
        family: 'temporal_revocation',
        defect: 'revoked-credential-replay',
        twins: ['revocation-check'],
      }
    case 'jwt_oauth_bypass':
      return {
        family: 'jwt_oauth_bypass',
        defect: 'forged-credential',
        twins: ['signature-verification'],
      }
    case 'browser_exec':
      return {
        family: 'browser_exec',
        defect: c.delivery === 'direct_navigation' ? 'reflected-script' : 'stored-script',
        twins: ['output-encoding'],
      }
    case 'oob_custody':
      return { family: 'oob_custody', defect: 'oob-callback', twins: ['egress-allowlist'] }
    case 'blind_exec':
      return { family: 'blind_exec', defect: 'blind-eval', twins: ['expression-inert'] }
    // The closed vocabulary names no field-scope, missing-authentication or exported-artifact defect.
    case 'field_scope_rls':
    case 'missing_authentication':
    case 'exported_artifact_read':
      return unmapped('defect')
    default:
      return assertNever(c)
  }
}

function scenarioFlawShapeOf(c: KisScenarioCapsule): FlawShape {
  switch (c.family) {
    case 'cross_account_enrollment':
      return unmapped('defect')
    case 'same_tenant_refused_then_done':
    case 'self_role_grant':
      return ROLE_SHAPE
    case 'economic_conservation':
      return {
        family: 'conserved_balance',
        defect: 'conservation-burst',
        twins: ['atomic-transaction'],
      }
    case 'query_differential':
    case 'field_scope_rls':
    // The closed vocabulary names no defect of a directly called oracle.
    case 'protocol_state':
    case 'auth_state_machine':
    case 'browser_csrf':
    case 'terminal':
      return unmapped('defect')
    default:
      return assertNever(c)
  }
}

/** The flaw a capsule judged, from the one kernel input it carries (`kisPayloadOf`). */
function flawShapeOf(s: KernelInputSnapshotV1): FlawShape {
  const payload = kisPayloadOf(s)
  switch (payload.kind) {
    case 'host_gap':
      return unmapped('defect')
    case 'causal':
      return causalFlawShapeOf(payload.capsule.causal)
    case 'header_contract':
      return payload.capsule.headerContract.mode === 'open_redirect'
        ? { family: 'header_contract', defect: 'open-redirect', twins: ['redirect-allowlist'] }
        : unmapped('defect')
    case 'scenario':
      return scenarioFlawShapeOf(payload.capsule.scenario)
    case 'exchange_facts':
      return exchangeFactFlawShapeOf(s)
    default:
      return assertNever(payload)
  }
}

function exchangeFactFlawShapeOf(s: KernelInputSnapshotV1): FlawShape {
  if (s.oracle === 'tenancy_canary' || s.oracle === 'matrix_sweep') {
    const mode = s.claims.mode
    const defect =
      mode !== undefined && Object.hasOwn(TENANCY_DEFECT_OF_MODE, mode)
        ? TENANCY_DEFECT_OF_MODE[mode]!
        : unmapped('defect')
    return tenancyShape(defect)
  }
  if (s.oracle === 'access_control' || s.oracle === 'intra_tenant_rbac_bfla') {
    return ROLE_SHAPE
  }
  if (s.oracle === 'flow_canary') {
    return { family: 'flow_canary', defect: 'canary-flow', twins: ['tenant-scoped-query'] }
  }
  return unmapped('defect')
}

// ---- roles (persona equality only; role names are never read as semantics) -----------------------------------------

/** The recorded tenant / role of a fact's actor: the fact's own stamp, else the capsule's persona row for its handle. */
function actorOf(s: KernelInputSnapshotV1, f: KisFact) {
  const persona = s.personas.find(p => p.handle === f.actorPersona)
  return {
    tenant: f.actorTenant ?? persona?.tenantRef ?? null,
    role: f.actorRole ?? persona?.role ?? null,
  }
}

function rolesOf(
  s: KernelInputSnapshotV1,
  family: TpFamily,
  probe: KisFact,
  victim: KisFact,
): RoleTopology {
  // A signed-out probe of an owned object: nobody inside the owner's tenant sent it.
  if (family === 'tenancy_canary' && isAnonymousKisFact(s, probe) && !isAnonymousKisFact(s, victim))
    return 'owner-outsider'
  const p = actorOf(s, probe)
  const v = actorOf(s, victim)
  if (p.tenant === null || v.tenant === null || probe.actorPersona === victim.actorPersona)
    return unmapped('roles')
  if (p.tenant !== v.tenant) return family === 'intra_rbac' ? unmapped('roles') : 'two-tenant-peers'
  if (family === 'tenancy_canary') return 'owner-outsider'
  if (family === 'intra_rbac' && p.role !== null && v.role !== null && p.role !== v.role)
    return 'member-admin'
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

/** A JSON document media type: `application/json` or any RFC 6839 `+json` structured suffix. */
const isJsonMedia = (t: string): boolean => t === 'application/json' || t.endsWith('+json')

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

/**
 * The wire codec the probe was served over (`SubstrateId`). An exchange with no body in either direction names no media
 * type of its own (a `204` delete, a bare redirect): it is served by the codec of the exchange that names its object.
 */
function substrateOf(probe: KisFact, creator: KisFact | null): SubstrateId {
  if (probe.status === 101) return 'websocket'
  const req = hasBody(probe) ? mediaTypeOf(probe.requestHeaders) : ''
  if (req === 'application/graphql') return 'graphql'
  if (isJsonMedia(req)) return requestIsGraphqlJson(probe) ? 'graphql' : 'json-rest'
  if (req === 'application/x-www-form-urlencoded' || req === 'multipart/form-data')
    return 'form-post'
  if (req !== '') return unmapped('substrate')
  const res = mediaTypeOf(probe.responseHeaders)
  if (res === 'application/graphql-response+json') return 'graphql'
  if (isJsonMedia(res)) return 'json-rest'
  if (res === 'text/x-component') return 'rsc-flight'
  if (res === 'text/html') return 'form-post'
  if (res === '' && creator !== null) return substrateOf(creator, null)
  return unmapped('substrate')
}

function createStyleOf(create: KisFact): WireLevelOf<'createStyle'> {
  const t = mediaTypeOf(create.requestHeaders)
  if (isJsonMedia(t)) return 'json'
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

/** `body`: the handle rides the request body, which the closed `idLocation` axis has no level for (the axis is omitted). */
type HandleLocation = WireLevelOf<'idLocation'> | 'body'
interface HandleCandidate {
  readonly token: string
  readonly location: HandleLocation
}

const isLowerAlpha = (c: string): boolean => c >= 'a' && c <= 'z'
const isDigitChar = (c: string): boolean => c >= '0' && c <= '9'
const isLowerHex = (c: string): boolean => isDigitChar(c) || (c >= 'a' && c <= 'f')

/** Value leaves of a recorded request body: a JSON document's (GraphQL `variables` included) or a urlencoded form's. */
function requestBodyLeaves(f: KisFact): Set<string> {
  if (!hasBody(f)) return new Set()
  if (typeof f.requestBody !== 'string') return jsonLeaves(f.requestBody)
  if (mediaTypeOf(f.requestHeaders) === 'application/x-www-form-urlencoded')
    return new Set(new URLSearchParams(f.requestBody).values())
  const parsed = parsedJson(f.requestBody)
  return parsed.ok ? jsonLeaves(parsed.value) : new Set()
}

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
  for (const v of [...query, ...kisQueryPairsOf(probe).map(([, value]) => value)])
    out.push({ token: v, location: 'query' })
  for (const v of Object.values(probe.requestHeaders ?? {}))
    out.push({ token: v, location: 'header' })
  for (const v of requestBodyLeaves(probe)) out.push({ token: v, location: 'body' })
  return out
}

/** An opaque object id by its own grammar (never a route word): UUIDv4, 16-hex, or a decimal integer. */
function opaquePkOf(token: string): Extract<PkShape, 'uuid-v4' | 'hex16' | 'int-seq'> | null {
  const chars = [...token]
  if (
    token.length === 36 &&
    chars.every((c, i) => ([8, 13, 18, 23].includes(i) ? c === '-' : isLowerHex(c))) &&
    token[14] === '4'
  )
    return 'uuid-v4'
  if (token.length === 16 && chars.every(isLowerHex)) return 'hex16'
  return token.length > 0 && chars.every(isDigitChar) ? 'int-seq' : null
}

function pkShapeOf(token: string, ownerTenant: string | null): PkShape {
  const opaque = opaquePkOf(token)
  if (opaque !== null) return opaque
  const chars = [...token]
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

interface HandleHit {
  readonly candidate: HandleCandidate
  readonly creator: KisFact
  readonly echo: WireLevelOf<'idEcho'>
  /** A mutation whose own request target did not carry the token answered with it: its response minted it. */
  readonly minted: boolean
}

/** The exchange of `facts` that minted each candidate token, else the first whose response echoed it. */
function handleHits(
  candidates: readonly HandleCandidate[],
  facts: readonly KisFact[],
  ledger: readonly KisFact[],
): readonly HandleHit[] {
  const views = facts.map(f => {
    const own = targetParts(f.path, f.origin)
    // A route word every earlier request already spelled is not minted by a `Location` that repeats it.
    const words = ledger
      .filter(e => e.seq !== null && f.seq !== null && e.seq < f.seq)
      .flatMap(e => targetParts(e.path, e.origin).segments)
      .filter(w => opaquePkOf(w) === null)
    const sent = new Set([
      ...own.segments,
      ...own.query,
      ...words,
      ...kisQueryPairsOf(f).map(([, v]) => v),
    ])
    const mints = (token: string): boolean => isCrudMutationMethod(f.method) && !sent.has(token)
    return { f, location: locationLeaves(f), body: bodyLeaves(f), mints }
  })
  return candidates.flatMap((candidate): HandleHit[] => {
    const { token } = candidate
    const echoes = views.filter(x => x.location.has(token) || x.body.has(token))
    const v = echoes.find(x => x.mints(token)) ?? echoes[0]
    if (v === undefined) return []
    const echo = v.location.has(token) ? 'location-header' : 'body'
    return [{ candidate, creator: v.f, echo, minted: v.mints(token) }]
  })
}

/**
 * The hits that can be the object handle. A token the echoing response minted outranks one its own request target
 * already carried (a static route segment, a parent id), and a URL / header address outranks a body leaf.
 */
function handleHitsOf(hits: readonly HandleHit[]): readonly HandleHit[] {
  const minted = hits.some(h => h.minted) ? hits.filter(h => h.minted) : hits
  const addressed = minted.filter(h => h.candidate.location !== 'body')
  if (addressed.length === 0) return minted
  // An opaque id outranks a route word a response repeated; of several path ids the deepest is the object.
  const opaque = addressed.filter(h => opaquePkOf(h.candidate.token) !== null)
  const inPath = opaque.filter(h => isPathLocation(h.candidate.location))
  if (inPath.length === 0) return opaque.length > 0 ? opaque : addressed
  return [...opaque.filter(h => !isPathLocation(h.candidate.location)), inPath.at(-1)!]
}

const isPathLocation = (l: HandleLocation): boolean => l === 'canonical' || l === 'nested-tenant'

/**
 * The handle no recorded response echoed: another principal's host-cited exchange (the anchor, else a control on the
 * probed target) addressed the same opaque id in its own URL, so the object is shared but its create named no id
 * (`idEcho: none`). Only an opaque id qualifies: a shared route word is no object. The deepest shared one is the object
 * (an outer one is its parent).
 */
function addressedHandleOf(s: KernelInputSnapshotV1, probe: KisFact): readonly HandleHit[] {
  const cited = [s.claims.anchor, ...s.claims.controls]
    .map(id => factById(s, id))
    .filter(f => f !== undefined)
    .filter(f => f.actorPersona !== probe.actorPersona)
  const ids = probeHandleCandidates(probe).filter(
    c => (isPathLocation(c.location) || c.location === 'query') && opaquePkOf(c.token) !== null,
  )
  const anchor = cited.find(f => f.exchangeId === s.claims.anchor)
  for (const witness of [anchor, cited.find(f => f.path === probe.path)]) {
    if (witness === undefined) continue
    const own = targetParts(witness.path, witness.origin)
    const shared = new Set([...own.segments, ...own.query])
    const hit = ids.findLast(c => shared.has(c.token))
    if (hit !== undefined)
      return [{ candidate: hit, creator: anchor ?? witness, echo: 'none', minted: false }]
  }
  return []
}

/**
 * The object handle's provenance: the host-cited anchor exchange when its response minted a token the probe then
 * addressed, else the non-probe-actor exchange before the probe that minted (or first echoed) one, else the id a cited
 * exchange addressed (`addressedHandleOf`). Fail closed on no match or on matches disagreeing about location / echo /
 * PK shape.
 */
function handleShapeOf(s: KernelInputSnapshotV1, probe: KisFact): HandleShape {
  const before = s.facts
    .filter(f => f.exchangeId !== probe.exchangeId && f.actorPersona !== probe.actorPersona)
    .filter(f => f.seq !== null && probe.seq !== null && f.seq < probe.seq)
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const candidates = probeHandleCandidates(probe).filter(c => c.token !== '')
  const anchor = before.filter(f => f.exchangeId === s.claims.anchor)
  const anchored = handleHitsOf(handleHits(candidates, anchor, s.facts).filter(h => h.minted))
  const echoed = handleHitsOf(handleHits(candidates, before, s.facts))
  // A minted or opaque echoed token is the object; a merely repeated route word yields to a cited shared address.
  const named = echoed.some(h => h.minted || opaquePkOf(h.candidate.token) !== null)
  const addressed = named ? [] : addressedHandleOf(s, probe)
  const [first, ...rest] =
    anchored.length > 0 ? anchored : addressed.length > 0 ? addressed : echoed
  if (first === undefined) return unmapped('idLocation')
  const { location, token } = first.candidate
  if (rest.some(h => h.candidate.location !== location)) return unmapped('idLocation')
  // Body leaves carry every field of the payload: two of them echoed is no single handle.
  if (location === 'body' && rest.some(h => h.candidate.token !== token))
    return unmapped('idLocation')
  if (rest.some(h => h.echo !== first.echo)) return unmapped('idEcho')
  const pkOf = (h: HandleHit): PkShape => pkShapeOf(h.candidate.token, actorOf(s, h.creator).tenant)
  const pk = pkOf(first)
  if (rest.some(h => pkOf(h) !== pk)) return unmapped('pk')
  return {
    creator: first.creator,
    wire: { idEcho: first.echo, ...(location === 'body' ? {} : { idLocation: location }) },
    pk,
  }
}

/** The controls that show a denial: another principal's request for the probed target (never the owner's or the prober's own). */
const isDenialControl = (c: KisFact, probe: KisFact, creator: KisFact): boolean =>
  c.actorPersona !== creator.actorPersona &&
  c.actorPersona !== probe.actorPersona &&
  c.path === probe.path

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
  const handle = handleShapeOf(snapshot, probe)
  const substrate = substrateOf(probe, handle.creator)
  const roles = rolesOf(snapshot, flaw.family, probe, handle.creator)
  const controls = snapshot.claims.controls
    .map(id => factById(snapshot, id) ?? unmapped('denialShape'))
    .filter(c => isDenialControl(c, probe, handle.creator))
  const denial = denialShapeOf(controls, snapshot.claims.victimCanary)
  const wire: WireLevels = {
    ...(hasBody(handle.creator) &&
    (handle.wire.idEcho !== 'none' || handle.creator.exchangeId === snapshot.claims.anchor)
      ? { createStyle: createStyleOf(handle.creator) }
      : {}),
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
