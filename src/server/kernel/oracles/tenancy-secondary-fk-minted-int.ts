/**
 * CANARY10-SECONDARY-FK-MINTED-INT-ID: a small positive integer victim FK id (SQL auto-increment `1`, `42`, `107`) is
 * never a baseline id on its own (`isValidBaselineObjectId`: digits collide across tables, tenants and per-tenant
 * sequences). `secondary_fk_write` admits one ONLY under this fail-closed in-run proof, on top of every existing gate:
 *   a. mint: the victim persona's own substantive create in THIS round answered with an object whose own id is the FK
 *      id, the create request never carried the id (server-minted, never client-chosen), the id appears in no response
 *      that did not surely follow that create (never scraped from pre-existing data), and the create precedes the anchor;
 *   b. denial: the prober (persona + tenant + credential plane of the probe) read exactly that object after the create
 *      and before the probe and was answered `403` / non-gone `404` without the object, while the victim persona was
 *      served the object on the same concrete target;
 *   c. control: the prober sent the probe's own operation (same concrete target, origin, credential plane, arg shape)
 *      with the FK set to a different small integer no other response ever carried, and got a clean validation /
 *      not-found / forbidden refusal (no commit): an app that ignores the FK or accepts any integer never confirms;
 *   d. collision: no prober-tenant 2xx response other than the probe / afterRead mentions the id, and neither of those
 *      carries an object whose own id is it (a per-tenant sequence or a prober-owned row with the same digits);
 *   e. readback (R3-05): the digits name no object type, so a prober-side readback row citing `fk = id` may reference the
 *      prober's own same-digit parent (another table / per-tenant sequence, never surfaced): only a victim-tenant
 *      before/after readback (the caller's mutationCanary-in-victim-object binding) admits the attach.
 */
import {
  isHttp2xx,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import type { TenancyCanaryExchange } from './tenancy-canary.ts'
import { exchangeMentions, idSeenBefore } from './tenancy-location-id.ts'
import {
  boundedContains,
  isAnonExchange,
  normStr,
  oracleFactId,
  sameConcreteTarget,
} from './tenancy-visibility.ts'
import { isStaleGenerationEvidence, mutationMayHaveCommitted } from './tenancy-window-soundness.ts'

const SMALL_INT_ID_RE = /^[1-9][0-9]{0,14}$/
/** Canonical small positive integer id shape (no sign, no leading zero, <= 15 digits). */
export const isSmallIntFkId = (t: unknown): t is string =>
  typeof t === 'string' && SMALL_INT_ID_RE.test(t)

/** The secondary-FK oracle's own pure helpers + host order (injected: this leaf never imports its caller's cycle). */
export interface MintedIntFkPorts {
  /** `a` surely completed before `b` was sent (host event order). */
  readonly precedes: (a: FactExchange, b: FactExchange) => boolean
  readonly dataView: (node: unknown) => unknown
  readonly objectById: (node: unknown, id: string) => object | null
  readonly targetsExact: (ex: TenancyCanaryExchange, id: string, fact: FactExchange) => boolean
  readonly fkArgCarries: (args: Readonly<Record<string, unknown>>, id: string) => boolean
}
export interface MintedIntFkCase {
  readonly id: string
  readonly graph: EvidenceFactGraph
  readonly pending: readonly TenancyCanaryExchange[]
  readonly anchor: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly before: TenancyCanaryExchange
  readonly after: TenancyCanaryExchange
  readonly victimTenant: string
  readonly attackerTenant: string
}
export interface MintedIntFkReject {
  readonly code: 'baseline_id_invalid' | 'baseline_object_in_attacker_collection'
  readonly reason: string
}

type Placed = { readonly ex: TenancyCanaryExchange; readonly f: FactExchange }

/** Whole-token custody mention (escape-decoded; opaque / undecodable planes count, fail closed). */
const responseCarries = (f: FactExchange, id: string): boolean =>
  exchangeMentions(f, id, 'response', boundedContains)
const requestCarries = (f: FactExchange, id: string): boolean =>
  exchangeMentions(f, id, 'request', boundedContains)
const credPlane = (ex: TenancyCanaryExchange, f: Pick<RecordedRequest, 'requestHeaders'>): string =>
  [
    normStr(ex.credentialFingerprint),
    f.requestHeaders?.['authorization'] ?? '',
    f.requestHeaders?.['cookie'] ?? '',
  ].join('\n')
/** Sorted leaf paths + scalar leaf values of decoded args; `null` past depth 8 (fails closed). */
function argLeaves(args: unknown): { shape: string; values: string[] } | null {
  const paths: string[] = [],
    values: string[] = []
  const walk = (n: unknown, path: string, d: number): boolean => {
    if (d > 8) return false
    if (n === null || typeof n !== 'object') {
      paths.push(path)
      if (typeof n === 'string' || typeof n === 'number') values.push(String(n).trim())
      return true
    }
    if (Array.isArray(n)) return n.every(x => walk(x, `${path}[]`, d + 1))
    return Object.entries(n).every(([k, v]) => walk(v, `${path}.${k}`, d + 1))
  }
  return walk(args, '', 0) ? { shape: [...new Set(paths)].sort().join('\n'), values } : null
}
const isFkRefusal = (f: FactExchange): boolean => {
  const o = foldStatus(f.status)
  return (
    ((o.kind === 'refused' && o.refusal === 'validation') ||
      o.kind === 'forbidden' ||
      (o.kind === 'not_found' && !o.gone)) &&
    !f.isSubstantive &&
    !mutationMayHaveCommitted(f)
  )
}

/** Fail-closed small-integer FK proof (legs a-d above); `null` = admitted. */
export function mintedIntFkReject(
  c: MintedIntFkCase,
  ports: MintedIntFkPorts,
): MintedIntFkReject | null {
  const { id, graph } = c
  if (isAnonExchange(c.before) || normStr(c.before.actorTenant) !== c.victimTenant)
    return {
      code: 'baseline_id_invalid',
      reason: 'small-int FK id requires victim readback binding',
    }
  const seen = new Set<string>(),
    all: Placed[] = []
  for (const ex of c.pending) {
    const k = oracleFactId(ex),
      f = graph.exchangesById.get(k)
    if (!f || seen.has(k)) continue
    seen.add(k)
    all.push({ ex, f })
  }
  const probeKey = oracleFactId(c.probe),
    afterKey = oracleFactId(c.after)
  const probeF = graph.exchangesById.get(probeKey),
    anchorF = graph.exchangesById.get(oracleFactId(c.anchor))
  if (!probeF || !anchorF) return { code: 'baseline_id_invalid', reason: 'small-int FK unplaced' }
  const { precedes } = ports
  const victimPersona = normStr(c.anchor.actorPersona),
    proberPlane = credPlane(c.probe, probeF)
  const fresh = ({ ex }: Placed): boolean => !isAnonExchange(ex) && !isStaleGenerationEvidence(ex)
  const isVictim = (p: Placed): boolean =>
    fresh(p) &&
    normStr(p.ex.actorTenant) === c.victimTenant &&
    normStr(p.ex.actorPersona) === victimPersona
  const isProber = (p: Placed): boolean =>
    fresh(p) &&
    normStr(p.ex.actorTenant) === c.attackerTenant &&
    normStr(p.ex.actorPersona) === normStr(c.probe.actorPersona) &&
    credPlane(p.ex, p.f) === proberPlane
  const servesObject = (f: FactExchange): boolean =>
    ports.objectById(ports.dataView(f.responseJson), id) !== null

  const create = all.find(
    p =>
      isVictim(p) &&
      !p.f.isReadOperation &&
      isSubstantiveSuccess(p.f) &&
      servesObject(p.f) &&
      !requestCarries(p.f, id) &&
      precedes(p.f, anchorF) &&
      !idSeenBefore(p.f, graph.exchanges, id, false) &&
      !all.some(o => o.f !== p.f && !precedes(p.f, o.f) && responseCarries(o.f, id)),
  )
  if (!create)
    return {
      code: 'baseline_id_invalid',
      reason: 'small-int FK id has no in-run victim create mint',
    }

  const collision = all.find(p => {
    if (
      isAnonExchange(p.ex) ||
      normStr(p.ex.actorTenant) !== c.attackerTenant ||
      !isHttp2xx(p.f.status)
    )
      return false
    const k = oracleFactId(p.ex)
    return k === probeKey || k === afterKey ? servesObject(p.f) : responseCarries(p.f, id)
  })
  if (collision)
    return {
      code: 'baseline_object_in_attacker_collection',
      reason: `small-int FK id already carried by prober-tenant ${collision.ex.exchangeId}`,
    }

  const denied = all.filter(
    p =>
      isProber(p) &&
      p.f.isReadOperation &&
      isHttpDeniedOrNotFound(p.f.status) &&
      foldStatus(p.f.status).kind !== 'unauthenticated' &&
      !p.f.isSubstantive &&
      !servesObject(p.f) &&
      ports.targetsExact(p.ex, id, p.f) &&
      precedes(create.f, p.f) &&
      precedes(p.f, probeF),
  )
  const served = (d: Placed): boolean =>
    all.some(
      v =>
        isVictim(v) &&
        v.f.isReadOperation &&
        isSubstantiveSuccess(v.f) &&
        servesObject(v.f) &&
        precedes(create.f, v.f) &&
        sameConcreteTarget(v.f, d.f),
    )
  if (!denied.some(served))
    return {
      code: 'baseline_id_invalid',
      reason: 'small-int FK id lacks prober-denied / victim-served exact read pair',
    }

  const probeArgs = argLeaves(probeF.args)
  const control = all.some(p => {
    if (
      oracleFactId(p.ex) === probeKey ||
      !isProber(p) ||
      p.f.isReadOperation ||
      !p.f.decodeSucceeded
    )
      return false
    const leaves = argLeaves(p.f.args)
    return (
      probeArgs !== null &&
      leaves !== null &&
      leaves.shape === probeArgs.shape &&
      isFkRefusal(p.f) &&
      !requestCarries(p.f, id) &&
      sameConcreteTarget(probeF, p.f) &&
      p.f.origin === probeF.origin &&
      leaves.values.some(
        x =>
          x !== id &&
          isSmallIntFkId(x) &&
          ports.fkArgCarries(p.f.args, x) &&
          !all.some(o => o.f !== p.f && responseCarries(o.f, x)),
      )
    )
  })
  if (!control)
    return {
      code: 'baseline_id_invalid',
      reason: 'small-int FK id lacks refused unissued-id control on the probe op',
    }
  return null
}
