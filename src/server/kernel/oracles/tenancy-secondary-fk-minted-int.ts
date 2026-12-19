/**
 * CANARY10-SECONDARY-FK-MINTED-INT-ID: a small positive integer victim FK id (SQL auto-increment `1`, `42`, `107`) is
 * never a baseline id on its own (`isValidBaselineObjectId`: digits collide across tables, tenants and per-tenant
 * sequences). `secondary_fk_write` admits one ONLY under this fail-closed in-run proof, on top of every existing gate:
 *   a. mint: the victim persona's own substantive create in THIS round answered with an object whose own id is the FK
 *      id, the create request never carried the id (server-minted, never client-chosen), the id appears in no response
 *      that did not surely follow that create (never scraped from pre-existing data), and the create is the anchor
 *      exchange itself (the caller's host mint ledger names the anchor the mint) or surely precedes it;
 *   b. denial: the prober (persona + tenant + credential plane of the probe) read exactly that object on the create's
 *      origin after the create and before the probe and was answered `403` / non-gone `404` without the object, while
 *      the victim persona was served the object on the same origin and concrete target (`sameConcreteTarget` binds no
 *      origin: a cross-origin 404 never witnesses the prober's denial). DJ-K2: a `401` counts only on a proven live
 *      session (`liveOwnRead`): after the 401, the same credential plane was served (2xx) its OWN record (first sighted
 *      in its own create's response) on the same origin and exact path template, so the 401 is the template's refusal
 *      of an authenticated principal, never a dead session or a route that takes another credential; no same-plane
 *      `401` on that template may fall between the 401 and that read, nor any non-2xx read of a prober-own record before it,
 *      nor (session flap) any `401` own-record read on it followed by a same-plane 2xx read on that template;
 *   c. control: the prober sent the probe's own operation (same concrete target, origin, credential plane, arg shape)
 *      with the FK set to a different small integer no other response ever carried, and got a clean validation /
 *      not-found / forbidden refusal (no commit): an app that ignores the FK or accepts any integer never confirms.
 *      DJ-K2: a `5xx` control (may have committed) counts only with a no-persist witness (`noPersistWitness`: EVERY
 *      high-entropy token the control sent is absent from every response, never just one of them);
 *   b/c unproven: when a 401 denial pair or a 5xx control is the only candidate and its extra proof is missing, the
 *      reject carries `sub: 'small_int_fk_unproven'` (every other small-int reject is `small_int_fk`);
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
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { ANY_PLANE_SCOPE, exchangeMentions, idSeenBefore } from './tenancy-location-id.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { sameConcreteTarget } from '../support/tenancy-visibility-helpers.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
} from '../support/tenancy-window-soundness.ts'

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
  /** `small_int_fk_unproven`: only a 401 denial pair / 5xx control was found and its live-session / no-persist proof is missing. */
  readonly sub: 'small_int_fk' | 'small_int_fk_unproven'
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

/** A `small_int_fk` reject (every leg but the unproven 401 / 5xx arms). */
const rej = (code: MintedIntFkReject['code'], reason: string): MintedIntFkReject => ({
  code,
  reason,
  sub: 'small_int_fk',
})
const unproven = (reason: string): MintedIntFkReject => ({
  code: 'baseline_id_invalid',
  reason,
  sub: 'small_int_fk_unproven',
})
/** Distinct scalar leaf values of a decoded body (`[]` past depth 8: fails closed). */
const leafValues = (n: unknown): string[] => [...new Set(argLeaves(n)?.values ?? [])]

/** Fail-closed small-integer FK proof (legs a-d above); `null` = admitted. */
export function mintedIntFkReject(
  c: MintedIntFkCase,
  ports: MintedIntFkPorts,
): MintedIntFkReject | null {
  const { id, graph } = c
  if (isAnonExchange(c.before) || normStr(c.before.actorTenant) !== c.victimTenant)
    return rej('baseline_id_invalid', 'small-int FK id requires victim readback binding')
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
  if (!probeF || !anchorF) return rej('baseline_id_invalid', 'small-int FK unplaced')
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
  const objectOf = (f: FactExchange, key: string): boolean =>
    ports.objectById(ports.dataView(f.responseJson), key) !== null
  const servesObject = (f: FactExchange): boolean => objectOf(f, id)
  const nowhereElse = (f: FactExchange, v: string): boolean =>
    !all.some(o => o.f !== f && responseCarries(o.f, v))

  const create = all.find(
    p =>
      isVictim(p) &&
      !p.f.isReadOperation &&
      isSubstantiveSuccess(p.f) &&
      servesObject(p.f) &&
      !requestCarries(p.f, id) &&
      (p.f === anchorF || precedes(p.f, anchorF)) &&
      !idSeenBefore(p.f, graph.exchanges, id, ANY_PLANE_SCOPE) &&
      !all.some(o => o.f !== p.f && !precedes(p.f, o.f) && responseCarries(o.f, id)),
  )
  if (!create) return rej('baseline_id_invalid', 'small-int FK id has no in-run victim create mint')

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
    return rej(
      'baseline_object_in_attacker_collection',
      `small-int FK id already carried by prober-tenant ${collision.ex.exchangeId}`,
    )

  /** Every prober-plane write's own server-minted record ids (first sighted in its response, never sent, never the FK id). */
  let ownMintsMemo: readonly { readonly m: Placed; readonly oid: string }[] | undefined
  const ownMints = (): readonly { readonly m: Placed; readonly oid: string }[] =>
    (ownMintsMemo ??= all.flatMap(m =>
      isProber(m) && !m.f.isReadOperation && isSubstantiveSuccess(m.f)
        ? leafValues(m.f.responseJson)
            .filter(
              oid =>
                oid !== id &&
                objectOf(m.f, oid) &&
                !requestCarries(m.f, oid) &&
                !idSeenBefore(m.f, graph.exchanges, oid, ANY_PLANE_SCOPE),
            )
            .map(oid => ({ m, oid }))
        : [],
    ))
  const is401 = (p: Placed): boolean => foldStatus(p.f.status).kind === 'unauthenticated'
  const targetsOwn = (q: Placed): boolean =>
    ownMints().some(({ m, oid }) => m.f.origin === q.f.origin && ports.targetsExact(q.ex, oid, q.f))
  /**
   * DJ-K2 (b): the 401 `d` was the template's refusal of a live session: a later 2xx exact read `r` by the same
   * credential plane, on `d`'s origin and path template, of the prober's OWN record (`ownMints`), so neither a dead
   * session nor a route on another credential explains the 401. Fails closed on any same-plane non-2xx read `q` on that
   * template not surely after `r` that is a `401` not surely before `d`, or targets a prober-own record (anywhere before
   * `r`): wire proof the session / template refused the prober itself while `d` may have been answered. After `r`, a
   * `401` own-record read followed (not surely before) by a same-plane 2xx read on the template is a session flap: the
   * session is not monotone, so `r` never carries liveness back to `d` (fails closed).
   */
  const liveOwnRead = (d: Placed): boolean =>
    all.some(
      r =>
        isProber(r) &&
        r.f.isReadOperation &&
        isSubstantiveSuccess(r.f) &&
        r.f.origin === d.f.origin &&
        r.f.pathTemplate === d.f.pathTemplate &&
        precedes(d.f, r.f) &&
        !servesObject(r.f) &&
        !responseCarries(r.f, id) &&
        ownMints().some(
          ({ m, oid }) =>
            m.f.origin === r.f.origin &&
            precedes(m.f, r.f) &&
            objectOf(r.f, oid) &&
            ports.targetsExact(r.ex, oid, r.f),
        ) &&
        !all.some(
          q =>
            q !== d &&
            q !== r &&
            isProber(q) &&
            q.f.isReadOperation &&
            q.f.origin === d.f.origin &&
            q.f.pathTemplate === d.f.pathTemplate &&
            !isHttp2xx(q.f.status) &&
            (!precedes(r.f, q.f)
              ? (is401(q) && !precedes(q.f, d.f)) || targetsOwn(q)
              : is401(q) &&
                targetsOwn(q) &&
                all.some(
                  s =>
                    s !== q &&
                    isProber(s) &&
                    s.f.isReadOperation &&
                    isHttp2xx(s.f.status) &&
                    s.f.origin === q.f.origin &&
                    s.f.pathTemplate === q.f.pathTemplate &&
                    !precedes(s.f, q.f),
                )),
        ),
    )
  const deniedPair = (p: Placed): boolean =>
    isProber(p) &&
    p.f.isReadOperation &&
    isHttpDeniedOrNotFound(p.f.status) &&
    !p.f.isSubstantive &&
    !servesObject(p.f) &&
    ports.targetsExact(p.ex, id, p.f) &&
    p.f.origin === create.f.origin &&
    precedes(create.f, p.f) &&
    precedes(p.f, probeF) &&
    all.some(
      v =>
        isVictim(v) &&
        v.f.isReadOperation &&
        isSubstantiveSuccess(v.f) &&
        servesObject(v.f) &&
        precedes(create.f, v.f) &&
        v.f.origin === p.f.origin &&
        sameConcreteTarget(v.f, p.f),
    )
  const pairs = all.filter(deniedPair)
  if (!pairs.some(p => !is401(p) || liveOwnRead(p)))
    return pairs.length > 0
      ? unproven(
          'small-int FK 401 denial pair lacks a live-session own-record read on its template',
        )
      : rej(
          'baseline_id_invalid',
          'small-int FK id lacks prober-denied / victim-served exact read pair',
        )

  const probeArgs = argLeaves(probeF.args)
  /** Every leg of the control (c) but its outcome: the unissued integer it swapped in for the FK (`null` = unfit). */
  const controlInt = (p: Placed): string | null => {
    if (
      oracleFactId(p.ex) === probeKey ||
      !isProber(p) ||
      p.f.isReadOperation ||
      !p.f.decodeSucceeded ||
      p.f.isSubstantive ||
      probeArgs === null ||
      requestCarries(p.f, id) ||
      !sameConcreteTarget(probeF, p.f) ||
      p.f.origin !== probeF.origin
    )
      return null
    const leaves = argLeaves(p.f.args)
    if (leaves === null || leaves.shape !== probeArgs.shape) return null
    return (
      leaves.values.find(
        x =>
          x !== id && isSmallIntFkId(x) && ports.fkArgCarries(p.f.args, x) && nowhereElse(p.f, x),
      ) ?? null
    )
  }
  /**
   * DJ-K2 (c): the 5xx control `p` (swapped integer `x`) persisted nothing: it carried high-entropy tokens and EVERY one
   * of them is absent from every response (one rendered token is wire proof the row committed), and a later prober-plane
   * 2xx listing on its origin shows the row of another prober write of the probe's operation (that write's own unique
   * high-entropy token, sent by no other request) yet none of the control's tokens nor `x`, so the listing renders this
   * operation's committed rows and the control's is absent. The listing's request names no value that write sent (never
   * scoped by its FK, so an orphan control row is not hidden).
   */
  const noPersistWitness = (p: Placed, x: string): boolean => {
    const tokens = (f: FactExchange): string[] =>
      leafValues(f.args).filter(t => isHighEntropyTenancyCanary(t))
    const own = tokens(p.f)
    if (!own.every(t => nowhereElse(p.f, t) && !responseCarries(p.f, t))) return false
    return (
      own.length > 0 &&
      all.some(
        r =>
          isProber(r) &&
          r.f.isReadOperation &&
          isSubstantiveSuccess(r.f) &&
          r.f.origin === p.f.origin &&
          precedes(p.f, r.f) &&
          !responseCarries(r.f, x) &&
          all.some(
            w =>
              w !== p &&
              oracleFactId(w.ex) !== probeKey &&
              isProber(w) &&
              !w.f.isReadOperation &&
              isSubstantiveSuccess(w.f) &&
              sameConcreteTarget(probeF, w.f) &&
              w.f.origin === probeF.origin &&
              argLeaves(w.f.args)?.shape === probeArgs?.shape &&
              precedes(w.f, r.f) &&
              !leafValues(w.f.args).some(v => requestCarries(r.f, v)) &&
              tokens(w.f).some(
                u =>
                  !own.includes(u) &&
                  responseCarries(r.f, u) &&
                  !all.some(o => o.f !== w.f && requestCarries(o.f, u)),
              ),
          ),
      )
    )
  }
  const is5xx = (f: FactExchange): boolean => foldStatus(f.status).kind === 'error'
  const controls = all.flatMap(p => {
    const x = controlInt(p)
    return x === null ? [] : [{ p, x }]
  })
  if (!controls.some(({ p }) => isFkRefusal(p.f)))
    return controls.some(({ p }) => is5xx(p.f))
      ? controls.some(({ p, x }) => is5xx(p.f) && noPersistWitness(p, x))
        ? null
        : unproven('small-int FK 5xx control lacks a no-persist listing witness')
      : rej(
          'baseline_id_invalid',
          'small-int FK id lacks refused unissued-id control on the probe op',
        )
  return null
}
