/** tenancy_canary stage: owner-issued handle detection and provenance (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  normStr,
  oracleFactId,
  PUBLIC_TENANTS,
  safeSerialize,
} from './tenancy-visibility.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from './tenancy-canary.ts'
import { hasEmptyReqBody, isHighEntropyTenancyCanary } from './tenancy-secondary-fk.ts'
import {
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
// C-BIND-2G: this stage selects nothing on its own; the tenancy-canary.ts sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
import type { RecordedRequest } from '../support/evidence-binding.ts'

/** FP-08: case-folded tokens of raw + percent-decoded text (whole + `.`/`+`/`-` pieces); probe handles need >= 6 chars and a digit
 * or an internal capital (camel / random case, not a Capitalized word). */
const toks = (s: string, floor = false): string[] =>
  `${s} ${s.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))}`
    .split(/[^\w~.+-]+/)
    .flatMap(c => [c, ...c.split(/[.+-]/)])
    .filter(t => (floor ? t.length >= 6 && (/\d/.test(t) || /[a-z][A-Z]/.test(t)) : t.length > 0))
    .map(t => t.toLowerCase())
const argText = (f: FactExchange): readonly string[] => selectorValues(f) ?? [f.requestBody ?? '']
const reqText = (f: FactExchange): string[] => [
  f.pathAndQuery.split(/[?#]/, 1)[0]!,
  ...argText(f),
  ...Object.values(f.requestHeaders),
]
const wholeArgs = (f: FactExchange): string[] =>
  (selectorValues(f) ?? []).map(t => t.trim().toLowerCase())
/** Issuer side only: JS / JSON escapes (`\\u002F`, `\\x2F`, `\\n`) glued to a handle become separators or their characters. */
const unesc = (s: string): string =>
  `${s} ${s.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\[nrtbfv]/gi, (_, u?: string, x?: string) =>
    (u ?? x) === undefined ? ' ' : String.fromCharCode(parseInt((u ?? x)!, 16)),
  )}`
function leafVals(n: unknown, out: string[], d = 0): boolean {
  if (typeof n === 'string' || typeof n === 'number') return out.push(String(n)) > 0
  if (!n || typeof n !== 'object') return true
  return d < 8 && Object.values(n as Record<string, unknown>).every(v => leafVals(v, out, d + 1))
}
/** C53: cookie values only (`Cookie` pairs; `Set-Cookie` value + attribute values) — names and flags are schema. */
const cookieVals = (v: string, set: boolean): string[] =>
  v.split(set ? /\n|,(?=\s*[^;,=\s]+=)/ : /\n/).flatMap(c =>
    c.split(';').flatMap((p, i) => {
      const eq = p.indexOf('=')
      return eq >= 0 ? [p.slice(eq + 1)] : set && i > 0 ? [] : [p]
    }),
  )
const hdrVals = (h: Readonly<Record<string, string>>): string[] =>
  Object.entries(h).flatMap(([k, v]) => {
    const n = k.toLowerCase()
    return n === 'cookie' || n === 'set-cookie' ? cookieVals(v, n === 'set-cookie') : [v]
  })
/** Response value + header-value tokens (JSON keys, header names, cookie flags skipped; overflowing bodies count whole). */
function respToks(f: FactExchange, out: Set<string>): Set<string> {
  const body = f.responseJson !== undefined ? f.responseJson : (f.responseBody ?? ''),
    vals: string[] = []
  for (const v of leafVals(body, vals) ? vals : [safeSerialize(body)])
    for (const t of toks(unesc(v))) out.add(t)
  for (const v of hdrVals(f.responseHeaders)) for (const t of toks(v)) out.add(t)
  return out
}
/** Redeemer plane: the WHOLE raw request (path + query, raw / parsed body incl. keys, header names + values). Map keys, query / form
 * keys, header names and cookie names can all carry a handle, so nothing is dropped (R3-05 C53 review). */
const rawReq = (ex: TenancyCanaryExchange, f: FactExchange): string[] => [
  ...reqText(f),
  f.pathAndQuery,
  ex.path,
  f.requestBody ?? '',
  safeSerialize(f.requestJson),
  safeSerialize(ex.requestBody),
  ...Object.keys(f.requestHeaders),
]
const flOf = (ex: TenancyCanaryExchange): number | undefined =>
  typeof ex.factLogSeq === 'number' && Number.isFinite(ex.factLogSeq) ? ex.factLogSeq : undefined
interface At {
  readonly run: boolean
  readonly seq: number | undefined
  readonly fl: number | undefined
}
/** Hop `c` may have redeemed issuer `i`'s handle: host fact-log order when both carry it (ties count), else the timeline rule. */
const mayFollow = (c: At, i: At): boolean =>
  c.fl !== undefined && i.fl !== undefined ? !(c.fl < i.fl) : c.run !== i.run || !(c.seq! < i.seq!)
/** GRAFANA-TENANCY-ANON-HASH: high-entropy host-minted canaries (the verified mutationCanary is a ledger record) are never
 * server-issued handles; weak / formatted ledger values stay candidates. */
export const hostMinted = (ledger: readonly HostCanaryMintRecord[]): string[] =>
  ledger.map(m => m.canary).filter(isHighEntropyTenancyCanary)
const STATIC_MEDIA: ReadonlySet<string> = new Set([
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/css',
  'application/wasm',
  'application/font-woff',
  'application/font-woff2',
  'application/vnd.ms-fontobject',
])
const STATIC_MEDIA_TOP: ReadonlySet<string> = new Set(['font', 'image', 'audio', 'video'])
/** RFC 9110 §12.5 proactive-negotiation request headers (+ CORS `Origin`): the only `Vary` members a shared static asset may name. */
const NEGOTIATION_VARY: ReadonlySet<string> = new Set([
  'accept',
  'accept-charset',
  'accept-encoding',
  'accept-language',
  'origin',
])
/** RFC 9111 §5.2.2 directives that bar (or force per-request revalidation of) a shared-cache copy. */
const NON_SHARED_CC: ReadonlySet<string> = new Set([
  'private',
  'no-store',
  'no-cache',
  'must-revalidate',
])
const respHdr = (f: FactExchange, n: string): string[] =>
  Object.entries(f.responseHeaders).flatMap(([k, v]) => (k.trim().toLowerCase() === n ? [v] : []))
const hdrMembers = (f: FactExchange, n: string): string[] =>
  respHdr(f, n)
    .join(',')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
/** GRAFANA-TENANCY-ANON-HASH: RFC 9110 / 9111 public static subresource. A plain (no override, empty body) GET / HEAD read that
 * succeeded, sets no cookie, does not redirect, serves ONE script / style / wasm / font / media type, is explicitly shared-cacheable
 * (`public` / `immutable`, no `private` / `no-store` / `no-cache` / `must-revalidate` / zero `max-age` / `s-maxage`) and varies on
 * content negotiation only. The server declares the response identical for every requester, so it can neither issue nor redeem a
 * per-tenant grant. */
function isPublicStaticSubresource(ex: TenancyCanaryExchange, f: FactExchange): boolean {
  const ct = respHdr(f, 'content-type')
  const media = ct.length === 1 && !ct[0]!.includes(',') ? ct[0]!.split(';', 1)[0]!.trim() : ''
  const [top, sub] = media.toLowerCase().split('/')
  const cc = hdrMembers(f, 'cache-control').map(d => {
    const eq = d.indexOf('=')
    return eq < 0
      ? [d, '']
      : [
          d.slice(0, eq).trim(),
          d
            .slice(eq + 1)
            .trim()
            .replace(/^"|"$/g, ''),
        ]
  })
  const names = new Set(cc.map(([n]) => n!))
  return (
    (f.method.toUpperCase() === 'GET' || f.method.toUpperCase() === 'HEAD') &&
    f.isReadOperation === true &&
    !isMethodOverridden(f) &&
    outcomeIsOk(foldStatus(f.status)) &&
    hasEmptyReqBody(ex, f) &&
    !respHdr(f, 'set-cookie').length &&
    !respHdr(f, 'location').length &&
    (STATIC_MEDIA.has(media.toLowerCase()) || (STATIC_MEDIA_TOP.has(top ?? '') && !!sub)) &&
    (names.has('public') || names.has('immutable')) &&
    ![...names].some(n => NON_SHARED_CC.has(n)) &&
    cc.every(([n, v]) => (n !== 'max-age' && n !== 's-maxage') || /^[1-9]\d*$/.test(v!)) &&
    hdrMembers(f, 'vary').every(v => NEGOTIATION_VARY.has(v))
  )
}
type SeenEx = readonly (readonly [TenancyCanaryExchange, FactExchange | undefined])[]
/** GRAFANA-TENANCY-ANON-HASH: `t` was public before any issuer acted. An unauthenticated response (public persona label, no credential
 * fingerprint) carried it at a host fact-log position strictly below EVERY possible issuer hop (any hop but the prober's and a foreign
 * attacker tenant's; one unstamped issuer voids the rule), and no request at or before that response sent it (redirect / session echo;
 * unstamped requests count as earlier). Unstamped anon responses never qualify; an anon prober's sightings are its own. */
function publicBeforeIssue(
  all: SeenEx,
  probe: TenancyCanaryExchange,
  victimT: string,
  attackerP: string,
): (t: string) => boolean {
  const attackerT = normStr(probe.actorTenant),
    unauthed = (ex: TenancyCanaryExchange) =>
      PUBLIC_TENANTS.has(normStr(ex.actorPersona)) && !normStr(ex.credentialFingerprint)
  if (isAnonExchange(probe) || !all.every(([, f]) => f)) return () => false
  let minB = Infinity
  for (const [ex] of all)
    if (
      !unauthed(ex) &&
      normStr(ex.actorPersona) !== attackerP &&
      (normStr(ex.actorTenant) !== attackerT || attackerT === victimT)
    )
      minB = Math.min(minB, flOf(ex) ?? -Infinity)
  if (minB === Infinity) return () => false
  const pre = all.flatMap(([ex, f]) => {
    const fl = flOf(ex)
    return unauthed(ex) && fl !== undefined && fl < minB
      ? [{ fl, got: respToks(f!, new Set()) }]
      : []
  })
  if (!pre.length) return () => false
  const sent = all.map(([ex, f]) => ({
    fl: flOf(ex),
    t: new Set(rawReq(ex, f!).flatMap(s => toks(s, true))),
  }))
  return t =>
    pre.some(
      a => a.got.has(t) && !sent.some(r => r.t.has(t) && !(r.fl !== undefined && r.fl > a.fl)),
    )
}
/** A probe-request handle carried by a victim-tenant (non-attacker persona) response (value / header) or request arg free text, in the
 * round before the probe or run-wide (`priorRunGrants`), is a share / invite / capability handoff unless the anchor request, a victim
 * write (path / whole arg value) or a host-minted canary addressed it. A non-probe public static subresource hop
 * (`isPublicStaticSubresource`) is exempt ONLY for tokens a victim-side public static subresource issued or that were `publicBeforeIssue`:
 * the same token sent by the probe or any other hop is still a handoff. No principal_a-own-visible exemption: principal_a's own inbox can list a handle the victim granted it. */
export function victimIssuedHandle(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  anchorF: FactExchange,
  victimT: string,
  attackerP: string,
  bound: readonly string[],
): string | null {
  const side = (ex: TenancyCanaryExchange) =>
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === victimT &&
    normStr(ex.actorPersona) !== attackerP
  const priorG = buildOracleFactGraph(prior).exchangesById,
    fact = (g: typeof priorG) => (ex: TenancyCanaryExchange) => g.get(oracleFactId(ex))
  // A public static subresource that does not point at the victim object. A victim-side one stays an issuer: only a static redeemer
  // hop may take its tokens (R3-05 review: the probe or a non-static hop carrying them is a handoff, `c53-tenancy-static-issuer-probe-fp`).
  const vid = toks(bound[0]!)[0] ?? '',
    isStatic = (g: typeof priorG) => (ex: TenancyCanaryExchange) => {
      const f = fact(g)(ex)
      return !!f && isPublicStaticSubresource(ex, f) && !respToks(f, new Set()).has(vid)
    }
  const vsEx = [
    ...pending
      .filter(ex => ex.seq! < probe.seq! && side(ex))
      .map(ex => [fact(graph.exchangesById)(ex), isStatic(graph.exchangesById)(ex)] as const),
    ...prior.filter(side).map(ex => [fact(priorG)(ex), isStatic(priorG)(ex)] as const),
  ]
  const vs = vsEx.flatMap(([f]) => (f ? [f] : []))
  const staticIssuer = new Set(vsEx.flatMap(([f, st]) => (f && st ? [f] : [])))
  const tl = (g: typeof priorG, run: boolean) => (ex: TenancyCanaryExchange) =>
    [fact(g)(ex), { run, seq: ex.seq, fl: flOf(ex) }] as const
  const at = new Map<FactExchange | undefined, At>([
    ...pending.map(tl(graph.exchangesById, false)),
    ...prior.map(tl(priorG, true)),
  ])
  const skip = new Set([
    ...reqText(anchorF).flatMap(s => toks(s)),
    ...bound.flatMap(s => toks(s)),
    ...vs
      .filter(f => f.isReadOperation === false)
      .flatMap(f => [...toks(f.pathAndQuery.split(/[?#]/, 1)[0]!), ...wholeArgs(f)]),
  ])
  const issued = vs.map(f => {
      const whole = new Set(wholeArgs(f))
      return {
        f,
        at: at.get(f)!,
        got: respToks(
          f,
          new Set(
            argText(f)
              .flatMap(s => toks(s))
              .filter(t => !whole.has(t)),
          ),
        ),
      }
    }),
    isIssued = (t: string) => issued.some(i => i.got.has(t))
  // redeemer side: the whole raw request of the probe AND of every non-victim-side hop (round + run-wide) that may have redeemed a
  // handle: its response points at the victim object or sets a cookie (any jar, any status: a denied hop's cookie can be copied into
  // the probe by hand), or a non-DELETE hop succeeded (2xx / 3xx) without returning victim-issued data (opaque grant, not an
  // exploratory leak). Tightening-only.
  const okOrRedirect = (o: TypedOutcome) => outcomeIsOk(o) || outcomeIsRedirect(o)
  const ok = (f: FactExchange) =>
    f.method.toUpperCase() !== 'DELETE' &&
    (f.status == null || okOrRedirect(foldStatus(Math.trunc(f.status)))) &&
    !f.hasTypedDenialError &&
    !isDeniedOrNotFoundFact(f)
  const redeems = (f: FactExchange): boolean =>
    respToks(f, new Set()).has(vid) ||
    Object.keys(f.responseHeaders).some(k => k.toLowerCase() === 'set-cookie') ||
    (ok(f) &&
      ![safeSerialize(f.responseJson ?? f.responseBody), ...Object.values(f.responseHeaders)]
        .flatMap(s => toks(s, true))
        .some(isIssued))
  // A hop redeems only handles issued before it: an issuer later in the SAME timeline (round / run log, raw seq) — or later in the
  // host fact log when both carry `factLogSeq` — echoed the hop's own value. Cross-timeline unordered / equal pairs still count.
  const hop = (g: typeof priorG, run: boolean) => (ex: TenancyCanaryExchange) => {
    const f = fact(g)(ex)
    return f && redeems(f)
      ? [{ run, seq: ex.seq, fl: flOf(ex), t: rawReq(ex, f), staticHop: isStatic(g)(ex) }]
      : []
  }
  const hops = [
    ...pending
      .filter(ex => ex.seq! < probe.seq! && !side(ex))
      .flatMap(hop(graph.exchangesById, false)),
    ...prior.filter(ex => !side(ex)).flatMap(hop(priorG, true)),
  ]
  // The probe always counts (no `fl`): the whole run log is passed because a sibling grant recorded after the probe may have raced
  // ahead of it on the target (R3-05 C53 review: fact-log order only exempts earlier hops, never the probe itself).
  const want = [
    { run: false, seq: Infinity, fl: undefined, t: rawReq(probe, pf), staticHop: false },
    ...hops,
  ].map(c => ({ ...c, t: c.t.flatMap(s => toks(s, true)).filter(t => !skip.has(t)) }))
  let pub: ((t: string) => boolean) | undefined
  const isPub = (t: string) =>
    (pub ??= publicBeforeIssue(
      [
        ...pending.map(ex => [ex, fact(graph.exchangesById)(ex)] as const),
        ...prior.map(ex => [ex, fact(priorG)(ex)] as const),
      ],
      probe,
      victimT,
      attackerP,
    ))(t)
  const hit = issued.find(i =>
    want.some(
      c =>
        mayFollow(c, i.at) &&
        c.t.some(t => i.got.has(t) && !(c.staticHop && (staticIssuer.has(i.f) || isPub(t)))),
    ),
  )
  return hit ? hit.f.exchangeId : null
}
