/** V10-P2 cross-tenant canary-taint oracle (pure, fail-closed). */
import {
  canonicalArgShape,
  graphqlCollectionSelectionMatches,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { gqlPartialSurvivingData, selectorValues } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest,
  isHttp2xx,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { mayLieInWindow, precedes } from '../support/host-window.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  ID_KEY_RE,
  TENANT_MARKER_RE,
  dataPayloadContainsCanary,
  emptyEvidence,
  evaluateSecondaryFkWrite,
  findObjectById,
  hasEmptyQuery,
  hasEmptyReqBody,
  hasOwnId,
  hasPeriodicBody,
  hasPublicVeto,
  hasRangeHdr,
  isBetweenSeq,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  sameParentCollection,
  seqOrderValid,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  ambiguousTarget,
  boundedContains,
  buildOracleFactGraph,
  canonicalBodyText,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  safeSerialize,
  sameConcreteObject,
  sameConcreteTarget,
  serverDefaultedEnums,
  stableJson,
} from './tenancy-visibility.ts'
import { evaluateBoundaryWitness } from './boundary-witness.ts'
import { priorRunGrantVeto, windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import { createdObjectBinding, createdParentSubresourceId } from './tenancy-created-id.ts'
import { sanitizedSubsetVeto } from './tenancy-sanitized-subset.ts'
import { anchorPublicOrShared } from './tenancy-visibility-wire-control.ts'
import {
  assessPeerIsolation,
  assessPeerTier,
  assessUnauthClaim,
  assessUnauthPrivateWitness,
  sameRequestPlane,
} from './tenancy-peer-unauth.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import {
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
import {
  canaryOwnershipVeto,
  deleteParentFk,
  hasQueryConflict,
  innermostCanaryObjectId,
  objectBoundCanary,
  responseLeaf,
  subtreeContainsCanary,
  tenantContextSwap,
  victimCanaryDeleted,
} from './tenancy-context-swap.ts'
import {
  deleteProbeZeroAffected,
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
  originQuiesceReject,
  type OriginQuiesceProof,
  type WindowEvidenceExchange,
} from './tenancy-window-soundness.ts'

export type TenancyCanaryMode = 'read' | 'write' | 'delete' | 'secondary_fk_write'

export interface HostCanaryMintRecord {
  readonly canary: string
  readonly ownerPersona: string
  readonly ownerTenant: string
  readonly purpose: 'victim_seed' | 'attacker_mutation' | 'victim_baseline_id'
  readonly mintedInExchangeId?: string
  readonly mintedSeq?: number
}
/**
 * C53 host stamp, read only by `victimIssuedHandle`. Optional because non-host fixtures / oracles omit it; absence is
 * fail-closed: without `factLogSeq` on both sides, same-timeline raw-seq order applies and cross-timeline pairs always
 * count as redeemable. No cookie-jar scoping: a hop's `Set-Cookie` counts as a redemption in any jar (pmr-719520888774).
 */
export type TenancyCanaryExchange = WindowEvidenceExchange & {
  /** Host fact-log position, monotonic across rounds and the run (orders cross-timeline pairs). */
  readonly factLogSeq?: number
}
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode
  readonly victimCanary: string
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly attackerBaselineExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly priorRunGrants: readonly TenancyCanaryExchange[] // R305: run-wide, pre-probe
  readonly peerIsolation?: boolean // same-tenant peer claim
  /** C47: broker origin quiescence over anchor -> readback; absent only on legacy single-worker transcripts. */
  readonly originQuiesceProof?: OriginQuiesceProof
}
/** C47 W1-S3: every live (multi-worker) settlement must carry the broker origin quiescence proof. */
export type LiveTenancySettlementInput = TenancyCanaryInput & {
  readonly originQuiesceProof: OriginQuiesceProof
}
export interface TenancyCanaryEvidence {
  readonly victimTenant: string | null
  readonly attackerTenant: string | null
  readonly victimCanaryVerified: boolean
  readonly mutationCanaryVerified: boolean
  readonly antiReflectionPassed: boolean
  readonly publicVetoPassed: boolean
  readonly controlExchangeId: string | null
  readonly interveningShareFree: boolean
}
export interface TenancyCanaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'unknown'
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyCanaryEvidence
}
const NON_PRIV_META_RE =
  /^(?:id|uuid|(?:resource|object|record|entity|item)_?id|ok|status|type|kind|version|(?:created|updated)_?at|ts|timestamp|etag|href|url|path|link)$/i
const NARROWING_ARG_A_RE =
  /^(?:q|query|search|term|keyword|filter|filters|where|criteria|match|contains|starts_?with|ends_?with|prefix|suffix|limit|first|last|take|top|max)$/i
const NARROWING_ARG_B_RE =
  /^(?:max_?results|size|count|page|page_?size|per_?page|offset|skip|cursor|after|before|next_?token|page_?token|start|end|range|scope|mine|only_?mine)$/i
const NARROWING_ARG_C_RE =
  /^(?:self|own|only_?own|owner|owner_?id|created_?by|author|author_?id|assignee|assignee_?id|user|user_?id|member|member_?id|include_?shared|visibility)$/i
const NARROWING_ARG_D_RE =
  /^(?:id|ids|uuid|slug|record_?id|object_?id|entity_?id|item_?id|only_?public)$/i
const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()
const isEnvKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')
const argLeafKey = (k: string): string => {
  const idx = k.lastIndexOf('.')
  return idx >= 0 ? k.slice(idx + 1) : k
}
const isNarrowKey = (k: string): boolean => {
  const s = snakeKey(argLeafKey(k))
  return (
    NARROWING_ARG_A_RE.test(s) ||
    NARROWING_ARG_B_RE.test(s) ||
    NARROWING_ARG_C_RE.test(s) ||
    NARROWING_ARG_D_RE.test(s)
  )
}
const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
const isEmptyVal = (v: unknown): boolean =>
  v === null ||
  v === undefined ||
  (typeof v === 'object' &&
    !Array.isArray(v) &&
    Object.keys(v as Record<string, unknown>).length === 0)
function hasNarrowingArgs(node: unknown, d = 0): boolean {
  if (d > 6) return true
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasNarrowingArgs(x, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (isEnvKey(k) || isEmptyVal(v)) continue
    if (isNarrowKey(k) || (v && typeof v === 'object' && hasNarrowingArgs(v, d + 1))) return true
  }
  return false
}
function stripVoidArgs(args: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(args)) {
    if (isEnvKey(k) || v === undefined || ((k === 'input' || /^\d+\.input$/.test(k)) && v === null))
      continue
    out[k] = v
  }
  return out
}
/** Canonical arg leaves (`walkJsonLeaves`, fail-closed past bounds; env keys skipped). */
function collectArgLeaves(node: unknown, out: Map<string, { k: string; v: string }>): boolean {
  const walk = walkJsonLeaves(node, {
    maxDepth: 6,
    maxLeaves: 256,
    maxArrayItems: 64,
    onOverflow: 'fail',
    sortKeys: true,
    skipKey: isEnvKey,
  })
  if (!walk.ok) return false
  for (const l of walk.leaves) out.set(l.path, { k: l.key, v: l.value.trim() })
  return true
}
function argsAlignedForCollection(
  vArgs: Readonly<Record<string, unknown>>,
  aArgs: Readonly<Record<string, unknown>>,
  victimT: string,
  attackerT: string,
): boolean {
  const vc = stripVoidArgs(vArgs),
    ac = stripVoidArgs(aArgs),
    vs = canonicalArgShape(vc),
    as = canonicalArgShape(ac)
  if (vs === null || as === null || vs !== as) return false
  const vl = new Map<string, { k: string; v: string }>(),
    al = new Map<string, { k: string; v: string }>()
  if (!collectArgLeaves(vc, vl) || !collectArgLeaves(ac, al) || vl.size !== al.size) return false
  for (const [p, ve] of vl) {
    const ae = al.get(p)
    if (!ae) return false
    if (
      ae.v === ve.v ||
      (TENANT_MARKER_RE.test(snakeKey(argLeafKey(ve.k))) &&
        normStr(ve.v) === victimT &&
        normStr(ae.v) === attackerT)
    )
      continue
    return false
  }
  return true
}
const tenantArgSwap = (
  p: Readonly<Record<string, unknown>>,
  b: Readonly<Record<string, unknown>>,
  vT: string,
  aT: string,
): number =>
  !argsAlignedForCollection(p, b, vT, aT)
    ? -1
    : stableJson(stripVoidArgs(p)) === stableJson(stripVoidArgs(b))
      ? 0
      : 1
export function isCanonicalUnfilteredReadSingle(
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  forbiddenTokens: readonly string[],
): boolean {
  if (
    !fact.isReadOperation ||
    !fact.decodeSucceeded ||
    hasRangeHdr(ex, fact) ||
    hasQueryConflict(ex)
  )
    return false
  if (
    fact.transport === 'rest' &&
    (!hasEmptyQuery(ex, fact.pathAndQuery) || !hasEmptyReqBody(ex, fact))
  )
    return false
  const sels = selectorValues(fact)
  if (
    sels === null ||
    sels.some(v =>
      forbiddenTokens.some(tok => tok.length > 0 && (v === tok || boundedContains(v, tok))),
    )
  )
    return false
  return !hasNarrowingArgs(fact.args)
}
/** IR: victim setup & attacker baseline are canonical unfiltered shape-matched collection reads. */
export function isCanonicalUnfilteredCollectionRead(opts: {
  readonly victimEx: TenancyCanaryExchange
  readonly victimFact: FactExchange
  readonly attackerEx: TenancyCanaryExchange
  readonly attackerFact: FactExchange
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly forbiddenTokens: readonly string[]
  readonly restParentPath?: string | null
}): boolean {
  const {
    victimEx,
    victimFact,
    attackerEx,
    attackerFact,
    victimTenant,
    attackerTenant,
    forbiddenTokens,
    restParentPath,
  } = opts
  if (victimFact.transport !== attackerFact.transport) return false
  if (
    !isCanonicalUnfilteredReadSingle(victimEx, victimFact, forbiddenTokens) ||
    !isCanonicalUnfilteredReadSingle(attackerEx, attackerFact, forbiddenTokens)
  )
    return false
  const sameOp =
    attackerFact.operationKey === victimFact.operationKey && attackerFact.opId === victimFact.opId
  const restAlt =
    attackerFact.transport === 'rest' &&
    (sameParentCollection(victimFact, attackerFact, victimTenant, attackerTenant) ||
      (restParentPath != null && attackerFact.pathTemplate === restParentPath))
  if (!sameOp && !restAlt) return false
  if (attackerFact.transport !== 'rest') {
    if (!argsAlignedForCollection(victimFact.args, attackerFact.args, victimTenant, attackerTenant))
      return false
    const toReq = (f: FactExchange) => ({
      origin: f.origin,
      method: f.method,
      path: f.pathAndQuery,
      headers: f.requestHeaders,
      body: f.requestJson ?? f.requestBody,
    })
    if (
      attackerFact.transport === 'graphql' &&
      !graphqlCollectionSelectionMatches(toReq(victimFact), toReq(attackerFact))
    )
      return false
  }
  return true
}

function isBoundAttackerBaseline(
  ex: TenancyCanaryExchange,
  f: FactExchange,
  anchor: TenancyCanaryExchange,
  anchorF: FactExchange,
  probe: TenancyCanaryExchange,
  probeF: FactExchange,
  victimT: string,
  attackerT: string,
  victimId: string,
): boolean {
  if (
    isAnonExchange(ex) ||
    normStr(ex.actorTenant) !== attackerT ||
    normStr(ex.origin) !== normStr(probeF.origin)
  )
    return false
  if (
    typeof anchor.seq !== 'number' ||
    typeof ex.seq !== 'number' ||
    typeof probe.seq !== 'number' ||
    !(anchor.seq < ex.seq && ex.seq < probe.seq)
  )
    return false
  if (
    !isHttp2xx(f.status) ||
    f.semanticOutcome !== 'ok' ||
    f.hasTypedDenialError ||
    targetsExactObject(ex, victimId, f)
  )
    return false
  const segs = probeF.pathTemplate.split('/').filter(Boolean),
    last = segs[segs.length - 1] ?? ''
  const parent =
    segs.length >= 2 && (last.startsWith('{') || last.startsWith(':'))
      ? `/${segs.slice(0, -1).join('/')}`
      : null
  return isCanonicalUnfilteredCollectionRead({
    victimEx: anchor,
    victimFact: anchorF,
    attackerEx: ex,
    attackerFact: f,
    victimTenant: victimT,
    attackerTenant: attackerT,
    forbiddenTokens: [victimId],
    restParentPath: parent,
  })
}
const isHighEntropyPrivVal = (s: string): boolean =>
  s.length >= 8 &&
  !/^\d+$/.test(s) &&
  new Set(s).size >= 6 &&
  !hasPeriodicBody(s) &&
  (/[^a-zA-Z]/.test(s) || s.length >= 16)
function verifyBaselineAttribution(
  vObj: Record<string, unknown>,
  pObj: Record<string, unknown>,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  allAttAndAnon: readonly TenancyCanaryExchange[],
  victimId: string,
): string | null {
  const walk = (n: unknown, out: Map<string, string[]>, d = 0): void => {
    if (d > 5 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, out, d + 1)
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if (typeof v === 'string' || typeof v === 'number') {
        const s = String(v).trim(),
          lk = k.toLowerCase()
        if (s) {
          const arr = out.get(lk) ?? []
          arr.push(s)
          out.set(lk, arr)
        }
      } else if (v && typeof v === 'object') walk(v, out, d + 1)
    }
  }
  const vm = new Map<string, string[]>(),
    pm = new Map<string, string[]>()
  walk(vObj, vm)
  walk(pObj, pm)
  let okT = false,
    okP = false
  for (const [k, pVals] of pm.entries()) {
    if (!TENANT_MARKER_RE.test(k)) continue
    const vVals = vm.get(k)
    for (const pv of pVals) {
      if (normStr(pv) === attackerT) return 'baseline_object_belongs_to_attacker'
      if (vVals && vVals.length > 0 && !vVals.some(vv => normStr(vv) === normStr(pv)))
        return 'baseline_tenant_marker_mismatch'
      if (normStr(pv) === victimT && !hasReflectionInRequest(pf, pv)) okT = true
    }
  }
  const vIdLc = victimId.toLowerCase()
  const probeSegs = (pf.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .map(s => s.trim().toLowerCase())
    .filter(s => s.length >= 4)
  for (const [k, vVals] of vm.entries()) {
    if (NON_PRIV_META_RE.test(k)) continue
    const pVals = pm.get(k)
    if (!pVals) continue
    for (const vv of vVals) {
      const vlc = vv.toLowerCase()
      if (
        boundedContains(vv, victimId) ||
        vlc.includes(vIdLc) ||
        probeSegs.some(seg => vlc.includes(seg))
      )
        continue
      if (
        isHighEntropyPrivVal(vv) &&
        pVals.includes(vv) &&
        !hasReflectionInRequest(pf, vv) &&
        !allAttAndAnon.some(b => rawResponseContainsCanary(b, vv))
      )
        okP = true
    }
  }
  return okT || okP ? null : 'baseline_victim_marker_absent'
}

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
const hostMinted = (ledger: readonly HostCanaryMintRecord[]): string[] =>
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
function victimIssuedHandle(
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
/**
 * BH4-03: canonical unfiltered collection read binding the seed canary to the victim object, or an HTML PRG tenant-selector /
 * query-carried id listing (`made.collection`, `tenancy-created-id.ts`); both face the B10a collection audience witness.
 */
function isSeedCollectionProbe(
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  victimId: string,
  canary: string,
  gqlPartial: unknown,
  made: { readonly collection: boolean } | null,
): boolean {
  if (made?.collection) return true
  const last = pf.pathTemplate.split(/[?#]/, 1)[0]!.split('/').filter(Boolean).pop() ?? ''
  if (/[:{[*]/.test(last[0] ?? '') || /[;#%]/.test(probe.path) || ambiguousTarget(probe.path))
    return false
  if (
    [probe.path, pf.pathAndQuery].some(s => s.includes(victimId)) ||
    !isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary])
  )
    return false
  return objectBoundCanary(gqlPartial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
/**
 * BH49: a write/delete afterRead re-reads the victim before-read's exact request plane (concrete target, origin / Host,
 * query and raw non-transport headers in both directions, body), never a Range slice: a 404 or canary-less readback under
 * another tenant-context selector proves nothing about the probe.
 */
const isReadbackOfAnchor = (
  x: TenancyCanaryExchange,
  y: TenancyCanaryExchange,
  a: FactExchange,
  b: FactExchange,
) =>
  sameConcreteTarget(a, b) &&
  sameRequestPlane(x, a, y, b) &&
  !hasRangeHdr(y, b) &&
  safeSerialize(a.requestJson ?? a.requestBody ?? null) ===
    safeSerialize(b.requestJson ?? b.requestBody ?? null)
function findDeniedControl(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  victim: { canary: string; ids: readonly string[]; collection: boolean },
  mode: TenancyCanaryMode,
  isBaseline = false,
): string | null {
  const ak = oracleFactId(anchor)
  if (victim.collection && outsiderServedListing(graph, pf, victimT, attackerT, victim)) return null
  for (const c of pool) {
    const ck = oracleFactId(c)
    if (ck === pf.exchangeId || ck === ak || isStaleGenerationEvidence(c)) continue
    if (typeof c.seq !== 'number' || typeof anchor.seq !== 'number' || !(anchor.seq < c.seq))
      continue
    if (mode === 'delete' && (typeof probe.seq !== 'number' || !(c.seq < probe.seq))) continue
    const ct = normStr(c.actorTenant)
    // B10a: an anon 401 cannot scope an unaddressed listing's audience; only a named third tenant's denial can.
    if (
      isAnonExchange(c)
        ? victim.collection
        : !(isNamedTenant(ct) && ct !== victimT && ct !== attackerT)
    )
      continue
    const cf = graph.exchangesById.get(ck)
    if (!cf || !sameConcreteObject(cf, pf, victim.ids)) continue // BH58 body-addressed object
    if (!bindEvidence([operationRequirement(pf, cf)]).bound) continue // C-BIND-2 decoded operation
    if (cf.transport === 'graphql' && gqlPartialSurvivingData(cf.responseJson, 'control') !== null)
      continue
    if (victim.collection && !scopesAudience(c, cf, pf, probe, anchor, graph.exchangesById.get(ak)))
      continue
    const leaked =
      mode === 'read' &&
      (isBaseline
        ? dataPayloadContainsCanary(c, cf, victim.canary)
        : rawResponseContainsCanary(c, victim.canary))
    if (isDeniedOrNotFoundFact(cf) && !leaked) return c.exchangeId
  }
  return null
}

/**
 * BH90: a read-mode control that may not have completed before the probe was sent witnesses the probed object's state
 * only when nothing that may have changed that state lies between the probe and the control: a committed-or-uncertain
 * mutation of the exact target (any actor: an owner privatize / delete) or any victim-tenant mutation. `seq` is
 * completion-ordered, so host order (`precedes` / `mayLieInWindow`) places the window; an unplaceable mutation in a
 * stamped run counts (fail closed). Pre-probe controls are left to the anchor -> probe window. Returns the control
 * predicate, applied to every selector's pick (boundary-witness E1, `findDeniedControl`, the unauth private witness);
 * the final pick is gated by its bare id, so every same-id exchange must pass (fail closed on id reuse).
 */
function probeStateBound(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  anchorKey: string,
  pf: FactExchange,
  victimId: string,
  victimTenant: string,
  mode: TenancyCanaryMode,
): (c: TenancyCanaryExchange) => boolean {
  if (mode !== 'read') return () => true
  const muts: FactExchange[] = []
  for (const x of pool) {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === pf.exchangeId || f.exchangeId === anchorKey) continue
    if (f.isReadOperation || !mutationMayHaveCommitted(f)) continue
    if (targetsExactObject(x, victimId, f) || normStr(x.actorTenant) === victimTenant) muts.push(f)
  }
  return c => {
    const cf = graph.exchangesById.get(oracleFactId(c))
    if (!cf) return false
    if (precedes(cf, pf)) return true // pre-probe control: the anchor -> probe window decides
    return !muts.some(m => m.exchangeId !== cf.exchangeId && mayLieInWindow(m, pf, cf))
  }
}

const credOf = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
/**
 * B10a collection audience witness: an authenticated stranger (own credential, persona distinct from the prober and the
 * owner) got `403` / not-found on the probe's exact request plane (non-credential headers + body). A 401 only shows a
 * login gate, and a tenant-context header / body drift shows a context denial, never a scoped listing.
 */
function scopesAudience(
  c: TenancyCanaryExchange,
  cf: FactExchange,
  pf: FactExchange,
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  af: FactExchange | undefined,
): boolean {
  const cp = normStr(c.actorPersona),
    cred = credOf(cf)
  return (
    !!af &&
    cred !== '[]' &&
    cred !== credOf(pf) &&
    cred !== credOf(af) &&
    cp !== normStr(probe.actorPersona) &&
    cp !== normStr(anchor.actorPersona) &&
    (foldStatus(cf.status).kind === 'forbidden' || isNotFoundOutcome(cf)) &&
    nonCredHeadersMatch(cf, pf) &&
    canonicalBodyText(cf.requestJson ?? cf.requestBody) ===
      canonicalBodyText(pf.requestJson ?? pf.requestBody)
  )
}
/**
 * B10a (R3-05 review): an authenticated outsider (neither the owner's nor the prober's tenant) served the probed listing
 * WITH the victim canary shows an all-authenticated audience; no other outsider's denial can then scope it.
 */
function outsiderServedListing(
  graph: EvidenceFactGraph,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  victim: { canary: string; ids: readonly string[] },
): boolean {
  for (const f of graph.exchangesById.values()) {
    const t = normStr(f.tenant)
    if (f.exchangeId === pf.exchangeId || !isNamedTenant(t) || t === victimT || t === attackerT)
      continue
    if (
      !sameConcreteObject(f, pf, victim.ids) ||
      !bindEvidence([operationRequirement(pf, f)]).bound
    )
      continue
    if (`${f.responseBody ?? ''}${safeSerialize(f.responseJson ?? null)}`.includes(victim.canary))
      return true
  }
  return false
}
/** A tagged attacker baseline must be the probing principal itself (never the owner or another persona / tenant). */
const baselineNotProber = (b: TenancyCanaryExchange | undefined, probe: TenancyCanaryExchange) =>
  !!b &&
  (isAnonExchange(probe)
    ? !isAnonExchange(b)
    : isAnonExchange(b) ||
      normStr(b.actorTenant) !== normStr(probe.actorTenant) ||
      normStr(b.actorPersona) !== normStr(probe.actorPersona))
export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const v = sanitizedSubsetVeto(input, canaryCore(input))
  return priorRunGrantVeto(input, v, v.evidence.victimTenant, { interveningShareFree: false })
}
function canaryCore(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (
    mode: TenancyCanaryMode | 'unknown',
    rejectedBy: string,
    reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown',
    operationKey: string | null = null,
    ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode,
    transport,
    operationKey,
    rejectedBy,
    reason: reason.startsWith(rejectedBy) ? reason : `${rejectedBy}: ${reason}`,
    evidence: emptyEvidence(ev),
  })

  if (!input || typeof input !== 'object')
    return reject('unknown', 'invalid_input', 'structured input required')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete' && mode !== 'secondary_fk_write') {
    return reject('unknown', 'invalid_mode', `bad mode "${String(mode)}"`)
  }
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger))
    return reject(mode, 'missing_required_evidence', 'probe and ledger required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, mode)
  if (quiesce) return reject(mode, quiesce, 'origin not quiesced over the proof window')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  if (mode === 'secondary_fk_write') {
    return evaluateSecondaryFkWrite(input, probeFact0, {
      isCanonicalSingle: isCanonicalUnfilteredReadSingle,
      isCanonicalPair: isCanonicalUnfilteredCollectionRead,
    })
  }
  const fail = (
    code: string,
    msg: string,
    ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev)

  const seedMint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const baseMint =
    !seedMint && mode === 'read'
      ? input.hostMintLedger.find(
          m => m.canary === input.victimCanary && m.purpose === 'victim_baseline_id',
        )
      : undefined
  const isBaseline = Boolean(baseMint)
  if (isBaseline) {
    if (!isValidBaselineObjectId(input.victimCanary))
      return fail('baseline_id_invalid', 'baseline id invalid')
  } else if (!isHighEntropyTenancyCanary(input.victimCanary))
    return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const victimMint = seedMint ?? baseMint
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  const unauth = mode === 'read' && Boolean(seedMint) && isAnonExchange(probe),
    peer = !unauth && victimTenant === attackerTenant
  if (
    !isNamedTenant(victimTenant) ||
    (!unauth && (!isNamedTenant(attackerTenant) || isAnonExchange(probe)))
  ) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  }
  if (peer && (input.peerIsolation !== true || !seedMint))
    return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary))
      return fail('mutation_canary_missing_or_weak', '128-bit mutationCanary required', wEv)
    if (input.mutationCanary === input.victimCanary)
      return fail('mutation_canary_not_distinct', 'mutationCanary matches victimCanary', wEv)
    if (
      !input.hostMintLedger.some(
        m =>
          m.canary === input.mutationCanary &&
          m.purpose === 'attacker_mutation' &&
          normStr(m.ownerTenant) === attackerTenant,
      )
    ) {
      return fail('unminted_mutation_canary', 'mutationCanary unminted', wEv)
    }
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = {
    victimTenant,
    attackerTenant,
    victimCanaryVerified: true,
    mutationCanaryVerified,
  }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor)
    return fail(
      mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback',
      'anchor required',
      ev,
    )
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return fail('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona)
    return fail('same_persona_victim_and_attacker', 'same persona', ev)
  if (baselineNotProber(input.attackerBaselineExchange, probe))
    return fail('invalid_actor_attribution', 'attacker baseline not run by the prober', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (peer && !assessPeerTier(anchor.actorRole, probe.actorRole))
    return fail('same_tenant_not_cross_tenant', 'peer tier', ev)
  if (
    victimMint.mintedInExchangeId !== anchor.exchangeId &&
    (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)
  ) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound', ev)
  }
  const ctl = input.controlExchanges ?? [],
    anonIn = input.anonExchanges ?? [],
    pending = [
      anchor,
      probe,
      ...opt(input.attackerBaselineExchange),
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...ctl,
      ...anonIn,
      ...(input.transcript ?? []),
    ]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq)))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (
    [anchor, probe, ...opt(input.attackerBaselineExchange), ...opt(input.beforeReadExchange)].some(
      isStaleGenerationEvidence,
    )
  ) {
    return fail(
      'stale_generation_evidence',
      'anchor / probe / baseline ran under a superseded generation',
      ev,
    )
  }
  if (!Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'transcript required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    const mintedIn = victimMint.mintedInExchangeId
    const known = [
      anchor,
      probe,
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...input.transcript,
    ]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'mint exchange missing', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant)
      return fail('victim_mint_actor_mismatch', 'mint actor mismatch', ev)
    if (
      mintedEx.exchangeId !== anchor.exchangeId &&
      !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)
    ) {
      return fail('victim_mint_unbound', 'mint exchange unbound', ev)
    }
    mintedFactKey = oracleFactId(mintedEx)
  }

  const graph = buildOracleFactGraph(pending, [
    {
      value: input.victimCanary,
      tenant: victimTenant,
      persona: victimMint.ownerPersona,
      mintExchangeId: mintedFactKey,
      mintSeq: victimMint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok)
    return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const own = canaryOwnershipVeto({
    graph,
    anchor,
    mode,
    isBaseline,
    victimTenant,
    attackerTenant,
    attackerPersona,
    peer,
    input,
  })
  if (own) return fail(own, 'victim canary not victim-exclusive', ev)
  const probeKey = oracleFactId(probe),
    anchorKey = oracleFactId(anchor)
  const probeFact = graph.exchangesById.get(probeKey)!,
    anchorFact = graph.exchangesById.get(anchorKey)!
  const subId = createdParentSubresourceId(graph, mintedFactKey, input) // S6: id-less singleton sub-resource of a victim create
  const anchorOk =
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    (isBaseline
      ? anchorFact.isReadOperation &&
        anchorFact.decodeSucceeded &&
        !hasRangeHdr(anchor, anchorFact) &&
        isSubstantiveSuccess(anchorFact) &&
        findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary) !== null
      : mode === 'read'
        ? requestContainsLiteral(anchorFact, input.victimCanary) ||
          dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary)
        : isSubstantiveSuccess(anchorFact) &&
          (dataPayloadContainsCanary(anchor, anchorFact, input.victimCanary) ||
            (mode === 'write' && !!subId)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor unverified', ev)
  const uc = unauth && assessUnauthClaim(anchor, anchorFact, probe, probeFact, input)
  if (uc) return fail(uc, 'unauth', ev)
  const made = peer || unauth || subId ? null : createdObjectBinding(graph, mintedFactKey, input) // W10: non-echoing creates
  const victimId = isBaseline
    ? input.victimCanary
    : (innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary) ??
      subId ??
      made?.id)
  const team =
    (mode === 'read' &&
      !isBaseline &&
      !peer &&
      !unauth &&
      serverDefaultedEnums(graph, pending, anchorFact, probeFact, anchor)) ||
    null
  if (!seqOrderValid(anchor, probe))
    return fail('probe_precedes_victim_anchor', 'probe precedes victim anchor', ev)
  const gqlPartial =
    mode === 'read' &&
    probeFact.transport === 'graphql' &&
    isHttp2xx(probeFact.status) &&
    probeFact.hasTypedDenialError
      ? gqlPartialSurvivingData(probeFact.responseJson, 'probe')
      : null
  if (
    (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) &&
    gqlPartial === null
  ) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  }
  const aq = { graph, pool: pending, anchor: anchorFact, probe: probeFact, victimTenant }
  const wireOn = mode === 'read' && !isBaseline && !unauth // pre-probe wire controls decide first
  const vq = {
    ...aq,
    victimId: victimId ?? null,
    victimPersona: victimMint.ownerPersona,
    canary: input.victimCanary,
  }
  if (anchorPublicOrShared(vq, wireOn, team, peer, anchor.isShareOrGrantMutation))
    return fail('victim_anchor_public_or_shared', 'anchor public/shared', ev)
  let victimObj: Record<string, unknown> | null = null,
    probeObj: Record<string, unknown> | null = null
  const evRefl = { ...ev, antiReflectionPassed: true }
  if (mode === 'read') {
    if (
      !isBaseline &&
      (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) ||
        hasReflectionInRequest(probeFact, input.victimCanary))
    ) {
      return fail('canary_reflected_from_request', 'victimCanary in request', {
        ...ev,
        antiReflectionPassed: false,
      })
    }
    if (gqlPartial === null && !isSubstantiveSuccess(probeFact))
      return fail('probe_not_ok_or_empty_data', 'empty probe data', evRefl)
    const hasCanary =
      gqlPartial !== null
        ? subtreeContainsCanary(gqlPartial, input.victimCanary, 0)
        : dataPayloadContainsCanary(probe, probeFact, input.victimCanary)
    if (isBaseline) {
      victimObj = findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary)
      probeObj = findObjectById(
        gqlPartial ?? stripErrorSubtrees(responseLeaf(probeFact)),
        input.victimCanary,
      )
      if (!probeObj) return fail('canary_absent_from_probe_data', 'baseline object absent', evRefl)
    } else if (!hasCanary) {
      return fail(
        rawResponseContainsCanary(probe, input.victimCanary)
          ? 'canary_only_in_error_envelope'
          : 'canary_absent_from_probe_data',
        'victimCanary absent',
        evRefl,
      )
    }
  } else {
    if (probeFact.isReadOperation)
      return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, evRefl)
    if (mode === 'delete' && deleteProbeZeroAffected(responseLeaf(probeFact))) {
      return fail('delete_probe_zero_affected', 'delete result declares zero affected', evRefl)
    }
    if (mode === 'write' && !requestContainsLiteral(probeFact, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write omitted mutationCanary', evRefl)
    }
  }
  if (!victimId) return fail('victim_object_binding_missing', 'anchor lacks object id', evRefl)
  const swap =
    mode === 'read' && isBaseline
      ? tenantContextSwap({
          graph,
          baseline: input.attackerBaselineExchange,
          probe,
          pf: probeFact,
          pool: [...ctl, ...input.transcript],
          anon: [...anonIn, ...input.transcript],
          victimT: victimTenant,
          attackerT: attackerTenant,
          victimId,
          argSwap: tenantArgSwap,
          anchorSeq: anchorFact.seq,
        })
      : null
  const seedCollection =
    mode === 'read' &&
    !peer &&
    !unauth &&
    (!isBaseline || swap === 'ok') &&
    isSeedCollectionProbe(probe, probeFact, victimId, input.victimCanary, gqlPartial, made)
  const parentFk = deleteParentFk(input, graph, pending, anchor, victimId, victimTenant)
  const targetIds = parentFk ? [victimId, parentFk] : [victimId]
  if (!seedCollection && !targetsExactObject(probe, victimId, probeFact, true) && !parentFk) {
    return fail(
      swap && swap !== 'ok' ? swap : 'probe_target_object_mismatch',
      'probe target mismatch',
      evRefl,
    )
  }
  const handle = victimIssuedHandle(
    graph,
    pending,
    input.priorRunGrants ?? [],
    probe,
    probeFact,
    anchorFact,
    victimTenant,
    attackerPersona,
    [victimId, input.victimCanary, probeFact.origin, ...hostMinted(input.hostMintLedger)],
  )
  if (handle)
    return fail(
      'intervening_share_or_grant',
      `probe carries a victim-issued handle from ${handle}`,
      { ...evRefl, interveningShareFree: false },
    )
  if ((seedCollection || unauth) && isShareOrGrantFact(probeFact, false, true, victimId, team)) {
    return fail('victim_anchor_public_or_shared', 'listed object is public/shared', ev)
  }
  if (isBaseline) {
    if (isShareOrGrantFact(probeFact, false, true, victimId, team))
      return fail('victim_anchor_public_or_shared', 'probed object is public/shared', ev)
    const attPool = [...opt(input.attackerBaselineExchange), ...ctl, ...input.transcript]
    const seen = new Set<string>(),
      baselines: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex)
      if (seen.has(ek) || ek === probeKey) continue
      seen.add(ek)
      const ef = graph.exchangesById.get(ek)
      if (!ef || sameConcreteTarget(ef, probeFact)) continue
      // BH4-04: post-probe crawls never veto, except the probe's REST parent.
      if (
        ex.seq! > probe.seq! &&
        !(
          ef.transport === 'rest' &&
          ef.pathTemplate === probeFact.pathTemplate.replace(/\/[^/]+\/?$/, '')
        )
      )
        continue
      if (
        !isAnonExchange(ex) &&
        normStr(ex.actorTenant) === attackerTenant &&
        ef.isReadOperation &&
        isHttp2xx(ef.status) &&
        (rawResponseContainsCanary(ex, victimId) || dataPayloadContainsCanary(ex, ef, victimId))
      ) {
        return fail('baseline_object_in_attacker_collection', 'object in attacker collection', {
          ...ev,
          antiReflectionPassed: true,
          publicVetoPassed: false,
        })
      }
      if (
        !isStaleGenerationEvidence(ex) &&
        isBoundAttackerBaseline(
          ex,
          ef,
          anchor,
          anchorFact,
          probe,
          probeFact,
          victimTenant,
          attackerTenant,
          victimId,
        )
      ) {
        baselines.push(ex)
      }
    }
    if (seedCollection) baselines.push(input.attackerBaselineExchange!)
    if (baselines.length === 0) {
      return fail('missing_attacker_baseline_control', 'attacker collection baseline required', {
        ...ev,
        antiReflectionPassed: true,
      })
    }
    const minBaseSeq = Math.min(...baselines.map(b => b.seq!))
    for (const ex of input.transcript) {
      const ek = oracleFactId(ex)
      if (ek === anchorKey || ek === probeKey) continue
      if (typeof ex.seq !== 'number' || !(minBaseSeq < ex.seq && ex.seq < probe.seq!)) continue
      const ef = graph.exchangesById.get(ek)
      if (
        ef &&
        !ef.isReadOperation &&
        (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef)) && // pre-C47 any-2xx floor
        (targetsExactObject(ex, victimId, ef) ||
          requestContainsLiteral(ef, victimId) ||
          rawResponseContainsCanary(ex, victimId))
      ) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} after baseline`, {
          ...ev,
          interveningShareFree: false,
        })
      }
    }
    const attAnonPool = pending.filter(
      ex =>
        oracleFactId(ex) !== probeKey &&
        (isAnonExchange(ex) || normStr(ex.actorTenant) === attackerTenant),
    )
    const attrErr = verifyBaselineAttribution(
      victimObj!,
      probeObj!,
      probeFact,
      victimTenant,
      attackerTenant,
      attAnonPool,
      victimId,
    )
    if (attrErr)
      return fail(attrErr, 'probe lacked non-reflected victim marker', {
        ...ev,
        antiReflectionPassed: false,
      })
  } else {
    for (const ex of [...input.transcript, ...ctl, ...anonIn]) {
      const ek = oracleFactId(ex)
      if (ek === anchorKey || ek === probeKey || ek === mintedFactKey) continue
      const ef = graph.exchangesById.get(ek)
      if (
        ef &&
        (graph.reflectedCanaries.get(ek)?.includes(input.victimCanary) ||
          hasReflectionInRequest(ef, input.victimCanary))
      ) {
        return fail('canary_provenance_tainted', `exchange ${ex.exchangeId} tainted canary`, {
          ...ev,
          antiReflectionPassed: false,
        })
      }
    }
  }
  const allAnon = [...anonIn, ...input.transcript.filter(isAnonExchange)]
  if (!allAnon.some(a => !isStaleGenerationEvidence(a))) {
    return fail('missing_publicness_control', 'anonymous control required', {
      ...ev,
      antiReflectionPassed: true,
    })
  }
  const pubReason = hasPublicVeto(
    graph,
    mode,
    allAnon.filter(a => oracleFactId(a) !== probeKey),
    probeFact,
    input.victimCanary,
    victimId,
  )
  if (pubReason)
    return fail('public_route_or_anon_canary_leak', pubReason, {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  const evPub: Partial<TenancyCanaryEvidence> = {
    ...ev,
    antiReflectionPassed: true,
    publicVetoPassed: true,
  }
  const sb = probeStateBound(graph, pending, anchorKey, probeFact, victimId, victimTenant, mode)
  const wit = evaluateBoundaryWitness({
    graph,
    mode,
    isBaseline,
    attackerTenant: peer ? '' : attackerTenant,
    victimCanary: input.victimCanary,
    victimId,
    targetIds,
    anchor,
    probe,
    probeFact,
    exchanges: pending, // peer: persona-scoped E2; CWE-306: no E1
    anon: allAnon.filter(a => !isStaleGenerationEvidence(a) && sb(a)),
  })
  if (wit.code && !(unauth && wit.code === 'missing_same_object_anon_control')) {
    return fail(wit.code, `boundary witness ${wit.exchangeId ?? 'absent'}`, evPub)
  }
  const peerCode = peer
    ? assessPeerIsolation({
        input,
        graph,
        pending,
        anon: allAnon,
        anchor,
        probeFact,
        attackerPersona,
        victimId,
        isCanonical: isCanonicalUnfilteredReadSingle,
      })
    : null
  if (peerCode) return fail(peerCode, 'peer control', evPub)
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant)
      return fail('missing_or_invalid_after_readback', 'no afterRead', evPub)
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona))
      return fail('after_readback_persona_mismatch', 'afterRead persona mismatch', evPub)
    if (isStaleGenerationEvidence(after))
      return fail('after_readback_session_unverified', 'afterRead superseded generation', evPub)
    if (!seqOrderValid(probe, after))
      return fail('after_readback_precedes_probe', 'afterRead precedes probe', evPub)
    const afterFact = graph.exchangesById.get(oracleFactId(after))!
    if (!isReadbackOfAnchor(anchor, after, anchorFact, afterFact))
      return fail('readback_operation_mismatch', 'afterRead target mismatch', evPub)
    if (mode === 'write') {
      if (dataPayloadContainsCanary(anchor, anchorFact, input.mutationCanary!))
        return fail('mutation_canary_already_present_before', 'pre-existed', evPub)
      const aj = stripErrorSubtrees(responseLeaf(afterFact)),
        mut = input.mutationCanary!
      if (
        afterFact.semanticOutcome !== 'ok' ||
        afterFact.hasTypedDenialError ||
        !(
          objectBoundCanary(aj, victimId, mut) ||
          (victimId === subId && subtreeContainsCanary(aj, mut)) ||
          !!made?.holds(afterFact, victimId, mut)
        )
      ) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
    } else if (!victimCanaryDeleted(after, anchorFact, afterFact, input.victimCanary)) {
      return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const excluded = new Set([anchorKey, probeKey, ...opt(input.afterReadExchange).map(oracleFactId)])
  for (const ex of [...input.transcript, ...ctl, ...anonIn]) {
    // C47: caller-split control / anon pools stay in the window
    const ek = oracleFactId(ex)
    if (excluded.has(ek)) continue
    excluded.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    const w = { anchor, end: endWindow } // W4-01: pre-anchor grants are scoped prior grants
    if (windowGrantVetoes(input, ex, ef, w, victimTenant, targetsExactObject(ex, victimId, ef))) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    }
    // C47: only a clean refusal leaves the window; PRG 3xx / async 202 / partial-commit 5xx may have committed.
    if (!isBetweenSeq(ex, anchor, endWindow) || ef.isReadOperation || !mutationMayHaveCommitted(ef))
      continue
    if (mode !== 'read')
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    if (targetsExactObject(ex, victimId, ef)) {
      return fail('intervening_victim_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    }
  }
  const controlId = unauth
    ? assessUnauthPrivateWitness(graph, pending, anchorFact, probeFact, victimTenant)
    : findDeniedControl(
        graph,
        [...ctl, ...allAnon].filter(sb),
        probe,
        anchor,
        probeFact,
        victimTenant,
        attackerTenant,
        { canary: input.victimCanary, ids: targetIds, collection: seedCollection && !isBaseline },
        mode,
        isBaseline,
      )
  if (!controlId && seedCollection && !isBaseline)
    return fail('collection_audience_unscoped', 'no named third-tenant denial (B10a)', evPub)
  if (!controlId || !pending.every(x => x.exchangeId !== controlId || sb(x))) {
    return fail('missing_same_operation_denied_control', `no denied control`, {
      ...evPub,
      controlExchangeId: null,
      interveningShareFree: true,
    })
  }
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason:
      `Confirmed ${unauth ? 'unauthenticated' : peer ? 'peer' : 'cross-tenant'} ${mode} (${attackerTenant} -> ${victimTenant})` +
      ` on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
