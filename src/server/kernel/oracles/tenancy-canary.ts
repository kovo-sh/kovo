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
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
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
  hasPublicVeto,
  hasRangeHdr,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  sameParentCollection,
  seqOrderValid,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  ambiguousTarget,
  boundedContains,
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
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
} from './tenancy-peer-unauth.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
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

import { outsiderServedListing, scopesAudience } from './tenancy-control-audience.ts'
import { baselineNotProber, verifyBaselineAttribution } from './tenancy-peer-binding.ts'
import { hostMinted, victimIssuedHandle } from './tenancy-handle-veto.ts'
import { assessDerivedCopy } from './tenancy-derived-copy.ts'
import {
  baselineHostBound,
  baselineWindowOf,
  hostWindowOf,
  isReadbackOfAnchor,
  probeStateBound,
  surelyAfter,
} from './tenancy-probe-window.ts'

export type TenancyCanaryMode = 'read' | 'write' | 'delete' | 'secondary_fk_write'

export interface HostCanaryMintRecord {
  readonly canary: string
  readonly ownerPersona: string
  readonly ownerTenant: string
  // `grant_seed`: an operator grant-attested persona seed (host marker grammar); custody + handle-veto skip only, never a binding.
  readonly purpose: 'victim_seed' | 'attacker_mutation' | 'victim_baseline_id' | 'grant_seed'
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
  readonly mode: TenancyCanaryMode | 'derived_copy' // C56-M7B: settled by `assessDerivedCopy`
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
  readonly mode: TenancyCanaryMode | 'derived_copy' | 'unknown'
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyCanaryEvidence
}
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

/** C-SEARCH-READ: free-text search query keys (wire key shape; never an owner / id / scope / visibility selector). */
const SEARCH_TEXT_KEY_RE = /^(?:q|query|search|search_?term|search_?query|term|keywords?)$/
/** C-SEARCH-READ: a value sharing any 4-gram with the canary may assemble it by reflection (fails closed). */
const sharesCanaryGram = (v: string, canary: string): boolean => {
  const h = v.toLowerCase(),
    c = canary.toLowerCase()
  if (h.includes(c)) return true
  for (let i = 0; i + 4 <= h.length; i++) if (c.includes(h.slice(i, i + 4))) return true
  return false
}
/**
 * C-SEARCH-READ: a REST listing read carrying ONE free-text search param (`?q=movie`) is a seed collection read when
 * no search value carries the victim id or any canary 4-gram (zero echo / oracle-guess bypass; full-canary request
 * reflection is rejected upstream) and it is otherwise canonical (no body, range, conflicting, or non-search params).
 */
function isCanaryFreeSearchRead(
  ex: TenancyCanaryExchange,
  f: FactExchange,
  victimId: string,
  canary: string,
): boolean {
  if (f.transport !== 'rest' || !f.isReadOperation || !f.decodeSucceeded) return false
  if (hasRangeHdr(ex, f) || hasQueryConflict(ex) || !hasEmptyReqBody(ex, f)) return false
  const qs = [ex.path, f.pathAndQuery].map(s => (s.split('#')[0] ?? '').split('?')[1] ?? '')
  const params = [
    ...qs.flatMap(q => [...new URLSearchParams(q)]),
    ...Object.entries(ex.query ?? {}),
  ]
  const clean = ([k, v]: [string, string]) =>
    SEARCH_TEXT_KEY_RE.test(snakeKey(k)) && !v.includes(victimId) && !sharesCanaryGram(v, canary)
  const sels = selectorValues(f)
  if (params.length === 0 || !params.every(clean) || sels === null) return false
  // R3-05: exactly ONE distinct search pair; sub-4-gram chunks across keys (`q`/`Q`/`query`) could reassemble the canary.
  if (new Set(params.map(([k, v]) => JSON.stringify([k, v]))).size !== 1) return false
  if (sels.some(v => [victimId, canary].some(t => v === t || boundedContains(v, t)))) return false
  const keys = new Set(params.map(([k]) => k))
  return !hasNarrowingArgs(
    Object.fromEntries(Object.entries(f.args).filter(([k]) => !keys.has(argLeafKey(k)))),
  )
}
/**
 * BH4-03: canonical unfiltered collection read binding the seed canary to the victim object, or an HTML PRG tenant-selector /
 * query-carried id listing (`made.collection`, `tenancy-created-id.ts`), or a canary-free free-text search listing
 * (C-SEARCH-READ); all face the B10a collection audience witness and the listed-object public/share veto.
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
    !(
      isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary]) ||
      isCanaryFreeSearchRead(probe, pf, victimId, canary)
    )
  )
    return false
  return objectBoundCanary(gqlPartial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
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

export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const dc = input?.mode === 'derived_copy' // C56-M7B: its own oracle, never canaryCore
  const v = dc ? assessDerivedCopy(input) : sanitizedSubsetVeto(input, canaryCore(input))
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
  const made = unauth || subId ? null : createdObjectBinding(graph, mintedFactKey, input, peer) // W10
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
      baselines: TenancyCanaryExchange[] = [],
      scanFrom: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex)
      if (seen.has(ek) || ek === probeKey) continue
      seen.add(ek)
      const ef = graph.exchangesById.get(ek)
      if (!ef || sameConcreteTarget(ef, probeFact)) continue
      // BH4-04: post-probe crawls never veto, except the probe's REST parent.
      if (
        surelyAfter(ex, ef, probe, probeFact) &&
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
        ;(baselineHostBound(anchorFact, ef, probeFact) ? baselines : scanFrom).push(ex) // BH95
      }
    }
    if (seedCollection) baselines.push(input.attackerBaselineExchange!)
    if (baselines.length === 0) {
      return fail('missing_attacker_baseline_control', 'attacker collection baseline required', {
        ...ev,
        antiReflectionPassed: true,
      })
    }
    const inBase = baselineWindowOf(graph, [...scanFrom, ...baselines], probeFact)
    for (const ex of input.transcript) {
      const ek = oracleFactId(ex)
      if (ek === anchorKey || ek === probeKey) continue
      const ef = graph.exchangesById.get(ek)
      if (typeof ex.seq !== 'number' || !ef || !inBase(ef)) continue
      if (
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
    attackerTenant, // C62 peer: E2 is persona-scoped (the victim shares this tenant)
    victimCanary: input.victimCanary,
    victimId,
    targetIds,
    anchor,
    probe,
    probeFact,
    exchanges: pending, // CWE-306: no E1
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
          (!peer && !!made?.holds(afterFact, victimId, mut)) // C62: a peer's team feed is no write
        )
      ) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
    } else if (!victimCanaryDeleted(after, anchorFact, afterFact, input.victimCanary)) {
      return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const inWin = hostWindowOf(graph, anchor, endWindow, probe)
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
    if (!inWin(ex) || ef.isReadOperation || !mutationMayHaveCommitted(ef)) continue
    if (mode !== 'read' && !collateralOwnDelete(graph, input, peer, targetIds, ex, ef))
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

/**
 * TENANCY-CANARY-SEEDS-WRITE-PUB: in a non-peer delete round, the attacker's bare same-method REST delete of the probe
 * path with exactly ONE other path segment (another object; no query / body) leaves the window veto only when it never
 * names a victim target / canary and its id is seen in no victim-tenant exchange nor the probe (cascade parent, alias).
 * Non-REST, encoded or dot-segment ids and every victim-referenced id stay vetoed (fail closed).
 */
function collateralOwnDelete(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  peer: boolean,
  targetIds: readonly string[],
  ex: TenancyCanaryExchange,
  ef: FactExchange,
): boolean {
  const probe = input.probeExchange,
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (input.mode !== 'delete' || peer || !pf) return false
  // Every authenticated victim-tenant exchange (mint body, list reads, readbacks) plus the probe's own response.
  const vt = normStr(input.beforeReadExchange?.actorTenant)
  const victimViews = [
    probe,
    ...[
      ...opt(input.beforeReadExchange),
      ...opt(input.victimSetupExchange),
      ...opt(input.afterReadExchange),
      ...(input.controlExchanges ?? []),
      ...(input.transcript ?? []),
    ].filter(v => !isAnonExchange(v) && vt !== '' && normStr(v.actorTenant) === vt),
  ]
  const own = ef.pathAndQuery.split('/'),
    pr = pf.pathAndQuery.split('/'),
    ids = own.filter((seg, i) => seg !== pr[i]),
    seen = (v: TenancyCanaryExchange, t: string) => {
      const vf = graph.exchangesById.get(oracleFactId(v))
      return !vf || rawResponseContainsCanary(v, t) || requestContainsLiteral(vf, t)
    }
  return (
    vt !== '' &&
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === normStr(probe.actorTenant) &&
    normStr(ex.actorPersona) === normStr(probe.actorPersona) &&
    ef.transport === 'rest' &&
    pf.transport === 'rest' &&
    ef.method.toUpperCase() === pf.method.toUpperCase() &&
    !/[?#]/.test(`${ef.pathAndQuery}${pf.pathAndQuery}`) &&
    hasEmptyReqBody(ex, ef) &&
    own.length === pr.length &&
    ids.length === 1 &&
    ids.every(
      id =>
        /^[A-Za-z0-9_.:~-]+$/.test(id) && !/^\.+$/.test(id) && !victimViews.some(v => seen(v, id)),
    ) &&
    ![...targetIds, input.victimCanary].some(
      t =>
        targetsExactObject(ex, t, ef) ||
        requestContainsLiteral(ef, t) ||
        rawResponseContainsCanary(ex, t),
    )
  )
}
