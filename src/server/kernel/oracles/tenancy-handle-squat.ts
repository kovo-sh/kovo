/**
 * TENANCY-HANDLE-SQUAT S1: standalone `tenancy_handle_squat` oracle (pure, sync, zero I/O, fail-closed). principal_a
 * (prober) reaches principal_b's host-minted `victim_seed` canary through a handle principal_a committed to BEFORE
 * principal_b's object existed, so the handle was predictable rather than handed over. FP-07: that shows an effect and no
 * policy. A quote addressed to principal_a's tenant answers `404`, then `200`, and a moderated Q&A page shows its moderator
 * both posts, so a round that passes every gate settles `effect_policy_open` and never confirms.
 *
 * Shared gates: `originQuiesceReject`; every hop host fact-log stamped (`factLogSeq`, unique); principal_a / principal_b
 * distinct named tenants with distinct personas (anonymous principal_a unsupported in v1); principal_b's canary a
 * high-entropy `victim_seed` ledger mint bound to principal_b's seeding exchange; fact-graph integrity; window grant /
 * share vetoes; a denied control `D` (third named tenant or credential-free anon) on the hit's bound operation; and the
 * run-wide `priorRunGrantVeto`.
 *
 * Witness `sequential_prediction` (`M1 -> Bc -> M2` + `D`): `M1` is principal_a's single plain read carrying `P` as an
 * exact path segment / selector, denied or not found; `Bc` is principal_b's fresh static-collection create carrying the
 * canary and server-minting `P` (exact JSON scalar leaf, or REST empty-body `Location` child) with `P` absent from its
 * request; no principal_b-side exchange mentioned `P` before `Bc`; `M2` repeats `M1`'s exact request plane after `Bc`
 * and returns the canary bound to `P` as data; no non-principal_b response handed `P` over before `M2`.
 *
 * Witness `pre_registration` (`Ca -> Cb -> Wb -> Wa -> Rb, Ra` + `D`): principal_a and principal_b claim the same
 * client-chosen key `H` through one decoded operation at one structural position; `H` was published to principal_a or
 * anonymous before `Ca` by a non-principal_b response whose request did not carry it, and is no ledger secret; `Cb`'s
 * acknowledgement shares no leaf first minted in `Ca`'s; principal_b writes its canary (`Wb`) and principal_a a host-minted
 * `attacker_mutation` canary (`Wa`) through one operation on `H`; principal_b's readback `Rb` sees its own canary and
 * never principal_a's (one-way mirror), while principal_a's read `Ra` of the same target returns principal_b's canary.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import { foldStatus, isWholeOkStatus, outcomeHttpStatus } from '../support/typed-outcome.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  hasAmbiguousQuerySyntax,
  vetoQueryVariants,
  wireJsonHasCaseCollision,
} from '../support/capability-lattice.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { MAX_WIRE_BODY_CHARS, walkJsonLeaves } from '../wire-leaves.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { namesHandle } from '../support/first-sight.ts'
import { objectBoundCanary, responseLeaf } from '../support/canary-object-custody.ts'
import {
  exchangeMentions,
  exchangeShowsMention,
  extractServerMintedLocationId,
  sealFactTranscript,
  sealedRequestBody,
  type SealedRequestBody,
} from '../support/created-location-id.ts'
import { sameRequestPlane } from './tenancy-peer-unauth.ts'
import type { KernelCitations } from '../support/kernel-citations.ts'
import { priorRunGrantVeto, windowGrantVetoes } from '../support/tenancy-prior-grant-scope.ts'
import {
  dataPayloadContainsCanary,
  hasEmptyReqBody,
  isHighEntropyTenancyCanary,
  rawResponseContainsCanary,
  stripErrorSubtrees,
} from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  isAnonExchange,
  isNamedTenant,
  normStr,
} from '../support/tenant-identity.ts'
import {
  ambiguousTarget,
  isMethodOverridden,
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAttestedRefusal } from '../support/canonical-refusal.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import { controlBindsProbeState } from '../support/tenancy-probe-window.ts'
import { targetsExactObject } from '../support/tenancy-secondary-fk-primitives.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  isShareOrGrantFact,
} from '../support/share-grant-visibility.ts'
import { sealedBareGet } from '../support/bare-object-action-get.ts'
import { oracleFactId, safeSerialize, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../support/tenancy-window-soundness.ts'

/** Type-only: the reject codes `leads/reject-codes/tenancy.ts` must classify (it fails `tsc` on a gap). */
export type TenancyHandleSquatRejectCode =
  | 'ambiguous_target'
  | 'anon_prober_unsupported'
  | 'artifact_not_server_minted'
  | 'canary_absent_from_probe_data'
  | 'canary_entropy_insufficient'
  | 'canary_provenance_tainted'
  | 'canary_reflected_from_request'
  | 'canary_tenant_unbound'
  | 'effect_policy_open'
  | 'graph_integrity'
  | 'handle_commit_invalid'
  | 'handle_commit_not_denied'
  | 'handle_mirror_write_invalid'
  | 'handle_predictability_unproven'
  | 'handle_prior_appearance'
  | 'handle_publicly_readable'
  | 'intervening_share_or_grant'
  | 'invalid_input'
  | 'invalid_tenant_attribution'
  | 'mint_not_successful'
  | 'missing_denied_control'
  | 'missing_fact_log_order'
  | 'mutation_canary_missing_or_weak'
  | 'mutation_canary_not_distinct'
  | 'operation_unbound'
  | 'order_violation'
  | 'probe_not_ok_or_empty_data'
  | 'probe_target_object_mismatch'
  | 'same_persona'
  | 'same_tenant_not_cross_tenant'
  | 'self_read_no_canary'
  | 'shared_channel_bidirectional'
  | 'shared_existing_object_disclosed'
  | 'stale_generation_evidence'
  | 'unminted_mutation_canary'
  | 'unminted_or_untrusted_canary'
  | 'victim_mint_unbound'

type Ex = TenancyCanaryExchange
export type HandleSquatWitness = 'sequential_prediction' | 'pre_registration'

interface HandleSquatCommon {
  /** `P` (sequential: the server-minted path segment / selector) or `H` (pre-registration: the client-chosen key). */
  readonly handle: string
  /** principal_b's host-minted `victim_seed` canary. */
  readonly victimCanary: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  /** principal_a's hit: `M2` (sequential) / `Ra` (pre-registration). */
  readonly probeExchange: Ex
  /** Control `D`; `null` = the host recorded none (fails closed). */
  readonly controlExchange: Ex | null
  /** Every other host-recorded exchange of the proof window (custody, handoff and publication scans). */
  readonly transcript: readonly Ex[]
  /** R305: run-wide, pre-probe exchanges outside the proof window. */
  readonly priorRunGrants: readonly Ex[]
  readonly originQuiesceProof: OriginQuiesceProof
}
export interface SequentialPredictionInput extends HandleSquatCommon {
  readonly witness: 'sequential_prediction'
  /** `M1`: principal_a's pre-disclosure commitment. */
  readonly commitExchange: Ex
  /** `Bc`: principal_b's create disclosing `P`. */
  readonly victimSetupExchange: Ex
}
export interface PreRegistrationInput extends HandleSquatCommon {
  readonly witness: 'pre_registration'
  /** principal_a's host-minted `attacker_mutation` canary written by `Wa`. */
  readonly mutationCanary: string
  /** `Ca` / `Cb`: principal_a's and principal_b's claims of `H`. */
  readonly attackerClaimExchange: Ex
  readonly victimSetupExchange: Ex
  /** `Wb` / `Wa`: principal_b's and principal_a's writes through `H`. */
  readonly victimWriteExchange: Ex
  readonly attackerWriteExchange: Ex
  /** `Rb`: principal_b's readback of `H` after `Wa`. */
  readonly victimReadExchange: Ex
}
export type TenancyHandleSquatInput = SequentialPredictionInput | PreRegistrationInput

export interface TenancyHandleSquatEvidence {
  readonly victimTenant: string | null
  readonly attackerTenant: string | null
  readonly handle: string | null
  readonly controlExchangeId: string | null
  readonly interveningShareFree: boolean
}
export interface TenancyHandleSquatVerdict {
  /** FP-07: the wire never shows the policy, so neither witness confirms. */
  readonly confirmed: false
  readonly oracleId: 'tenancy_handle_squat'
  readonly witness: HandleSquatWitness | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyHandleSquatEvidence
  /** C74 M2: typed citation `priorRunGrantVeto` attaches to its run-wide grant reject (additive; never confirms). */
  readonly citations?: KernelCitations | undefined
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isExchange = (x: unknown): x is Ex =>
  isRec(x) &&
  typeof x.exchangeId === 'string' &&
  typeof x.path === 'string' &&
  typeof x.method === 'string'
const flOf = (ex: Ex): number | undefined =>
  typeof ex.factLogSeq === 'number' && Number.isFinite(ex.factLogSeq) ? ex.factLogSeq : undefined
/** Callers only read `fl` after the unique-stamp gate, so every pool hop carries a finite `factLogSeq`. */
const fl = (ex: Ex): number => flOf(ex)!
/** FIX-QA-282F178E4: a pool hop's host-order arm (prove-host `sentOrder` / `doneOrder`; absent = unstamped). */
const hostArm = (ex: Ex) => ({ ex, span: hostSpanOf(ex.sentOrder, ex.doneOrder) })
/**
 * QA-D3B9C4FCF-2: the witness chain in strict host order. `factLogSeq` is completion order, so a hop still in flight
 * when its successor was sent (a straddle) never orders; every adjacent pair goes through `Ctx.before`.
 */
const hostChain = (c: Ctx, ...hops: readonly Ex[]): boolean =>
  hops.every((h, i) => i === 0 || c.before(hops[i - 1]!, h))
/** A hop not provably after `anchor` in host order (straddling / unordered hops count as prior: fail closed). */
const notAfter = (c: Ctx, x: Ex, anchor: Ex): boolean => x !== anchor && !c.before(anchor, x)

/**
 * Batched / multiplexed request: a JSON array body or a codec-minted batch / multi-procedure operation identity. An
 * unobservable request body (lossy, unsealed, or a JSON body past the decode ceiling) fails closed as batched.
 */
const isBatched = (c: Ctx, f: FactExchange): boolean => {
  const b = c.req(f)
  return b === null || Array.isArray(b.json) || f.isBatch
}
/**
 * Successful, non-denied, error-free response: any `error` / `errors` subtree (GraphQL partial data) fails closed, and
 * so does a per-item `207` / `208` multi-status (c60-5f5dd12640: its 2xx attests no whole-request success).
 */
const cleanOk = (f: FactExchange): boolean =>
  isWholeOkStatus(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError &&
  safeSerialize(stripErrorSubtrees(f.responseJson)) === safeSerialize(f.responseJson)
const okWrite = (f: FactExchange): boolean =>
  !f.isReadOperation &&
  isWholeOkStatus(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError

/** Exact non-boolean scalar leaves of a parsed JSON value (`null` = walk overflowed: fail closed). */
function scalarLeaves(root: unknown): { path: string; value: string }[] | null {
  if (root === undefined || root === null) return []
  const w = walkJsonLeaves(root, { onOverflow: 'fail' })
  return w.ok
    ? w.leaves.filter(l => l.kind !== 'boolean').map(l => ({ path: l.path, value: l.value }))
    : null
}
const splitTarget = (f: FactExchange): { path: string; query: string } => {
  const raw = f.pathAndQuery.split('#', 1)[0] ?? '',
    q = raw.indexOf('?')
  return q < 0 ? { path: raw, query: '' } : { path: raw.slice(0, q), query: raw.slice(q + 1) }
}
type ParamPlaneKind = 'query' | 'form'
/**
 * QA 4c9322568 (n20): the single decoded reading of a query / form plane through the one `DecodedParamPlane` (CREDIT
 * polarity): `null` unless every server reads the same key -> value map: no repeated or case-colliding key, no `;`,
 * no `+` or leading `?` in a query (RFC 3986 literal vs WHATWG space / leading-`?` strip), no malformed `%XX`, and no
 * flag / PHP / bracket key collision.
 */
function singleParamReading(
  raw: string,
  kind: ParamPlaneKind,
): readonly (readonly [string, string])[] | null {
  if (raw.includes(';') || (kind === 'query' && (raw.includes('+') || raw.startsWith('?'))))
    return null
  const parse =
    kind === 'query'
      ? (q: string, opts?: { readonly caseFoldKeys?: boolean }) =>
          parseDecodedQueryPlane(`?${q}`, opts)
      : parseDecodedFormUrlEncodedPlane
  const plane = parse(raw)
  return plane.kind === 'unique' &&
    parse(raw, { caseFoldKeys: true }).kind === 'unique' &&
    !hasAmbiguousQuerySyntax(raw, plane.entries)
    ? plane.entries
    : null
}
/**
 * QA 4c9322568 (n20): every value any server could read from a query / form plane (VETO polarity: a superset), across
 * delimiter variants (`;` / double-`?`) and both `+` readings with repeated keys kept; `null` on a malformed `%XX`
 * escape (fail closed).
 */
function everyParamValue(raw: string, kind: ParamPlaneKind): string[] | null {
  const variants =
    kind === 'query'
      ? vetoQueryVariants(raw)
      : raw.includes(';')
        ? [raw, raw.replaceAll(';', '&')]
        : [raw]
  const out: string[] = []
  for (const v of variants) {
    const planes =
      kind === 'query'
        ? [parseDecodedQueryPlane(`?${v}`), parseDecodedFormUrlEncodedPlane(v)]
        : [parseDecodedFormUrlEncodedPlane(v)]
    for (const plane of planes) {
      if (plane.kind === 'malformed_percent_encoding') return null
      for (const [, val] of plane.entries) out.push(val)
    }
  }
  return out
}
/**
 * QA 4c9322568 (n20): `h`'s keys in a query / form plane. `null` (fail closed) when some server could read `h` from the
 * plane (any `+` / delimiter reading, repeated keys kept) but the plane has no single decoded reading; `[]` when no
 * reading carries it.
 */
function paramPositions(raw: string, kind: ParamPlaneKind, h: string): string[] | null {
  const any = everyParamValue(raw, kind)
  if (any === null) return null
  if (!any.includes(h)) return []
  const one = singleParamReading(raw, kind)
  return one ? one.filter(([, v]) => v === h).map(([k]) => `${kind}:${k}`) : null
}
/**
 * Structural positions where `h` is an EXACT request value: a path segment, a query value, or a decoded body scalar leaf (JSON,
 * else form). `null` when the body walk overflows, a JSON body has no single wire reading (repeated / case-colliding keys
 * or a lossy numeral matching `h`), or a param plane carrying `h` has no single decoded reading (fail closed).
 */
function handlePositions(c: Ctx, f: FactExchange, h: string): string[] | null {
  const b = c.req(f)
  if (!b) return null
  const { path, query } = splitTarget(f),
    out: string[] = []
  path.split('/').forEach((s, i) => s === h && out.push(`path:${i}`))
  const q = paramPositions(query, 'query', h)
  if (!q) return null
  out.push(...q)
  if (b.json !== undefined && b.json !== null) {
    const wj = parseWireJsonText(b.text)
    if (wj.kind !== 'unique' || wireJsonHasCaseCollision(b.text)) return null
    for (const raw of wj.exactNumerals.values())
      if (raw === h || String(Number(raw)) === h) return null
    const leaves = scalarLeaves(wj.value)
    if (!leaves) return null
    for (const l of leaves) if (l.value === h) out.push(`body:${l.path}`)
  } else if (b.text.trim()) {
    const form = paramPositions(b.text, 'form', h)
    if (!form) return null
    out.push(...form)
  }
  return out.sort()
}
const carriesExact = (c: Ctx, f: FactExchange): boolean =>
  (handlePositions(c, f, c.h)?.length ?? 0) > 0
/** `h` is an exact scalar leaf of `f`'s data response (error subtrees stripped). */
const respondsExact = (f: FactExchange, h: string): boolean =>
  scalarLeaves(stripErrorSubtrees(responseLeaf(f)))?.some(l => l.value === h) ?? false
/** Exact scalar values a request carried (path segments, query values, body leaves); `null` = overflow (fail closed). */
function requestValues(c: Ctx, f: FactExchange): string[] | null {
  const b = c.req(f)
  if (!b) return null
  const { path, query } = splitTarget(f)
  const body =
    b.json !== undefined && b.json !== null
      ? scalarLeaves(b.json)?.map(l => l.value)
      : everyParamValue(b.text, 'form')
  const qv = everyParamValue(query, 'query')
  return body && qv ? [...path.split('/'), ...qv, ...body] : null
}
/** Fresh create on a static collection template: the template's last segment is the concrete one (no id placeholder). */
const staticCollection = (f: FactExchange): boolean => {
  const last = splitTarget(f).path.replace(/\/+$/, '').split('/').at(-1) ?? ''
  return (
    last.length > 0 &&
    f.pathTemplate.split('?', 1)[0]!.replace(/\/+$/, '').split('/').at(-1) === last
  )
}

interface Ctx {
  readonly input: TenancyHandleSquatInput
  readonly pool: readonly Ex[]
  readonly fact: (ex: Ex) => FactExchange
  readonly h: string
  readonly a: { readonly persona: string; readonly tenant: string }
  readonly b: { readonly persona: string; readonly tenant: string }
  readonly bSide: (ex: Ex) => boolean
  /** C60-S6G: the pool sealed as one EvidenceView, ordered by host fact-log stamps (never raw `seq`). */
  readonly view: EvidenceView
  readonly ref: (ex: Ex) => AttestedExchangeRef | null
  /** FIX-QA-282F178E4: `x` completed before `y` was sent (`host-order.ts`; a wholly unstamped pair orders by `view`). */
  readonly before: (x: Ex, y: Ex) => boolean
  /** Sealed request body (`null` = unobservable: fail closed). */
  readonly req: (f: FactExchange) => SealedRequestBody | null
}
type Outcome = {
  readonly code: TenancyHandleSquatRejectCode
  readonly reason: string
} | null
const no = (code: TenancyHandleSquatRejectCode, reason: string): Outcome => ({ code, reason })

const samePrincipal = (ex: Ex, p: Ctx['a']): boolean =>
  !isAnonExchange(ex) &&
  normStr(ex.actorPersona) === p.persona &&
  normStr(ex.actorTenant) === p.tenant

export function evaluateTenancyHandleSquat(
  input: TenancyHandleSquatInput,
): TenancyHandleSquatVerdict {
  const core = squatCore(input)
  const v = priorRunGrantVeto(input, core, core.evidence.victimTenant, {
    interveningShareFree: false,
  })
  if (!v.confirmed) return { ...v, confirmed: false }
  const code: TenancyHandleSquatRejectCode = 'effect_policy_open'
  const reason = `${code}: ${v.witness} handle squat; the wire does not show who may read the object`
  return { ...v, confirmed: false, rejectedBy: code, reason }
}

/** `confirmed`: the round passed every gate of its own window (the run-wide grant veto still has to hold). */
type WitnessedSquat = Omit<TenancyHandleSquatVerdict, 'confirmed'> & { readonly confirmed: boolean }

function squatCore(input: TenancyHandleSquatInput): WitnessedSquat {
  const witness: HandleSquatWitness | 'unknown' =
    isRec(input) &&
    (input.witness === 'sequential_prediction' || input.witness === 'pre_registration')
      ? input.witness
      : 'unknown'
  let ev: TenancyHandleSquatEvidence = {
    victimTenant: null,
    attackerTenant: null,
    handle: null,
    controlExchangeId: null,
    interveningShareFree: false,
  }
  const fail = (code: string, reason: string): WitnessedSquat => ({
    confirmed: false,
    oracleId: 'tenancy_handle_squat',
    witness,
    rejectedBy: code,
    reason: `${code}: ${reason}`,
    evidence: ev,
  })
  if (witness === 'unknown') return fail('invalid_input', 'structured witness input required')
  const named = namedHops(input)
  if (
    !named ||
    !Array.isArray(input.transcript) ||
    !Array.isArray(input.priorRunGrants) ||
    !Array.isArray(input.hostMintLedger) ||
    !input.transcript.every(isExchange) ||
    !input.priorRunGrants.every(isExchange) ||
    !input.hostMintLedger.every(m => typeof m === 'object' && m !== null) ||
    (input.controlExchange !== null && !isExchange(input.controlExchange))
  )
    return fail('invalid_input', 'witness hops, transcript, ledger and control slot required')
  const quiesce = originQuiesceReject(
    input.originQuiesceProof,
    witness === 'pre_registration' ? 'write' : 'read',
  )
  if (quiesce) return fail(quiesce, 'origin not quiesced over the proof window')
  const h = input.handle
  if (
    typeof h !== 'string' ||
    !h ||
    h.trim() !== h ||
    h.includes('/') ||
    PUBLIC_TENANTS.has(h.toLowerCase())
  )
    return fail('invalid_input', 'exact non-public handle required')
  ev = { ...ev, handle: h }
  // Fact-log custody: every hop stamped by the host, every stamp unique (a tie orders nothing).
  const pool = dedupe([
    ...named,
    ...(input.controlExchange ? [input.controlExchange] : []),
    ...input.transcript,
  ])
  const hops = [...named, ...(input.controlExchange ? [input.controlExchange] : [])]
  if (!pool || new Set(hops.map(oracleFactId)).size !== hops.length)
    return fail('graph_integrity', 'conflicting or shared witness hop fact ids')
  if (pool.some(isStaleGenerationEvidence))
    return fail('stale_generation_evidence', 'superseded-generation hop in the proof window')
  if (!pool.every(ex => flOf(ex) !== undefined) || new Set(pool.map(fl)).size !== pool.length)
    return fail('missing_fact_log_order', 'every hop needs a unique host factLogSeq')
  // Principals: principal_a = the hit's actor, principal_b = the seeding create's actor.
  const probe = input.probeExchange,
    seedOwner = input.victimSetupExchange
  if (isAnonExchange(probe)) return fail('anon_prober_unsupported', 'anonymous principal_a (v1)')
  const a = { persona: normStr(probe.actorPersona), tenant: normStr(probe.actorTenant) },
    b = { persona: normStr(seedOwner.actorPersona), tenant: normStr(seedOwner.actorTenant) }
  ev = { ...ev, victimTenant: b.tenant || null, attackerTenant: a.tenant || null }
  if (isAnonExchange(seedOwner) || !isNamedTenant(a.tenant) || !isNamedTenant(b.tenant))
    return fail('invalid_tenant_attribution', 'named principal_a / principal_b tenants required')
  const fpA = normStr(probe.credentialFingerprint),
    fpB = normStr(seedOwner.credentialFingerprint)
  if (a.persona === b.persona || (fpA !== '' && fpA === fpB))
    return fail('same_persona', 'principal_a and principal_b are one persona')
  if (a.tenant === b.tenant) return fail('same_tenant_not_cross_tenant', 'same tenant')
  // principal_b's canary: high-entropy victim_seed ledger mint bound to principal_b's seeding exchange.
  const canary = input.victimCanary
  if (!isHighEntropyTenancyCanary(canary))
    return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const mint = input.hostMintLedger.find(m => m.canary === canary && m.purpose === 'victim_seed')
  if (!mint) return fail('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (normStr(mint.ownerPersona) !== b.persona || normStr(mint.ownerTenant) !== b.tenant)
    return fail('canary_tenant_unbound', 'victim mint not owned by principal_b')
  const seeder = input.witness === 'pre_registration' ? input.victimWriteExchange : seedOwner
  if (mint.mintedInExchangeId !== seeder.exchangeId)
    return fail('victim_mint_unbound', 'victim mint not bound to principal_b seeding exchange')
  // A handle that is (or holds) any host-minted secret was never predictable.
  if (
    input.hostMintLedger.some(
      m => typeof m.canary === 'string' && m.canary.length > 0 && h.includes(m.canary),
    )
  )
    return fail('handle_predictability_unproven', 'handle carries a host-minted secret')
  const graph = buildOracleFactGraph(pool)
  if (!graph.integrity.ok || !pool.every(ex => graph.exchangesById.has(oracleFactId(ex))))
    return fail('graph_integrity', 'fact graph integrity failed')
  const fact = (ex: Ex): FactExchange => graph.exchangesById.get(oracleFactId(ex))!
  // C60-S6G: the window view orders by the host fact-log stamp (an integer stamp, else the seal refuses).
  const view = sealFactTranscript(pool.map(ex => ({ ...fact(ex), seq: fl(ex) })))
  if (!view) return fail('missing_fact_log_order', 'fact-log stamps do not seal one host view')
  const ctx: Ctx = {
    input,
    pool,
    fact,
    h,
    a,
    b,
    bSide: ex => !isAnonExchange(ex) && normStr(ex.actorTenant) === b.tenant,
    view,
    ref: ex => {
      const r = view.ref(oracleFactId(ex))
      return 'kind' in r ? null : r
    },
    before: (x, y) =>
      strictlyBeforeByHostOrder(hostArm(x), hostArm(y), (p, q) => {
        const [rp, rq] = [view.ref(oracleFactId(p.ex)), view.ref(oracleFactId(q.ex))]
        return !('kind' in rp) && !('kind' in rq) && view.order(rp, rq) === 'before'
      }),
    req: f => {
      const body = sealedRequestBody(view, f)
      // A JSON body past the fact graph's decode ceiling never decodes: its leaves are unobservable.
      return body && body.json === undefined && body.text.length > MAX_WIRE_BODY_CHARS ? null : body
    },
  }
  if (!named.every(ex => ex === probe || ex === seedOwner || attributed(ctx, ex)))
    return fail('invalid_tenant_attribution', 'witness hop actor does not match its principal')
  if (hops.some(ex => ambiguousTarget(ex.path) || isBatched(ctx, ctx.fact(ex))))
    return fail('ambiguous_target', 'batched or ambiguous witness target')
  // R3-05 review: canary provenance. Only principal_b's bound seeding exchange may carry the victim canary in its
  // request; any other hop that does (e.g. principal_a planting it into its own same-handle object) taints the hit.
  if (
    pool.some(
      x =>
        x !== seeder &&
        (requestContainsLiteral(ctx.fact(x), canary) ||
          hasReflectionInRequest(ctx.fact(x), canary)),
    )
  )
    return fail('canary_provenance_tainted', 'victimCanary carried by a non-seeding request')
  const w =
    input.witness === 'sequential_prediction' ? sequential(ctx, input) : preRegistration(ctx, input)
  if (w) return fail(w.code, w.reason)
  const d = deniedControl(
    ctx,
    input.witness === 'sequential_prediction' ? seedOwner : input.attackerWriteExchange,
  )
  if (d) return fail(d.code, d.reason)
  ev = { ...ev, controlExchangeId: input.controlExchange!.exchangeId }
  if (grantInWindow(ctx, seedOwner))
    return fail('intervening_share_or_grant', 'share / grant reaches the window')
  ev = { ...ev, interveningShareFree: true }
  if (!objectHeldStill(ctx, input.controlExchange!))
    return fail(
      'missing_denied_control',
      'the object may have changed between the hit and control D',
    )
  return {
    confirmed: true,
    oracleId: 'tenancy_handle_squat',
    witness,
    rejectedBy: null,
    reason: `${witness} handle squat`,
    evidence: ev,
  }
}

/** Witness hops in protocol order, or `null` when any is missing / malformed. */
function namedHops(input: TenancyHandleSquatInput): Ex[] | null {
  const hops =
    input.witness === 'sequential_prediction'
      ? [input.commitExchange, input.victimSetupExchange, input.probeExchange]
      : [
          input.attackerClaimExchange,
          input.victimSetupExchange,
          input.victimWriteExchange,
          input.attackerWriteExchange,
          input.victimReadExchange,
          input.probeExchange,
        ]
  return hops.every(isExchange) ? hops : null
}
/** Pool by fact id: an identical repeat (e.g. a named hop also in the transcript) folds; a conflicting repeat is `null`. */
function dedupe(exs: readonly Ex[]): Ex[] | null {
  const seen = new Map<string, string>(),
    out: Ex[] = []
  for (const ex of exs) {
    const id = oracleFactId(ex),
      body = stableJson(ex),
      prev = seen.get(id)
    if (prev !== undefined && prev !== body) return null
    if (prev === undefined) (seen.set(id, body), out.push(ex))
  }
  return out
}
/** principal_a-side hops (`M1`, `Ca`, `Wa`) act as the prober; principal_b-side hops (`Wb`, `Rb`) as the seed owner. */
function attributed(c: Ctx, ex: Ex): boolean {
  const i = c.input
  const aSide =
    i.witness === 'sequential_prediction'
      ? ex === i.commitExchange
      : ex === i.attackerClaimExchange || ex === i.attackerWriteExchange
  return samePrincipal(ex, aSide ? c.a : c.b)
}

function sequential(c: Ctx, i: SequentialPredictionInput): Outcome {
  const { commitExchange: m1, victimSetupExchange: bc, probeExchange: m2 } = i
  const f1 = c.fact(m1),
    fb = c.fact(bc),
    f2 = c.fact(m2)
  if (!hostChain(c, m1, bc, m2)) return no('order_violation', 'M1 -> Bc -> M2 host order required')
  // M1: a single plain read committing to P, refused before P existed.
  if (
    !f1.isReadOperation ||
    isMethodOverridden(f1) ||
    (f1.transport === 'rest' && !hasEmptyReqBody(f1)) ||
    !carriesExact(c, f1)
  )
    return no('handle_commit_invalid', 'M1 is not a single plain read carrying P')
  if (!isAttestedRefusal(f1) || f1.semanticOutcome === 'ok')
    return no('handle_commit_not_denied', 'M1 was not denied / not found')
  // Bc: fresh static-collection create seeding the canary that server-mints P.
  if (!okWrite(fb) || !staticCollection(fb) || !requestContainsLiteral(fb, i.victimCanary))
    return no('mint_not_successful', 'Bc is not a fresh canary-seeding create')
  if (isShareOrGrantFact(fb, bc.isShareOrGrantMutation))
    return no('intervening_share_or_grant', 'Bc is a share / grant')
  const bPrior = c.pool.filter(x => c.bSide(x) && notAfter(c, x, bc)).map(c.fact)
  if (bPrior.some(f => exchangeMentions(f, c.h, 'all', namesHandle)))
    return no('handle_prior_appearance', 'P appeared on principal_b side before Bc')
  const leaf = responseLeaf(fb)
  const minted =
    leaf === undefined || leaf === null
      ? fb.transport === 'rest' && extractServerMintedLocationId(fb, bPrior) === c.h
      : respondsExact(fb, c.h)
  if (exchangeMentions(fb, c.h, 'request', namesHandle) || !minted)
    return no('artifact_not_server_minted', 'Bc does not server-mint P')
  // M2: M1's exact request plane after Bc, returning the canary bound to P as data.
  if (
    !sameConcreteTarget(f1, f2) ||
    !sameQueryReading(f1.pathAndQuery, f2.pathAndQuery) ||
    !sameBodyReading(f1, f2) ||
    !sameBodyReading(f2, f1) ||
    !sameRequestPlane(m1, f1, m2, f2)
  )
    return no('probe_target_object_mismatch', 'M2 does not repeat M1')
  const hit = hitOutcome(m2, f2, i.victimCanary)
  if (hit) return hit
  if (!objectBoundCanary(stripErrorSubtrees(responseLeaf(f2)), c.h, i.victimCanary))
    return no('canary_absent_from_probe_data', 'canary not bound to P')
  // No handoff: before M2, no non-principal_b response carried P unless its own request did.
  const handoff = c.pool.some(x => {
    const f = c.fact(x)
    return (
      x !== m2 &&
      !c.bSide(x) &&
      notAfter(c, x, m2) &&
      exchangeMentions(f, c.h, 'response', namesHandle) &&
      !exchangeShowsMention(f, c.h, 'request', namesHandle)
    )
  })
  return handoff ? no('intervening_share_or_grant', 'P handed to a non-principal_b hop') : null
}

/** Hit hop (`M2` / `Ra`): clean 2xx data carrying (never reflecting) principal_b's canary. */
function hitOutcome(ex: Ex, f: FactExchange, canary: string): Outcome {
  if (!cleanOk(f)) return no('probe_not_ok_or_empty_data', 'hit is not clean 2xx data')
  if (requestContainsLiteral(f, canary) || hasReflectionInRequest(f, canary))
    return no('canary_reflected_from_request', 'hit request carries the canary')
  return dataPayloadContainsCanary(ex, f, canary)
    ? null
    : no('canary_absent_from_probe_data', 'hit data lacks the canary')
}

function preRegistration(c: Ctx, i: PreRegistrationInput): Outcome {
  const {
    attackerClaimExchange: ca,
    victimSetupExchange: cb,
    victimWriteExchange: wb,
    attackerWriteExchange: wa,
    victimReadExchange: rb,
    probeExchange: ra,
  } = i
  const fca = c.fact(ca),
    fcb = c.fact(cb),
    fwb = c.fact(wb),
    fwa = c.fact(wa),
    frb = c.fact(rb),
    fra = c.fact(ra)
  if (!hostChain(c, ca, cb, wb, wa, rb) || !c.before(wa, ra))
    return no('order_violation', 'Ca -> Cb -> Wb -> Wa -> Rb, Ra host order required')
  const mc = i.mutationCanary
  if (!isHighEntropyTenancyCanary(mc))
    return no('mutation_canary_missing_or_weak', '128-bit mutationCanary required')
  if (mc === i.victimCanary)
    return no('mutation_canary_not_distinct', 'mutationCanary is the victim canary')
  if (
    !c.input.hostMintLedger.some(
      m =>
        m.canary === mc &&
        m.purpose === 'attacker_mutation' &&
        normStr(m.ownerTenant) === c.a.tenant,
    )
  )
    return no('unminted_mutation_canary', 'mutationCanary unminted for principal_a')
  // Same-operation dual claim of H at one structural position.
  if (!okWrite(fca) || !okWrite(fcb)) return no('mint_not_successful', 'claims Ca / Cb not 2xx ok')
  const pos = (f: FactExchange) => handlePositions(c, f, c.h)?.join('|') ?? ''
  if (!bindEvidence([operationRequirement(fca, fcb)]).bound || !pos(fca) || pos(fca) !== pos(fcb))
    return no('operation_unbound', 'Ca / Cb are not one operation claiming H at one position')
  if (
    isShareOrGrantFact(fcb, cb.isShareOrGrantMutation) ||
    isShareOrGrantFact(fwb, wb.isShareOrGrantMutation)
  )
    return no('intervening_share_or_grant', 'principal_b claim / write is a share / grant')
  // P1: H published to principal_a / anonymous by a response that completed before Ca was sent, whose request did not
  // carry it; principal_b never had it: a principal_b hop not provably after Ca (straddling, unordered) vetoes.
  const beforeCa = c.pool.filter(x => c.before(x, ca))
  const bNotAfterCa = (x: Ex): boolean => x !== ca && !c.before(ca, x) && c.bSide(x)
  if (c.pool.some(x => bNotAfterCa(x) && exchangeMentions(c.fact(x), c.h, 'all', namesHandle)))
    return no('handle_prior_appearance', 'H appeared on principal_b side before Ca')
  const published = beforeCa.some(x => {
    const f = c.fact(x),
      reader =
        samePrincipal(x, c.a) ||
        (isAnonExchange(x) && !f.hasAuthHeaders && !normStr(x.credentialFingerprint))
    return reader && respondsExact(f, c.h) && !exchangeMentions(f, c.h, 'request', namesHandle)
  })
  if (!published)
    return no('handle_predictability_unproven', 'H never published to principal_a before Ca')
  // Fresh acknowledgement: Cb shares no scalar leaf first minted in Ca's response.
  const caLeaves = scalarLeaves(stripErrorSubtrees(responseLeaf(fca))),
    cbLeaves = scalarLeaves(stripErrorSubtrees(responseLeaf(fcb)))
  const seen = [...beforeCa, ca].map(x => requestValues(c, c.fact(x)))
  const seenResp = beforeCa.map(x => scalarLeaves(responseLeaf(c.fact(x))))
  if (!caLeaves || !cbLeaves || seen.some(s => !s) || seenResp.some(s => !s))
    return no('shared_existing_object_disclosed', 'acknowledgement leaves unwalkable')
  const old = new Set([...seen.flatMap(s => s!), ...seenResp.flatMap(s => s!.map(l => l.value))])
  const fresh = new Set(caLeaves.map(l => l.value).filter(v => !old.has(v)))
  if (cbLeaves.some(l => fresh.has(l.value)))
    return no('shared_existing_object_disclosed', 'Cb acknowledges the object Ca created')
  // One-way mirror: Wb / Wa write their canaries through one operation on H.
  if (!okWrite(fwb) || !requestContainsLiteral(fwb, i.victimCanary) || !carriesExact(c, fwb))
    return no('handle_mirror_write_invalid', 'Wb does not write the victim canary through H')
  if (!okWrite(fwa) || !requestContainsLiteral(fwa, mc) || !carriesExact(c, fwa))
    return no('handle_mirror_write_invalid', 'Wa does not write the mutation canary through H')
  if (!bindEvidence([operationRequirement(fwb, fwa)]).bound || pos(fwb) !== pos(fwa))
    return no('operation_unbound', 'Wb / Wa are not one operation on H')
  if (
    !frb.isReadOperation ||
    !fra.isReadOperation ||
    !carriesExact(c, fra) ||
    !sameConcreteTarget(frb, fra) ||
    !sameQueryReading(frb.pathAndQuery, fra.pathAndQuery) ||
    !sameBodyReading(frb, fra) ||
    !sameBodyReading(fra, frb) ||
    (frb.transport === 'rest' && (!hasEmptyReqBody(frb) || !hasEmptyReqBody(fra)))
  )
    return no('operation_unbound', 'Rb / Ra are not one read of H')
  if (!cleanOk(frb) || requestContainsLiteral(frb, i.victimCanary))
    return no('self_read_no_canary', 'Rb is not a clean readback')
  if (rawResponseContainsCanary(rb, mc) || exchangeMentions(frb, mc, 'response'))
    return no('shared_channel_bidirectional', 'principal_b sees principal_a write')
  if (!dataPayloadContainsCanary(rb, frb, i.victimCanary))
    return no('self_read_no_canary', 'Rb lacks principal_b canary')
  return hitOutcome(ra, fra, i.victimCanary)
}

/**
 * Control `D`: a third named tenant or credential-free anon, after the seed, on the hit's bound operation, refused. BH97:
 * `D` binds to the hit's normalized request origin (`view.bind` origin); a refusal from another origin (or an unparseable
 * / unsealed one) never stands in for the hit target's denial. FP-07: nor does a refusal of other non-credential headers
 * (another workspace or view), or a third tenant's `401`, which judged an expired session and never the object.
 */
function deniedControl(c: Ctx, after: Ex): Outcome {
  const d = c.input.controlExchange
  if (!d) return no('missing_denied_control', 'control D missing')
  const rp = c.ref(c.input.probeExchange),
    rd = c.ref(d),
    origin = rp && rd ? c.view.bind(rp, rd, ['origin'], { baseline: null }) : null
  if (!origin || 'kind' in origin)
    return no('missing_denied_control', 'control D is not bound to the hit origin')
  const df = c.fact(d),
    pf = c.fact(c.input.probeExchange),
    t = normStr(d.actorTenant),
    p = normStr(d.actorPersona)
  const anon = isAnonExchange(d) && !df.hasAuthHeaders && !normStr(d.credentialFingerprint)
  const third =
    !isAnonExchange(d) &&
    isNamedTenant(t) &&
    ![c.a.tenant, c.b.tenant].includes(t) &&
    ![c.a.persona, c.b.persona].includes(p)
  // QA 4c9322568 (n20): D credits only on the hit's single decoded query & body reading (repeated keys never fold).
  const onHit =
    sameConcreteTarget(df, pf) &&
    sameQueryReading(df.pathAndQuery, pf.pathAndQuery) &&
    sameBodyReading(df, pf) &&
    nonCredHeadersMatch(df, pf)
  if ((!anon && !third) || !c.before(after, d) || !onHit)
    return no('missing_denied_control', 'control D is not an unrelated caller on the hit operation')
  const refused = isAttestedRefusal(df)
  if (rawResponseContainsCanary(d, c.input.victimCanary) || (!refused && isHttp2xx(df.status)))
    return no('handle_publicly_readable', 'control D read the handle')
  if (third && foldStatus(df.status).kind === 'unauthenticated')
    return no('missing_denied_control', 'control D carried no live session')
  return refused ? null : no('missing_denied_control', 'control D not denied')
}

/**
 * c60-9e57e66bbd: a refusal of an object that a write naming it may have changed (archived, deleted, unshared) between
 * the hit and `D` says nothing about the object the hit read. A write that never names the handle does not count: an
 * owner who signs in or saves an unrelated note there leaves a real lead standing. A grant that created a seat for
 * principal_a by name is left out too: it changes what principal_a may read, never what the unrelated `D` may. Every
 * other write that reads as a grant counts, since revoking or restricting one reads the same. Runs after
 * `grantInWindow`, which rules on grants before the hit.
 */
function objectHeldStill(c: Ctx, d: Ex): boolean {
  const seatsProber = (x: Ex, f: FactExchange): boolean =>
    outcomeHttpStatus(foldStatus(f.status)) === 201 &&
    isEffectiveGrant(f, x.isShareOrGrantMutation) &&
    (requestValues(c, f)?.some(v => normStr(v) === c.a.persona) ?? false)
  const writes = c.pool.filter(x => {
    const f = c.fact(x)
    const changes =
      !f.isReadOperation && mutationMayHaveCommitted(f) && targetsExactObject(x, c.h, f)
    return changes && !seatsProber(x, f)
  })
  return controlBindsProbeState(c.input.probeExchange, d, writes, c.before)
}

/**
 * Share / grant vetoes before the hit: any effective grant after the anchor, and (`windowGrantVetoes`) a pre-anchor grant
 * reaching the proof object.
 */
function grantInWindow(c: Ctx, anchor: Ex): boolean {
  // The window end carries no raw `seq`: fact-log order (not a per-round seq) bounds the scan. BH94: fact-log order is
  // completion order, so a grant whose host stamps overlap the anchor..probe window counts as inside it. C60-S6G: the
  // sealed view places each hop (`placeIn`); an overlapping, mixed-stamp or unsealed hop lies inside. R3-05: FactExchange
  // drops malformed / zero-width / float stamps to `hostOrder: null` (unstamped for `view.placeIn`); `Ctx.before`
  // (`hostSpanOf`) must agree before a hop clears as `'before'` / `'after'`, and every exchange passed to
  // `windowGrantVetoes` projects onto host `factLogSeq` (never raw per-round `seq`), stripping `seq` from a stamped hop
  // whose span `FactExchange` cannot keep (`hostOrder === null`): `sealScope` never orders across dropped spans.
  const probe = c.input.probeExchange,
    window = { open: c.ref(anchor), close: c.ref(probe) }
  let projected: {
    readonly input: TenancyHandleSquatInput
    readonly anchor: Ex
    readonly end: Ex
    readonly at: (ex: Ex) => Ex
  } | null = null
  const project = () => {
    if (projected) return projected
    const stripSeq = (ex: Ex): Ex => {
      const copy: Ex = { ...ex }
      Reflect.deleteProperty(copy, 'seq')
      return copy
    }
    const sealableSpan = (ex: Ex, preserved: boolean): boolean =>
      hostArm(ex).span === 'unstamped' || preserved
    const byFl = new Map(
      c.pool.map(
        e =>
          [
            fl(e),
            sealableSpan(e, c.fact(e).hostOrder !== null) ? { ...e, seq: fl(e) } : stripSeq(e),
          ] as const,
      ),
    )
    const at = (ex: Ex): Ex => byFl.get(fl(ex))!
    const runAt = (ex: Ex): Ex => {
      const s = flOf(ex)
      const span = hostArm(ex).span
      const preserved =
        typeof span === 'object' &&
        'sent' in span &&
        Number.isSafeInteger(span.sent) &&
        Number.isSafeInteger(span.done) &&
        span.sent < span.done
      return s !== undefined && Number.isSafeInteger(s) && sealableSpan(ex, preserved)
        ? { ...ex, seq: s }
        : stripSeq(ex)
    }
    const i = c.input
    const shared = {
      probeExchange: at(probe),
      controlExchange: i.controlExchange ? at(i.controlExchange) : null,
      transcript: i.transcript.map(at),
      priorRunGrants: i.priorRunGrants.map(runAt),
    }
    const input: TenancyHandleSquatInput =
      i.witness === 'sequential_prediction'
        ? {
            ...i,
            ...shared,
            commitExchange: at(i.commitExchange),
            victimSetupExchange: at(i.victimSetupExchange),
          }
        : {
            ...i,
            ...shared,
            attackerClaimExchange: at(i.attackerClaimExchange),
            victimSetupExchange: at(i.victimSetupExchange),
            victimWriteExchange: at(i.victimWriteExchange),
            attackerWriteExchange: at(i.attackerWriteExchange),
            victimReadExchange: at(i.victimReadExchange),
          }
    projected = { input, anchor: at(anchor), end: stripSeq(probe), at }
    return projected
  }
  const mount = { ...c, owner: c.b.tenant, probe, victimCanary: c.input.victimCanary } // W5-2 witness
  return c.pool.some(x => {
    if (fl(x) === fl(anchor) || fl(x) === fl(probe)) return false // unique fact-log stamps: cited arms
    const f = c.fact(x),
      rx = c.ref(x),
      placed =
        rx && window.open && window.close
          ? c.view.placeIn(rx, { open: window.open, close: window.close })
          : 'unplaced',
      before = placed === 'before' && c.before(x, anchor),
      after = placed === 'after' && c.before(probe, x)
    const grant = isEffectiveGrant(f, x.isShareOrGrantMutation) || sealedBareGet(x, f, mount)
    if (!before && !after) return grant
    if (!before || !grant) return false
    const p = project()
    return windowGrantVetoes(
      p.input,
      p.at(x),
      f,
      { anchor: p.anchor, end: p.end },
      c.b.tenant,
      exchangeMentions(f, c.h, 'all', namesHandle),
    )
  })
}
