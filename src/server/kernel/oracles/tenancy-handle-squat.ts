/**
 * TENANCY-HANDLE-SQUAT S1: standalone `tenancy_handle_squat` confirmation oracle (pure, sync, zero I/O, fail-closed).
 * principal_a (prober) reaches principal_b's host-minted `victim_seed` canary through a handle principal_a committed to
 * BEFORE principal_b's object existed, so the handle was predictable rather than handed over. `tenancy-canary.ts` keeps
 * rejecting the same transcript (`victimIssuedHandle`: principal_b's create issued the handle the probe carries); this
 * oracle confirms it only with the commitment-before-disclosure custody below. No wordlists, shape regexes or new caps.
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
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { hostOrderOf, mayLieInWindow, type WindowArm } from '../support/host-window.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from './tenancy-canary.ts'
import { objectBoundCanary, responseLeaf } from './tenancy-context-swap.ts'
import { exchangeMentions, extractServerMintedLocationId } from './tenancy-location-id.ts'
import { sameRequestPlane } from './tenancy-peer-unauth.ts'
import { priorRunGrantVeto, windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import {
  dataPayloadContainsCanary,
  hasEmptyReqBody,
  isHighEntropyTenancyCanary,
  rawResponseContainsCanary,
  stripErrorSubtrees,
} from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  ambiguousTarget,
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isEffectiveGrant,
  isMethodOverridden,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  safeSerialize,
  sameConcreteTarget,
  stableJson,
} from './tenancy-visibility.ts'
import {
  isStaleGenerationEvidence,
  originQuiesceReject,
  type OriginQuiesceProof,
} from './tenancy-window-soundness.ts'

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
  readonly confirmed: boolean
  readonly oracleId: 'tenancy_handle_squat'
  readonly witness: HandleSquatWitness | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyHandleSquatEvidence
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
const ascending = (...hops: readonly Ex[]): boolean =>
  hops.every((h, i) => i === 0 || fl(hops[i - 1]!) < fl(h))

/** Batched / multiplexed request: a JSON array body or a codec-minted batch / multi-procedure operation identity. */
const isBatched = (f: FactExchange): boolean =>
  Array.isArray(f.requestJson) ||
  f.opId.includes('batch:') ||
  (f.transport === 'trpc' && f.pathTemplate.includes(','))
/** Successful, non-denied, error-free response: any `error` / `errors` subtree (GraphQL partial data) fails closed. */
const cleanOk = (f: FactExchange): boolean =>
  isHttp2xx(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError &&
  safeSerialize(stripErrorSubtrees(f.responseJson)) === safeSerialize(f.responseJson)
const okWrite = (f: FactExchange): boolean =>
  !f.isReadOperation && isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError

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
/**
 * Structural positions where `h` is an EXACT request value: a path segment, a query value, or a decoded body scalar leaf (JSON,
 * else form). `null` when the body walk overflows (fail closed).
 */
function handlePositions(f: FactExchange, h: string): string[] | null {
  const { path, query } = splitTarget(f),
    out: string[] = []
  path.split('/').forEach((s, i) => s === h && out.push(`path:${i}`))
  for (const [k, v] of new URLSearchParams(query)) if (v === h) out.push(`query:${k}`)
  if (f.requestJson !== undefined && f.requestJson !== null) {
    const leaves = scalarLeaves(f.requestJson)
    if (!leaves) return null
    for (const l of leaves) if (l.value === h) out.push(`body:${l.path}`)
  } else if (f.requestBody?.trim()) {
    for (const [k, v] of new URLSearchParams(f.requestBody)) if (v === h) out.push(`form:${k}`)
  }
  return out.sort()
}
const carriesExact = (f: FactExchange, h: string): boolean =>
  (handlePositions(f, h)?.length ?? 0) > 0
/** `h` is an exact scalar leaf of `f`'s data response (error subtrees stripped). */
const respondsExact = (f: FactExchange, h: string): boolean =>
  scalarLeaves(stripErrorSubtrees(responseLeaf(f)))?.some(l => l.value === h) ?? false
/** Exact scalar values a request carried (path segments, query values, body leaves); `null` = overflow (fail closed). */
function requestValues(f: FactExchange): string[] | null {
  const { path, query } = splitTarget(f)
  const body =
    f.requestJson !== undefined && f.requestJson !== null
      ? scalarLeaves(f.requestJson)
      : [...new URLSearchParams(f.requestBody ?? '').values()].map(value => ({ path: '', value }))
  return body
    ? [...path.split('/'), ...new URLSearchParams(query).values(), ...body.map(l => l.value)]
    : null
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
}
type Outcome = { readonly code: string; readonly reason: string } | null
const no = (code: string, reason: string): Outcome => ({ code, reason })

const samePrincipal = (ex: Ex, p: Ctx['a']): boolean =>
  !isAnonExchange(ex) &&
  normStr(ex.actorPersona) === p.persona &&
  normStr(ex.actorTenant) === p.tenant

export function evaluateTenancyHandleSquat(
  input: TenancyHandleSquatInput,
): TenancyHandleSquatVerdict {
  const v = squatCore(input)
  return priorRunGrantVeto(input, v, v.evidence.victimTenant, { interveningShareFree: false })
}

function squatCore(input: TenancyHandleSquatInput): TenancyHandleSquatVerdict {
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
  const fail = (code: string, reason: string): TenancyHandleSquatVerdict => ({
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
  const ctx: Ctx = {
    input,
    pool,
    fact: ex => graph.exchangesById.get(oracleFactId(ex))!,
    h,
    a,
    b,
    bSide: ex => !isAnonExchange(ex) && normStr(ex.actorTenant) === b.tenant,
  }
  if (!named.every(ex => ex === probe || ex === seedOwner || attributed(ctx, ex)))
    return fail('invalid_tenant_attribution', 'witness hop actor does not match its principal')
  if (hops.some(ex => ambiguousTarget(ex.path) || isBatched(ctx.fact(ex))))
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
  return {
    confirmed: true,
    oracleId: 'tenancy_handle_squat',
    witness,
    rejectedBy: null,
    reason: `confirmed: ${witness} handle squat`,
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
  if (!ascending(m1, bc, m2)) return no('order_violation', 'M1 -> Bc -> M2 fact-log order required')
  // M1: a single plain read committing to P, refused before P existed.
  if (
    !f1.isReadOperation ||
    isMethodOverridden(f1) ||
    (f1.transport === 'rest' && !hasEmptyReqBody(m1, f1)) ||
    !carriesExact(f1, c.h)
  )
    return no('handle_commit_invalid', 'M1 is not a single plain read carrying P')
  if (!isDeniedOrNotFoundFact(f1) || f1.semanticOutcome === 'ok')
    return no('handle_commit_not_denied', 'M1 was not denied / not found')
  // Bc: fresh static-collection create seeding the canary that server-mints P.
  if (!okWrite(fb) || !staticCollection(fb) || !requestContainsLiteral(fb, i.victimCanary))
    return no('mint_not_successful', 'Bc is not a fresh canary-seeding create')
  if (isShareOrGrantFact(fb, bc.isShareOrGrantMutation))
    return no('intervening_share_or_grant', 'Bc is a share / grant')
  const bPrior = c.pool.filter(x => c.bSide(x) && fl(x) < fl(bc)).map(c.fact)
  if (bPrior.some(f => exchangeMentions(f, c.h, 'all')))
    return no('handle_prior_appearance', 'P appeared on principal_b side before Bc')
  const leaf = responseLeaf(fb)
  const minted =
    leaf === undefined || leaf === null
      ? fb.transport === 'rest' && extractServerMintedLocationId(fb, bPrior) === c.h
      : respondsExact(fb, c.h)
  if (exchangeMentions(fb, c.h, 'request') || !minted)
    return no('artifact_not_server_minted', 'Bc does not server-mint P')
  // M2: M1's exact request plane after Bc, returning the canary bound to P as data.
  if (!sameConcreteTarget(f1, f2) || !sameRequestPlane(m1, f1, m2, f2))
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
      fl(x) < fl(m2) &&
      exchangeMentions(f, c.h, 'response') &&
      !exchangeMentions(f, c.h, 'request')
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
  if (!ascending(ca, cb, wb, wa, rb) || !(fl(wa) < fl(ra)))
    return no('order_violation', 'Ca -> Cb -> Wb -> Wa -> Rb, Ra fact-log order required')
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
  const pos = (f: FactExchange) => handlePositions(f, c.h)?.join('|') ?? ''
  if (!bindEvidence([operationRequirement(fca, fcb)]).bound || !pos(fca) || pos(fca) !== pos(fcb))
    return no('operation_unbound', 'Ca / Cb are not one operation claiming H at one position')
  if (
    isShareOrGrantFact(fcb, cb.isShareOrGrantMutation) ||
    isShareOrGrantFact(fwb, wb.isShareOrGrantMutation)
  )
    return no('intervening_share_or_grant', 'principal_b claim / write is a share / grant')
  // P1: H published to principal_a / anonymous before Ca by a response whose request did not carry it; principal_b never had it.
  const beforeCa = c.pool.filter(x => fl(x) < fl(ca))
  if (beforeCa.some(x => c.bSide(x) && exchangeMentions(c.fact(x), c.h, 'all')))
    return no('handle_prior_appearance', 'H appeared on principal_b side before Ca')
  const published = beforeCa.some(x => {
    const f = c.fact(x),
      reader =
        samePrincipal(x, c.a) ||
        (isAnonExchange(x) && !f.hasAuthHeaders && !normStr(x.credentialFingerprint))
    return reader && respondsExact(f, c.h) && !exchangeMentions(f, c.h, 'request')
  })
  if (!published)
    return no('handle_predictability_unproven', 'H never published to principal_a before Ca')
  // Fresh acknowledgement: Cb shares no scalar leaf first minted in Ca's response.
  const caLeaves = scalarLeaves(stripErrorSubtrees(responseLeaf(fca))),
    cbLeaves = scalarLeaves(stripErrorSubtrees(responseLeaf(fcb)))
  const seen = [...beforeCa, ca].map(x => requestValues(c.fact(x)))
  const seenResp = beforeCa.map(x => scalarLeaves(responseLeaf(c.fact(x))))
  if (!caLeaves || !cbLeaves || seen.some(s => !s) || seenResp.some(s => !s))
    return no('shared_existing_object_disclosed', 'acknowledgement leaves unwalkable')
  const old = new Set([...seen.flatMap(s => s!), ...seenResp.flatMap(s => s!.map(l => l.value))])
  const fresh = new Set(caLeaves.map(l => l.value).filter(v => !old.has(v)))
  if (cbLeaves.some(l => fresh.has(l.value)))
    return no('shared_existing_object_disclosed', 'Cb acknowledges the object Ca created')
  // One-way mirror: Wb / Wa write their canaries through one operation on H.
  if (!okWrite(fwb) || !requestContainsLiteral(fwb, i.victimCanary) || !carriesExact(fwb, c.h))
    return no('handle_mirror_write_invalid', 'Wb does not write the victim canary through H')
  if (!okWrite(fwa) || !requestContainsLiteral(fwa, mc) || !carriesExact(fwa, c.h))
    return no('handle_mirror_write_invalid', 'Wa does not write the mutation canary through H')
  if (!bindEvidence([operationRequirement(fwb, fwa)]).bound || pos(fwb) !== pos(fwa))
    return no('operation_unbound', 'Wb / Wa are not one operation on H')
  if (
    !frb.isReadOperation ||
    !fra.isReadOperation ||
    !carriesExact(fra, c.h) ||
    !sameConcreteTarget(frb, fra)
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

/** Control `D`: a third named tenant or credential-free anon, after the seed, on the hit's bound operation, refused. */
function deniedControl(c: Ctx, after: Ex): Outcome {
  const d = c.input.controlExchange
  if (!d) return no('missing_denied_control', 'control D missing')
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
  if ((!anon && !third) || !(fl(d) > fl(after)) || !sameConcreteTarget(df, pf))
    return no('missing_denied_control', 'control D is not an unrelated caller on the hit operation')
  const refused = isDeniedOrNotFoundFact(df)
  if (rawResponseContainsCanary(d, c.input.victimCanary) || (!refused && isHttp2xx(df.status)))
    return no('handle_publicly_readable', 'control D read the handle')
  return refused ? null : no('missing_denied_control', 'control D not denied')
}

/**
 * Share / grant vetoes before the hit: any effective grant after the anchor, and (`windowGrantVetoes`) a pre-anchor grant
 * reaching the proof object.
 */
function grantInWindow(c: Ctx, anchor: Ex): boolean {
  // The window end carries no raw `seq`: fact-log order (not a per-round seq) bounds the scan. BH94: fact-log order is
  // completion order, so a grant whose host stamps overlap the anchor..probe window counts as inside it.
  const { seq: _rawSeq, ...end } = c.input.probeExchange,
    probe = c.input.probeExchange
  const arm = (x: Ex): WindowArm => ({
    seq: fl(x),
    hostOrder: hostOrderOf(x.sentOrder, x.doneOrder),
  })
  return c.pool.some(x => {
    if (fl(x) === fl(anchor) || fl(x) === fl(probe)) return false // unique fact-log stamps: cited arms
    const f = c.fact(x)
    return mayLieInWindow(arm(x), arm(anchor), arm(probe))
      ? isEffectiveGrant(f, x.isShareOrGrantMutation)
      : fl(x) < fl(anchor) &&
          windowGrantVetoes(
            c.input,
            x,
            f,
            { anchor, end },
            c.b.tenant,
            exchangeMentions(f, c.h, 'all'),
          )
  })
}
