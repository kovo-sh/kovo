/**
 * C56-M7B tenancy_canary `derived_copy` (template / clone / fork / import; pure, fail-closed). principal_a derives
 * its own object O_a from principal_b's private O_b and reads the host-minted 128-bit victim seed back off O_a, while
 * principal_a's direct read of O_b and anonymous O_b / derivation replays are denied canary-free (a login-gated
 * template gallery serves O_b to every authenticated reader, so its direct read is never denied).
 */
import {
  hasReflectionInRequest,
  isHttp2xx,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from './tenancy-canary.ts'
import {
  emptyEvidence,
  findObjectById,
  isHighEntropyTenancyCanary,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  safeSerialize,
  sameConcreteObject,
} from './tenancy-visibility.ts'
import { innermostCanaryObjectId, objectBoundCanary, responseLeaf } from './tenancy-context-swap.ts'
import { victimIssuedHandle, hostMinted } from './tenancy-handle-veto.ts'
import { windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import { hostWindowOf, surelyAfter } from './tenancy-probe-window.ts'
import { sanitizedSubsetVeto } from './tenancy-sanitized-subset.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
  originQuiesceReject,
} from './tenancy-window-soundness.ts'

const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
/** A decoded record whose own id is `id` (`hasOwnId`, bounded like the sibling id walkers). */
const namesRecord = (node: unknown, id: string): boolean =>
  findObjectById(stripErrorSubtrees(node), id) !== null
const lastSeg = (p: string): string =>
  (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean).pop() ?? ''
/**
 * `pq` with every whole path segment and whole query value equal to `from` replaced by `to`; never a substring, so a
 * short id never rewrites another token (`/api/v1/templates/1`: `v1` stays; QA-C56-M7B-FN-OVERTIGHTENING).
 */
const swapIdToken = (pq: string, from: string, to: string): string => {
  const hash = pq.indexOf('#'),
    head = hash < 0 ? pq : pq.slice(0, hash),
    q = head.indexOf('?'),
    path = q < 0 ? head : head.slice(0, q),
    swap = (t: string) => (t === from ? to : t)
  const query =
    q < 0
      ? ''
      : `?${head
          .slice(q + 1)
          .split('&')
          .map(kv => {
            const eq = kv.indexOf('=')
            return eq < 0 ? kv : `${kv.slice(0, eq + 1)}${swap(kv.slice(eq + 1))}`
          })
          .join('&')}`
  return `${path.split('/').map(swap).join('/')}${query}${hash < 0 ? '' : pq.slice(hash)}`
}
/** Same origin + decoded operation as the claim exchange (C-BIND-2 binding). */
const bound = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([operationRequirement(a, b)]).bound
/** Same recorded origin (C-BIND-2 `origin` dimension). */
const sameOrigin = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([{ dimension: 'origin', claim: a.origin, citation: b.origin }]).bound

/**
 * `derived_copy`: `probeExchange` is the derivation (principal_a, canary-free request, addresses O_b, mutating 2xx);
 * `afterReadExchange` is principal_a's canary-free read of O_a !== O_b whose substantive body binds the canary to O_a.
 */
export function assessDerivedCopy(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const probe = input.probeExchange
  const fail = (code: string, why: string, ev = {}): TenancyCanaryVerdict => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode: 'derived_copy',
    transport: 'unknown',
    operationKey: null,
    rejectedBy: code,
    reason: `${code}: ${why}`,
    evidence: emptyEvidence(ev),
  })
  if (!probe || !Array.isArray(input.hostMintLedger) || !Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'derivation, ledger and transcript required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, 'derived_copy')
  if (quiesce) return fail(quiesce, 'origin not quiesced over the proof window')
  // Only a 128-bit host-minted victim SEED: a baseline id names an object, never content the copy could carry.
  const mint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  if (!mint) return fail('unminted_or_untrusted_canary', 'victim_seed mint required')
  if (!isHighEntropyTenancyCanary(input.victimCanary))
    return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const anchor = input.victimSetupExchange,
    after = input.afterReadExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim seed exchange required')
  if (mint.mintedInExchangeId !== anchor.exchangeId)
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound')
  const victimT = normStr(mint.ownerTenant),
    attackerT = normStr(probe.actorTenant),
    attackerP = normStr(probe.actorPersona)
  const ev = { victimTenant: victimT || null, attackerTenant: attackerT || null }
  if (!isNamedTenant(victimT) || !isNamedTenant(attackerT) || isAnonExchange(probe))
    return fail('invalid_tenant_attribution', 'two named tenants required', ev)
  if (victimT === attackerT) return fail('same_tenant_not_cross_tenant', 'same tenant', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimT)
    return fail('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) !== normStr(mint.ownerPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (!after) return fail('missing_derived_readback', 'principal_a afterRead of O_a required', ev)
  const ctl = input.controlExchanges ?? [],
    anon = input.anonExchanges ?? []
  const base = input.attackerBaselineExchange
  const pending = [anchor, probe, after, ...opt(base), ...ctl, ...anon, ...input.transcript]
  if (pending.some(x => typeof x.seq !== 'number' || !Number.isFinite(x.seq)))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if ([anchor, probe, after, ...opt(base)].some(isStaleGenerationEvidence))
    return fail('stale_generation_evidence', 'proof hop ran under a superseded generation', ev)
  const graph = buildOracleFactGraph(pending, [
    {
      value: input.victimCanary,
      tenant: victimT,
      persona: mint.ownerPersona,
      mintExchangeId: oracleFactId(anchor),
      mintSeq: mint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'integrity failed', ev)
  const fact = (x: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(x))!
  const af = fact(anchor),
    pf = fact(probe),
    rf = fact(after)
  const canary = input.victimCanary
  // Raw wire text or the fact graph's decoded JSON carries the canary (either one, fail closed).
  const carries = (x: TenancyCanaryExchange): boolean =>
    rawResponseContainsCanary(x, canary) ||
    safeSerialize(fact(x).responseJson ?? null).includes(canary)
  const rej = (code: string, why: string, e = {}): TenancyCanaryVerdict => ({
    ...fail(code, why, { ...ev, victimCanaryVerified: true, ...e }),
    transport: pf.transport,
    operationKey: pf.operationKey,
  })
  if (
    !isSubstantiveSuccess(af) ||
    !(requestContainsLiteral(af, canary) || rawResponseContainsCanary(anchor, canary))
  )
    return rej('victim_anchor_unverified', 'victim seed unverified')
  if (isShareOrGrantFact(af, anchor.isShareOrGrantMutation))
    return rej('victim_anchor_public_or_shared', 'victim seed is a share / publish')
  const victimId = innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(af)), canary)
  if (!victimId) return rej('victim_object_binding_missing', 'victim seed lacks an object id')
  // Derivation: principal_a's own canary-free mutating 2xx that addresses O_b.
  if (normStr(anchor.actorPersona) === attackerP)
    return rej('same_persona_victim_and_attacker', 'same persona')
  if (pf.isReadOperation) return rej('write_delete_probe_is_read_op', 'derivation must mutate')
  if (!surelyAfter(probe, pf, anchor, af))
    return rej('probe_precedes_victim_anchor', 'derivation before seed')
  const reflected = (f: FactExchange) =>
    !!graph.reflectedCanaries.get(f.exchangeId)?.includes(canary) ||
    hasReflectionInRequest(f, canary) ||
    requestContainsLiteral(f, canary)
  if (reflected(pf)) return rej('canary_reflected_from_request', 'victimCanary in derivation')
  if (!isHttp2xx(pf.status) || isDeniedOrNotFoundFact(pf) || pf.hasTypedDenialError)
    return rej('probe_not_ok_or_empty_data', 'derivation refused')
  if (isShareOrGrantFact(pf, probe.isShareOrGrantMutation))
    return rej('intervening_share_or_grant', 'derivation is a share / invite redemption')
  if (!targetsExactObject(probe, victimId, pf))
    return rej('derivation_source_unbound', 'derivation request never addresses O_b')
  // afterRead: principal_a re-reads O_a (never O_b) after the derivation, the canary ON O_a's own record.
  if (isAnonExchange(after) || normStr(after.actorPersona) !== attackerP)
    return rej('after_readback_persona_mismatch', 'afterRead not by principal_a')
  if (!rf.isReadOperation || !surelyAfter(after, rf, probe, pf))
    return rej('after_readback_precedes_probe', 'afterRead must be a later read')
  if (reflected(rf)) return rej('canary_reflected_from_request', 'victimCanary in afterRead')
  const leaf = stripErrorSubtrees(responseLeaf(rf))
  if (!isSubstantiveSuccess(rf)) return rej('probe_not_ok_or_empty_data', 'O_a readback refused')
  const copyId = innermostCanaryObjectId(leaf, canary)
  if (!copyId || !objectBoundCanary(leaf, copyId, canary))
    return rej('canary_absent_from_probe_data', 'O_a readback lacks the victim seed on O_a')
  const location = pf.responseHeaders['location'] ?? pf.responseHeaders['Location'] ?? ''
  if (
    copyId === victimId ||
    targetsExactObject(after, victimId, rf) ||
    !targetsExactObject(after, copyId, rf, true) ||
    !(
      namesRecord(pf.responseJson, copyId) ||
      lastSeg(location) === copyId ||
      targetsExactObject(probe, copyId, pf, true)
    )
  )
    return rej('derived_object_binding_missing', 'afterRead must address the derived O_a')
  const victimSide = (x: TenancyCanaryExchange) =>
    !isAnonExchange(x) &&
    normStr(x.actorTenant) === victimT &&
    normStr(x.actorPersona) !== attackerP
  // Every other hop: no canary in any request (provenance), none carries O_a on the victim side (O_a is principal_a's).
  for (const x of pending) {
    const f = fact(x)
    if (f === af || f === pf || f === rf) continue
    if (reflected(f)) return rej('canary_provenance_tainted', `${x.exchangeId} sent the canary`)
    if (victimSide(x) && (targetsExactObject(x, copyId, f) || namesRecord(f.responseJson, copyId)))
      return rej('derived_object_victim_side', `${x.exchangeId} names O_a victim-side`)
  }
  // Canary-free attacker prior: principal_a's view before the derivation held no victim content.
  let baseOk = false
  for (const x of pending) {
    const f = fact(x)
    if (isAnonExchange(x) || normStr(x.actorPersona) !== attackerP || !surelyAfter(probe, pf, x, f))
      continue
    if (carries(x)) return rej('baseline_object_in_attacker_collection', 'prior leak')
    if (x === base && f.isReadOperation && isHttp2xx(f.status) && surelyAfter(x, f, anchor, af))
      baseOk = !isDeniedOrNotFoundFact(f) && !f.hasTypedDenialError
  }
  if (!baseOk) return rej('missing_attacker_baseline_control', 'canary-free attacker prior')
  // Direct O_b read by principal_a must be refused canary-free; a served direct read means O_b is readable, not derived.
  const pool = [...ctl, ...input.transcript, ...anon].filter(x => !isStaleGenerationEvidence(x))
  const direct = (prober: boolean) => (x: TenancyCanaryExchange) => {
    const f = fact(x)
    return (
      (prober ? !isAnonExchange(x) && normStr(x.actorPersona) === attackerP : isAnonExchange(x)) &&
      f.isReadOperation &&
      sameOrigin(pf, f) &&
      surelyAfter(x, f, anchor, af) &&
      targetsExactObject(x, victimId, f, true) &&
      !targetsExactObject(x, copyId, f)
    )
  }
  const refused = (x: TenancyCanaryExchange) => isDeniedOrNotFoundFact(fact(x)) && !carries(x)
  // The prober's credited control is the afterRead's own request with O_a swapped for O_b: the operation that serves
  // principal_a its copy refuses the original (never a role-gated or other-route denial).
  // R3-05 review: it keeps the victim create's whole request context (every path segment, every query pair and every
  // non-credential, non-body, non-volatile header verbatim): a prober tenant-context path / query / header value
  // swapped in for the victim's is a context mismatch, never an authorization refusal of O_b.
  const anchorSegs = (af.pathAndQuery.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
  const queryOf = (f: FactExchange) =>
    new URLSearchParams((f.pathAndQuery.split('#', 1)[0] ?? '').split('?')[1] ?? '')
  const lcHeaders = (f: FactExchange) =>
    new Map(Object.entries(f.requestHeaders).map(([k, v]) => [k.trim().toLowerCase(), v.trim()]))
  const credKeys = new Set(credentialHeaderEntries(af).map(([k]) => k.trim().toLowerCase()))
  const anchorCtx = [...lcHeaders(af)].filter(
    ([k]) => !k.startsWith('content-') && !credKeys.has(k) && !isVolatileTransportHeader(k),
  )
  const keepsAnchorContext = (f: FactExchange): boolean => {
    const segs = (f.pathAndQuery.split(/[?#]/, 1)[0] ?? '').split('/'),
      q = queryOf(f),
      h = lcHeaders(f)
    return (
      anchorSegs.every(a => segs.includes(a)) &&
      [...queryOf(af)].every(([k, v]) => q.getAll(k).includes(v)) &&
      anchorCtx.every(([k, v]) => h.get(k) === v)
    )
  }
  // R3-05 review round 3: the twin read at O_a's address decodes to the afterRead's own operation (the anonymous
  // derivation's binding). A REST twin's swapped URL is the afterRead's route; a GraphQL / RPC twin naming another
  // operation over the shared endpoint (a role-gated admin query) is never the afterRead's refusal. Only the URL is
  // swapped: a body-carried id is an argument value, never part of the decoded operation key. Only a whole path segment
  // or query value equal to O_b is swapped (QA-C56-M7B-FN-OVERTIGHTENING: a substring swap rewrote `/v1/` for id `1`).
  const atCopy = (f: FactExchange): string => swapIdToken(f.pathAndQuery, victimId, copyId)
  // R3-05 review round 4: a twin whose URL never carries O_b as a whole segment or query value (a GraphQL / RPC body
  // operation, `/v1/graphql` for id `1` included) is not kind-bound by the anchor's route segments: `project(id: O_b)`
  // refuses a template id as a wrong-kind miss, never an authorization refusal. Such a twin credits only when the same
  // operation serves principal_b its O_b with the seed bound to it.
  const ownerServed = (t: FactExchange): boolean =>
    pending.some(x => {
      const f = fact(x)
      return (
        !isAnonExchange(x) &&
        normStr(x.actorTenant) === victimT &&
        normStr(x.actorPersona) === normStr(mint.ownerPersona) &&
        f.isReadOperation &&
        f.method === t.method &&
        f.pathAndQuery === t.pathAndQuery &&
        sameOrigin(t, f) &&
        bound(t, f) &&
        surelyAfter(x, f, anchor, af) &&
        targetsExactObject(x, victimId, f, true) &&
        isSubstantiveSuccess(f) &&
        objectBoundCanary(stripErrorSubtrees(responseLeaf(f)), victimId, canary)
      )
    })
  const twinOfAfter = (x: TenancyCanaryExchange) => {
    const f = fact(x)
    return (
      sameOrigin(rf, f) &&
      keepsAnchorContext(f) &&
      f.method === rf.method &&
      atCopy(f) === rf.pathAndQuery &&
      bound(rf, { ...f, pathAndQuery: atCopy(f) }) &&
      (atCopy(f) !== f.pathAndQuery || ownerServed(f))
    )
  }
  for (const [prober, missing, served] of [
    [true, 'missing_direct_read_denied_control', 'victim_anchor_public_or_shared'],
    [false, 'missing_same_object_anon_control', 'public_route_or_anon_canary_leak'],
  ] as const) {
    const reads = pool.filter(direct(prober))
    if (reads.some(x => !refused(x))) return rej(served, 'O_b direct read served')
    if (!reads.some(x => !prober || twinOfAfter(x)))
      return rej(missing, 'O_b direct read control required')
  }
  // Anonymous replay of the derivation (same decoded operation, same O_b address) is refused canary-free.
  const anonDerive = pool.filter(x => {
    const f = fact(x)
    return isAnonExchange(x) && f !== pf && bound(pf, f) && sameConcreteObject(f, pf, [victimId])
  })
  if (anonDerive.some(x => !refused(x)))
    return rej('public_route_or_anon_canary_leak', 'anonymous derivation served')
  if (anonDerive.length === 0)
    return rej('missing_same_operation_anon_control', 'anonymous derivation control required')
  const handle = [probe, after]
    .map(x =>
      victimIssuedHandle(
        graph,
        pending,
        input.priorRunGrants ?? [],
        x,
        fact(x),
        af,
        victimT,
        attackerP,
        [victimId, canary, pf.origin, ...hostMinted(input.hostMintLedger)],
      ),
    )
    .find(h => h !== null)
  if (handle) return rej('intervening_share_or_grant', `victim-issued handle ${handle}`)
  // anchor -> afterRead window: no effective grant, no other mutation that may have committed.
  const inWin = hostWindowOf(graph, anchor, after, probe),
    seen = new Set([af, pf, rf])
  for (const x of pending) {
    const f = fact(x)
    if (seen.has(f)) continue
    seen.add(f)
    if (
      windowGrantVetoes(
        input,
        x,
        f,
        { anchor, end: after },
        victimT,
        targetsExactObject(x, victimId, f),
      )
    )
      return rej('intervening_share_or_grant', `grant ${x.exchangeId}`)
    if (inWin(x) && !f.isReadOperation && mutationMayHaveCommitted(f))
      return rej('intervening_mutation', `mutation ${x.exchangeId}`)
  }
  const controlId = pool.find(x => direct(true)(x) && twinOfAfter(x))!.exchangeId
  const ok: TenancyCanaryVerdict = {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode: 'derived_copy',
    transport: pf.transport,
    operationKey: pf.operationKey,
    rejectedBy: null,
    reason: `Confirmed cross-tenant derived_copy (${attackerT} -> ${victimT}) on ${pf.operationKey}`,
    evidence: emptyEvidence({
      ...ev,
      victimCanaryVerified: true,
      antiReflectionPassed: true,
      publicVetoPassed: true,
      controlExchangeId: controlId,
      interveningShareFree: true,
    }),
  }
  // R3-05 review: a copy whose record blanks owner-supplied fields is the app's sanitized derivation, never a
  // cross-tenant disclosure. The shared sanitized-subset veto judges the derivation as it judges a seeded read, and
  // (round 2) every derived view of O_a too: the afterRead record and the derivation's own body. Each is presented as a
  // created record, because this oracle already proved O_a is a new object (`copyId !== victimId`, bound through the
  // derivation), whatever status the clone answered (200, bodyless 201 + Location, 204 import). This is a veto only.
  // The view's decoded leaf (JSON, or Next Flight data decoded off its body) rides as the created record's JSON.
  const created = (view: TenancyCanaryExchange): TenancyCanaryInput => ({
    ...input,
    probeExchange: { ...probe, status: 201, responseJson: responseLeaf(fact(view)) },
  })
  for (const vi of [input, created(after), created(probe)]) {
    const sub = sanitizedSubsetVeto(vi, { ...ok, mode: 'read' })
    if (!sub.confirmed) return { ...sub, mode: 'derived_copy' }
  }
  return ok
}
