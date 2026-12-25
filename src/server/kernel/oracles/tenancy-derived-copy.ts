/**
 * C56-M7B tenancy_canary `derived_copy` (template / clone / fork / import; pure, fail-closed). principal_a derives
 * its own object O_a from principal_b's private O_b and reads the host-minted 128-bit principal_b seed back off O_a, while
 * principal_a's direct read of O_b and anonymous O_b / derivation replays are denied canary-free (a login-gated
 * template gallery serves O_b to every authenticated reader, so its direct read is never denied).
 */
import {
  hasReflectionInRequest,
  isHttp2xx,
  isSubstantiveSuccess,
  servedWithoutRefusal,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { hasAmbiguousQuerySyntax } from '../support/capability-lattice.ts'
import {
  type DecodedPair,
  decodedKeyReadings,
  decodeUrlencodedPlane,
  readDecodedKey,
} from '../support/decoded-request-plane.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../support/tenancy-types.ts'
import type { SealedHostBindingLedger } from '../support/binding-ledger-types.ts'
import type { TenancyCanaryVerdict } from './tenancy-canary.ts'
import {
  addressesObjectForCredit,
  emptyEvidence,
  isHighEntropyTenancyCanary,
  rawResponseContainsCanary,
  responseCanaryPresence,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { findObjectById } from '../support/tenancy-record-id-keys.ts'
import { bodyNamesId, responseBodyPlane, type BodyNaming } from '../support/response-body-names.ts'
import { type FactCustodyView, sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { namesHandle } from '../support/first-sight.ts'
import { canaryByteView } from '../support/canary-bytes.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../support/typed-outcome.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
  sameConcreteObject,
  servedCustodyMayHold,
} from './tenancy-visibility.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import {
  isDeniedOrNotFoundFact,
  requestContainsLiteral,
} from '../support/tenancy-visibility-helpers.ts'
import { findOwnerSentCapability } from '../support/owner-sent-capability.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
  boundarySideOf,
  hierarchyOf,
  isAncestorTenant,
  proberSealReject,
} from '../support/tenant-boundary-relation.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { innermostCanaryObjectId, objectBoundCanary, responseLeaf } from './tenancy-context-swap.ts'
import { hostMinted } from '../support/tenancy-host-minted.ts'
import { victimIssuedHandle } from './tenancy-handle-veto.ts'
import { citationOf, type KernelCitations } from '../support/kernel-citations.ts'
import { windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { isAttestedRefusal, isRefusedExchange } from '../support/canonical-refusal.ts'
import { hostWindowOf, surelyAfter } from './tenancy-probe-window.ts'
import { sanitizedSubsetVeto } from './tenancy-sanitized-subset.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
  originQuiesceReject,
} from '../support/tenancy-window-soundness.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  asciiDecodings,
  exchangeAuthorities,
  exchangeTouch,
  mentions,
} from '../support/tenancy-wire-primitives.ts'

const DENIED_OR_NOT_FOUND = Object.freeze({ kind: 'denied_or_not_found' as const })
const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
/** A decoded record whose own id is `id` (`hasOwnId`, bounded like the sibling id walkers). */
const namesRecord = (node: unknown, id: string): boolean =>
  findObjectById(stripErrorSubtrees(node), id) !== null
/** {@link namesRecord} as a veto's body naming (`bodyNamesId`'s decoded-JSON reader). */
const recordNaming = (node: unknown, id: string): BodyNaming =>
  namesRecord(node, id) ? 'names' : 'absent'
/**
 * R3-05 P0 bc21b7e9cb9f (veto polarity): a decoded body may name `id` as a scalar leaf, as a whole token of a string leaf
 * (an href or link, a markup attribute or cell, a comma / space joined id list: `/ ? # & = " ' < > , ;` or whitespace
 * delimited) or as an object key (an id-keyed map); a walk past the budget is `unknown`.
 */
const mayNameIdToken = (root: unknown, id: string): BodyNaming => {
  const tok = (t: string): boolean => t === id || t.split(/[/?#&="'<>,;\s]/).includes(id)
  let hit = false
  const walk = walkJsonBounded(
    root,
    leafVisitor(
      v => {
        if (typeof v !== 'boolean' && tok(String(v))) hit = true
      },
      { onEntry: k => (tok(k) ? ((hit = true), 'halt') : 'descend') },
    ),
  )
  return walk.kind !== 'complete' ? 'unknown' : hit ? 'names' : 'absent'
}
// @syntactic-regex: rfc RFC 4648 — a letter outside the base16 alphabet (section 8): a run holding one is no hex run
const hasNonHexLetter = (r: string): boolean => /[g-z]/.test(r)
// @syntactic-regex: lexer `namesHandle` — the letter (then optional zero padding) a compound's trailing id follows
const endsInLetter = (r: string): boolean => /[a-z]0*$/.test(r)
// @syntactic-regex: lexer `carriesNumeral` — a whole decimal digit run
const isDigitRun = (r: string): boolean => /^[0-9]+$/.test(r)
// @syntactic-regex: rfc RFC 4648 — runs of the symbols base16, base64 and base64url share
const alnumRuns = (t: string): readonly string[] => t.match(/[a-z0-9]+/gi) ?? []
// @syntactic-regex: rfc RFC 4648 — base64 alphabet runs (section 4)
const base64Runs = (t: string): readonly string[] => t.match(/[a-z0-9+/]+/gi) ?? []
// @syntactic-regex: rfc RFC 4648 — base64url alphabet runs (section 5)
const base64urlRuns = (t: string): readonly string[] => t.match(/[a-z0-9_-]+/gi) ?? []
/**
 * {@link namesHandle}, or the id closing a digit-led compound (`2col7`, `3tpl07`) or between the letters of a letter-led one
 * (`template7Row`). An all-hex run (`5dbd7`, `a7cf`: a hash, the seed's own tail) and a longer number stay unnamed.
 */
const namesCompound = (hay: string, id: string): boolean =>
  namesHandle(hay, id) ||
  alnumRuns(hay).some(r => {
    const at = r.lastIndexOf(id),
      end = at + id.length
    if (at < 0 || !hasNonHexLetter(r)) return false
    return end === r.length
      ? endsInLetter(r.slice(0, at))
      : isStaticSegment(r.slice(end)) && namesHandle(r.slice(0, end), id)
  })
/** `t` with every percent-of-percent chain read as one layer (`%252F`, `%25252F` -> `%2F`): one linear pass, any depth. */
// @syntactic-regex: rfc RFC 3986 — a percent-encoding whose octet is `%` itself (section 2.4), repeated
const onePercentLayer = (t: string): string => t.replace(/%(?:25)+/g, '%')
/**
 * R3-05 P0 dc0af9fa2411: {@link onePercentLayer} of `t` that leaves the `25` pairs the decimal `id` itself opens with. An
 * encoded literal `%` before id `2542` (`%252542`, a contains filter) is one chain with the id's own digits, at any depth.
 */
const percentLayerBefore = (t: string, id: string): string => {
  let own = 0
  while (id.startsWith('25', own)) own += 2
  // @syntactic-regex: rfc RFC 3986 — the {@link onePercentLayer} chain (section 2.4)
  return t.replace(/%(?:25)+/g, c => (c.length - 1 > own ? `%${c.slice(1, 1 + own)}` : c))
}
/**
 * The texts the base64(url) / hex runs of `t` spell (`VGVtcGxhdGU6Nw==` -> `Template:7`), NULs dropped (UTF-16). A run is
 * alphanumeric, or also takes its alphabet's two symbols (`/nodes/<b64>`, `tpl_<b64>`). Only a run that is the canonical
 * encoding of UTF-8 text decodes, so prose and random tokens spell nothing; an all-digit run is a number, never hex.
 */
const encodedTexts = (t: string): string[] => {
  const runs = [t, ...(asciiDecodings(onePercentLayer(t)) ?? [])].flatMap(d =>
    [alnumRuns, base64Runs, base64urlRuns].flatMap(runsOf => runsOf(d)),
  )
  return [...new Set(runs)]
    .filter(r => !isDigitRun(r))
    .flatMap(r =>
      (['base64url', 'hex'] as const).flatMap(enc => {
        const spelled =
          enc === 'hex' ? r.toLowerCase() : r.replaceAll('+', '-').replaceAll('/', '_')
        const text = Buffer.from(r, enc).toString('utf8')
        return Buffer.from(text).toString(enc) === spelled ? [text.replaceAll('\0', '')] : []
      }),
    )
}
/**
 * R5B-12 (veto polarity): {@link bodyNamesId} where a decimal id on a body the graph never decoded (HTML, JSON past the
 * parse ceiling) is read as a handle ({@link namesCompound}: `/templates/9`, `data-id="9"`, `[1,2,9]`, never `© 2029` or
 * `19px`), `f`'s own host authority blanked (the origin plane names no object). R3-05 P0 e313416282: the handle is read
 * over every view the substring reading had: the shared canary byte view (escapes of any code point, semicolon-less
 * references, NFKC), the same without NULs (UTF-16) and that view of the {@link encodedTexts} (global node ids, an encoded
 * return URL: `gid%3A7`). recall-d6dc43c1ee: a URL percent-encoded any number of times is read through ({@link onePercentLayer}),
 * so it names only the ids it spells, one opening with the octet's own `25` included ({@link percentLayerBefore}); any other nested escape layer names the id (`mentions`, fail closed). Any other id or
 * plane: `bodyNamesId`.
 */
function bodyNamesHandle(
  v: FactCustodyView,
  f: FactExchange,
  id: string,
  jsonNames: (root: unknown, id: string) => BodyNaming,
): BodyNaming {
  const p = responseBodyPlane(v, f)
  if (p.kind !== 'text' || !isDecimalIntKey(id)) return bodyNamesId(v, f, id, jsonNames)
  const bare = p.text.replaceAll('\0', ''),
    texts = [...new Set([p.text, bare, ...encodedTexts(bare)])],
    views = texts.map(t => canaryByteView(onePercentLayer(t))),
    spelled = [...texts, ...texts.map(t => percentLayerBefore(t, id))],
    own = exchangeAuthorities(f)
  return mentions(spelled, id, namesCompound, own, 'no_mention') ||
    mentions(views, id, namesCompound, own)
    ? 'names'
    : 'absent'
}
/** A static path word (`edit`: a letter, then letters, `_` or `-`; the `%`-free pathname is ASCII): never an id. */
const isStaticSegment = (s: string): boolean =>
  s !== '' &&
  [...s.toLowerCase()].every((c, i) => (c >= 'a' && c <= 'z') || (i > 0 && '_-'.includes(c)))
/**
 * R5B-11: the derivation's created-object `Location` (a `201`, or a `302` / `303` PRG clone: {@link exchangeNamesCreatedLocation},
 * one same-origin non-auth-sink target) names `copyId` as its one segment at or past the prefix it shares with the request
 * path, then only static segments (`POST /templates/7/clone` -> `/templates/9/edit`). A parent the request carried
 * (`POST /orgs/9/templates/7/clone` -> `/orgs/9/templates`), a query, a fragment or a percent-escape never binds.
 */
function locationNamesCopy(pf: FactExchange, copyId: string): boolean {
  const loc = exchangeNamesCreatedLocation(pf)
  if (!loc || loc.target.search !== '' || loc.target.hash !== '') return false
  const segs = loc.target.pathname.split('/').filter(Boolean),
    req = loc.request.pathname.split('/').filter(Boolean),
    k = segs.indexOf(copyId)
  let shared = 0
  while (shared < segs.length && segs[shared] === req[shared]) shared += 1
  return (
    k > 0 &&
    k >= shared &&
    segs.lastIndexOf(copyId) === k &&
    !loc.target.pathname.includes('%') &&
    segs.slice(k + 1).every(isStaticSegment)
  )
}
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
/**
 * OB R5: the ids of O_b's enclosing parents the sealed host binding ledger attests, read outward from the victim anchor
 * create (host id `anchorId`) along ONE owner's `containment_edge` chain (the ledger seals container and child as one
 * principal's sends). `[]` (no parent binds, fail closed): no ledger, an anchor host id two facts share, two containers
 * recorded for one child, a chain crossing owners, or a cycle.
 */
function ledgerParents(
  ledger: SealedHostBindingLedger | undefined,
  anchorId: string,
  anchorIdUnique: boolean,
): readonly string[] {
  if (ledger === undefined || !anchorIdUnique) return []
  const edges = ledger.entries.flatMap(({ observation: o }) =>
    o.kind === 'containment_edge' ? [o] : [],
  )
  const ids: string[] = [],
    seen = new Set<string>()
  let owner: string | null = null
  for (let child = anchorId; ;) {
    const out = edges.filter(e => e.child === child)
    if (out.length === 0) return ids
    const e = out[0]!
    if (out.length > 1 || seen.has(child) || (owner !== null && e.owner !== owner)) return []
    seen.add(child)
    owner = e.owner
    if (e.containerId !== '') ids.push(e.containerId)
    child = e.container
  }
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
  // DJ6-S3: the one tenant boundary relation (principal_b = the seed mint's owner at the anchor's declared role).
  // DJ6-G11: a claimed (`peerIsolation`) equal non-elevated same-tenant peer is admitted beside `cross_tenant`; its
  // isolation witness is the mandatory `direct_read_refused` control below (principal_a's own twin read of O_b refused
  // canary-free), and a teammate served the seed refutes it. Holder custody never derives (pmr-d099f6aa2460).
  const relation = assessTenantBoundaryRelation(
    {
      actorPersona: mint.ownerPersona,
      actorTenant: mint.ownerTenant,
      actorRole: anchor.actorRole ?? null,
    },
    probe,
    { sameTenantPeer: input.peerIsolation === true ? 'claimed' : 'not_claimed' },
    input.tenantHierarchy ?? UNATTESTED_TENANT_HIERARCHY,
  )
  if (relation.kind === 'rejected') return fail(relation.code, relation.detail, ev)
  if (relation.kind === 'same_tenant_holder_custody')
    return fail('same_tenant_not_cross_tenant', 'same tenant', ev)
  // DJ-GFT S3: the one round-wide + priorRunGrants prober seal `admitTenancyClaim` runs (c60-558613707e).
  const seal =
    relation.kind === 'cross_tenant'
      ? proberSealReject(input, isAncestorTenant(attackerT, victimT, hierarchyOf(input)))
      : null
  if (seal) return fail(seal.code, seal.detail, ev)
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
  const rej = (
    code: string,
    why: string,
    e = {},
    cite?: KernelCitations,
  ): TenancyCanaryVerdict => ({
    ...fail(code, why, { ...ev, victimCanaryVerified: true, ...e }),
    transport: pf.transport,
    operationKey: pf.operationKey,
    ...(cite ? { citations: cite } : {}),
  })
  if (
    !isSubstantiveSuccess(af) ||
    !(requestContainsLiteral(af, canary) || responseCanaryPresence(anchor, canary) === 'present')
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
  // R5B-11: a `302` / `303` Post-Redirect-Get clone is a derivation too (never a login / SSO sink or cross-origin hop).
  const derives = isHttp2xx(pf.status) || exchangeIsPostRedirectGet(pf)
  if (!derives || isDeniedOrNotFoundFact(pf) || pf.hasTypedDenialError)
    return rej('probe_not_ok_or_empty_data', 'derivation refused')
  if (isShareOrGrantFact(pf, probe.isShareOrGrantMutation))
    return rej('intervening_share_or_grant', 'derivation is a share / invite redemption')
  // OB R5 (enclosing-parent `derived_from`): the derivation addresses O_b itself, or clones a ledger-attested enclosing
  // parent of O_b (`ledgerParents`); a parent the path shape merely suggests never binds.
  const parents = ledgerParents(
    input.bindingLedger,
    anchor.exchangeId,
    new Set(pending.filter(x => x.exchangeId === anchor.exchangeId).map(oracleFactId)).size === 1,
  ).filter(p => p !== victimId)
  // OB R6-1: source credit is strict and lossless (`addressesObjectForCredit`): a duplicate-key plane (at any depth) or
  // a request that provably never carries the id never binds. A ledger parent additionally needs a decoded address
  // slot equal to it: an occurrence that is no slot (a substring of another value) or an undecodable plane never stands
  // in for the sealed hop (`value_collision` stays: every colliding slot names the same parent). Any mention of O_b
  // (the veto scan) still keeps the derivation direct, so an unbound parent never narrows the replay binding below.
  // R3-05 P0 f65e1c945268: veto polarity is monotone. The strict set gates credit only; every parent the legacy mention
  // scan finds (an undecidable, embedded touch included) keeps its direct-read veto and its refused-read control below,
  // so a second, strictly credited parent never drops another mentioned parent's veto.
  const parentSlot = (p: string): boolean => {
    const t = exchangeTouch(pf, p)
    return t.kind !== 'undecidable' || t.gap === 'value_collision'
  }
  const mentionsVictim = targetsExactObject(probe, victimId, pf)
  const viaParents = mentionsVictim ? [] : parents.filter(p => targetsExactObject(probe, p, pf))
  // The anonymous-replay binding reads the strict set: an extra id the probe body merely embeds makes
  // `sameConcreteObject` demand the probe's exact body, so a served replay with another body would escape the veto.
  const creditedParents = viaParents.filter(
    p => addressesObjectForCredit(probe, p, pf) && parentSlot(p),
  )
  const sources = [victimId, ...parents]
  if (
    mentionsVictim ? !addressesObjectForCredit(probe, victimId, pf) : creditedParents.length === 0
  )
    return rej('derivation_source_unbound', 'derivation request never addresses O_b')
  // afterRead: principal_a re-reads O_a (never O_b) after the derivation, the canary ON O_a's own record.
  if (isAnonExchange(after) || normStr(after.actorPersona) !== attackerP)
    return rej('after_readback_persona_mismatch', 'afterRead not by principal_a')
  if (!rf.isReadOperation || !surelyAfter(after, rf, probe, pf))
    return rej('after_readback_precedes_probe', 'afterRead must be a later read')
  if (reflected(rf)) return rej('canary_reflected_from_request', 'victimCanary in afterRead')
  const leaf = stripErrorSubtrees(responseLeaf(rf))
  if (!isSubstantiveSuccess(rf)) return rej('probe_not_ok_or_empty_data', 'O_a readback refused')
  if ([probe, after].some(x => carriesBrokerCutMark(x.responseHeaders ?? null)))
    return rej('probe_not_ok_or_empty_data', 'derived projection truncated')
  const copyId = innermostCanaryObjectId(leaf, canary)
  if (!copyId || !objectBoundCanary(leaf, copyId, canary))
    return rej('canary_absent_from_probe_data', 'O_a readback lacks the victim seed on O_a')
  if (
    copyId === victimId ||
    parents.includes(copyId) ||
    targetsExactObject(after, victimId, rf) ||
    !targetsExactObject(after, copyId, rf, true) ||
    !(
      namesRecord(pf.responseJson, copyId) ||
      locationNamesCopy(pf, copyId) ||
      targetsExactObject(probe, copyId, pf, true)
    )
  )
    return rej('derived_object_binding_missing', 'afterRead must address the derived O_a')
  const victimSide = (x: TenancyCanaryExchange) => {
    const side = boundarySideOf(relation, x)
    return side === 'owner' || side === 'owner_tenant_other'
  }
  // Every other hop: no canary in any request (provenance), none carries O_a on the victim side (O_a is principal_a's).
  // QA c60-d504e1fe8f: a victim-side body the graph never decoded (HTML, oversized JSON) is read raw; a cut, lossy or
  // unsealed one cannot prove O_a absent (fail closed).
  const cv = sealFactCustodyView(graph.exchanges)
  const mayNameCopy = (f: FactExchange): boolean =>
    cv === null || bodyNamesHandle(cv, f, copyId, recordNaming) !== 'absent'
  for (const x of pending) {
    const f = fact(x)
    if (f === af || f === pf || f === rf) continue
    if (reflected(f)) return rej('canary_provenance_tainted', `${x.exchangeId} sent the canary`)
    if (victimSide(x) && (targetsExactObject(x, copyId, f) || mayNameCopy(f)))
      return rej('derived_object_victim_side', `${x.exchangeId} names O_a victim-side`)
  }
  // DJ6-G11: a same-tenant peer derivation of a team-shared O_b is authorized. Any third same-tenant principal served
  // the seed (any 2xx, any route, round or run-wide), or the prober served it on any hop but the derivation, the
  // afterRead or a read addressing exactly O_a (a team gallery read before OR after the clone: 85de7739764d), proves
  // O_b readable inside the tenant (veto polarity: a body the view cannot show whole may carry it).
  // R3-05 P0 bc21b7e9cb9f: object-id granularity, as the peer-isolation shared-resource scan: such a hop serving O_b's
  // id (a canary-free team listing, the prober's own baseline included) proves O_b shown in-tenant as well. A hop
  // addressing O_b that is an attested refusal echoes the id it was asked for and serves nothing.
  const copyRead = (x: TenancyCanaryExchange, f: FactExchange | undefined): boolean =>
    !!f &&
    (f === pf ||
      f === rf ||
      (f.isReadOperation &&
        targetsExactObject(x, copyId, f, true) &&
        !targetsExactObject(x, victimId, f)))
  const priorGraph = buildOracleFactGraph(input.priorRunGrants ?? [])
  const priorCv = sealFactCustodyView(priorGraph.exchanges)
  const servesVictimId = (x: TenancyCanaryExchange, f: FactExchange | undefined, v: typeof cv) =>
    !f ||
    v === null ||
    servedCustodyMayHold(x, victimId) === true ||
    bodyNamesHandle(v, f, victimId, mayNameIdToken) !== 'absent'
  const peerServed =
    (g: typeof graph, v: typeof cv) =>
    (x: TenancyCanaryExchange): boolean => {
      if (relation.kind !== 'same_tenant_peer') return false
      const side = boundarySideOf(relation, x)
      if (side !== 'owner_tenant_other' && side !== 'prober') return false
      if (!isHttp2xx(x.status)) return false
      const f = g.exchangesById.get(oracleFactId(x))
      if (side === 'prober' && copyRead(x, f)) return false
      if (rawResponseContainsCanary(x, canary)) return true
      if (f && targetsExactObject(x, victimId, f) && isAttestedRefusal(f)) return false
      return servesVictimId(x, f, v)
    }
  const served =
    pending.find(peerServed(graph, cv)) ??
    (input.priorRunGrants ?? []).find(peerServed(priorGraph, priorCv))
  if (served)
    return rej(
      'victim_anchor_public_or_shared',
      `${served.exchangeId} served the victim seed in-tenant`,
    )
  // Canary-free attacker prior: principal_a's view before the derivation held no victim content.
  let baseOk = false
  for (const x of pending) {
    const f = fact(x)
    if (isAnonExchange(x) || normStr(x.actorPersona) !== attackerP || !surelyAfter(probe, pf, x, f))
      continue
    if (carries(x)) return rej('baseline_object_in_attacker_collection', 'prior leak')
    if (x === base && f.isReadOperation && isHttp2xx(f.status) && surelyAfter(x, f, anchor, af))
      baseOk = servedWithoutRefusal(f) && !f.hasTypedDenialError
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
  // c60-01c1ec334f: a login / IdP bounce (untyped refusal) refuses only an anonymous arm; principal_a's own read needs an
  // attested refusal (its bounce is a broken session, never O_b's direct-read denial).
  const refused = (x: TenancyCanaryExchange) =>
    (isAnonExchange(x) ? isRefusedExchange(fact(x)) : isAttestedRefusal(fact(x))) && !carries(x)
  // DJ-K1: an anonymous control credits only as the canonical refusal (credential-free, not overridden, no REST 2xx
  // soft denial, canary-free); every anon-labelled read still feeds the served veto above it.
  const anonRefused = (x: TenancyCanaryExchange) =>
    isAnonReplayRefused(anonArmOf(x, fact(x), graph), DENIED_OR_NOT_FOUND, carries(x))
  // The prober's credited control is the afterRead's own request with O_a swapped for O_b: the operation that serves
  // principal_a its copy refuses the original (never a role-gated or other-route denial).
  // R3-05 review: it keeps the victim create's whole request context (every path segment, every query pair and every
  // non-credential, non-body, non-volatile header verbatim): a prober tenant-context path / query / header value
  // swapped in for the victim's is a context mismatch, never an authorization refusal of O_b.
  const pathOf = (f: FactExchange): string => f.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
  const anchorSegs = pathOf(af).split('/').filter(Boolean)
  // Duplicate keys (query keys case-folded, header names case-folded), `;` / leading-`?` / PHP / bracket query
  // ambiguity, and differently-cased anchor query keys never keep the anchor context: servers disagree on which copy
  // they read (or ignore a differently-cased key and fall back to the prober's own workspace), so both anchor and twin
  // queries read through the one DecodedParamPlane under both `+` readings with exact anchor-key spelling.
  const rawQuery = (f: FactExchange): string => {
    const head = f.pathAndQuery.split('#', 1)[0] ?? '',
      q = head.indexOf('?')
    return q < 0 ? '' : head.slice(q + 1)
  }
  const queryPlanes = (f: FactExchange): readonly (readonly DecodedPair[])[] | null => {
    const raw = rawQuery(f)
    if (raw.includes(';') || raw.startsWith('?')) return null
    const out: (readonly DecodedPair[])[] = []
    for (const plus of ['form', 'literal'] as const) {
      const r = decodeUrlencodedPlane(raw, plus)
      if (r.kind !== 'pairs' || hasAmbiguousQuerySyntax(raw, r.pairs)) return null
      out.push(r.pairs)
    }
    return out
  }
  const lcHeaders = (f: FactExchange): ReadonlyMap<string, string> | null => {
    const m = new Map<string, string>()
    for (const [k, v] of Object.entries(f.requestHeaders)) {
      const lk = k.trim().toLowerCase()
      if (m.has(lk)) return null
      m.set(lk, v.trim())
    }
    return m
  }
  // `f` keeps `ref`'s whole query (every decoded pair, exact key spelling) and every non-credential, non-body,
  // non-volatile header of `ref` verbatim.
  const keepsQueryAndHeadersOf = (ref: FactExchange, f: FactExchange): boolean => {
    const credKeys = new Set(credentialHeaderEntries(ref).map(([k]) => k.trim().toLowerCase()))
    const refHeaders = lcHeaders(ref),
      refQuery = queryPlanes(ref),
      q = queryPlanes(f),
      h = lcHeaders(f)
    if (!refHeaders || !refQuery || !q || !h) return false
    return (
      refQuery.every((ap, i) =>
        [...decodedKeyReadings(ap)].every(([k, ar]) => {
          const tr = readDecodedKey(q[i]!, k)
          return (
            ar.kind === 'single' &&
            tr.kind === 'single' &&
            tr.value === ar.value &&
            q[i]!.some(([pk]) => pk === k)
          )
        }),
      ) &&
      [...refHeaders].every(
        ([k, v]) =>
          k.startsWith('content-') ||
          credKeys.has(k) ||
          isVolatileTransportHeader(k) ||
          h.get(k) === v,
      )
    )
  }
  const keepsAnchorContext = (f: FactExchange): boolean =>
    anchorSegs.every(a => pathOf(f).split('/').includes(a)) && keepsQueryAndHeadersOf(af, f)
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
    if (!reads.some(x => (prober ? twinOfAfter(x) : anonRefused(x))))
      return rej(missing, 'O_b direct read control required')
  }
  // Anonymous replay of the derivation (same decoded operation, same O_b address) is refused canary-free. R3-05 review:
  // the replay binds through the ids the probe is bound by: O_b for a direct derivation, only the bound parents for a
  // parent-bound one (an unbound ledger parent a direct probe's body names never narrows the served veto).
  const boundIds = creditedParents.length > 0 ? creditedParents : [victimId]
  const anonDerive = pool.filter(x => {
    const f = fact(x)
    return isAnonExchange(x) && f !== pf && bound(pf, f) && sameConcreteObject(f, pf, boundIds)
  })
  if (anonDerive.some(x => !refused(x)))
    return rej('public_route_or_anon_canary_leak', 'anonymous derivation served')
  // R3-05 review: a replay sent before the victim anchor refuses an O_b that does not exist yet; only a replay surely
  // after the anchor witnesses O_b (every replay still feeds the served veto above).
  const anonDeriveOfOb = anonDerive.filter(
    x => surelyAfter(x, fact(x), anchor, af) && anonRefused(x),
  )
  if (anonDeriveOfOb.length === 0)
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
  if (handle?.issuerExchangeId)
    return {
      ...rej(
        'intervening_share_or_grant',
        `victim-issued handle ${handle.issuerExchangeId}`,
        {},
        citationOf('grant', handle.issuerExchangeId),
      ),
      handleCollision: handle,
    }
  // R3-05 P0 cad31cdcf42c: an owner-SENT value (any request plane of a principal_b hop, round or run-wide, never needing a
  // response to serve it) that the derivation or readback presents is a capability principal_b chose (clone key, invite
  // code). No keyless principal_a derivation control exists, so a server enforcing it by design looks like a cross-tenant
  // derivation: veto (0 FP). Exempt: the bound ids, the derivation sources and principal_b route (path) values. An unsealed
  // principal_b request may have sent any value (fail closed). R3-05 P0 04b780a33b66: client framing headers
  // (`OwnerSentValue`) are never a capability plane.
  const priorG = priorGraph.exchangesById
  const ownerHops = [
    ...pending.filter(victimSide).map(x => [x, fact(x)] as const),
    ...(input.priorRunGrants ?? [])
      .filter(victimSide)
      .map(x => [x, priorG.get(oracleFactId(x))] as const),
  ]
  const owned = findOwnerSentCapability(
    ownerHops,
    [victimId, canary, pf.origin, ...hostMinted(input.hostMintLedger), ...sources],
    [pf, rf],
  )
  if (owned?.kind === 'unsealed')
    return rej('intervening_share_or_grant', `owner request ${owned.exchangeId} unsealed`)
  if (owned?.kind === 'presented')
    return rej(
      'intervening_share_or_grant',
      `victim-issued handle ${owned.exchangeId}`,
      {},
      citationOf('grant', owned.exchangeId),
    )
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
        sources.some(id => targetsExactObject(x, id, f)),
      )
    )
      return rej(
        'intervening_share_or_grant',
        `grant ${x.exchangeId}`,
        {},
        citationOf('grant', x.exchangeId, 'in_window'),
      )
    if (inWin(x) && !f.isReadOperation && mutationMayHaveCommitted(f))
      return rej('intervening_mutation', `mutation ${x.exchangeId}`)
  }
  // QA 799f24772 n8: a denial control past the afterRead witnesses O_b's state at the derivation only when nothing that
  // may have committed lies in its own anchor -> control window (a principal_b revoke / delete / privatize of O_b after
  // the derived read refuses every later direct read). The prober twin, an anonymous direct read and an anonymous
  // derivation replay must each be credited inside such a mutation-free window; any other ordering fails closed.
  const quietThrough = (c: TenancyCanaryExchange): boolean => {
    const cf = fact(c),
      inCtl = hostWindowOf(graph, anchor, c, probe)
    return !pending.some(x => {
      const f = fact(x)
      if (f === af || f === pf || f === rf || f === cf) return false
      return !f.isReadOperation && mutationMayHaveCommitted(f) && inCtl(x)
    })
  }
  const control = pool.find(x => direct(true)(x) && twinOfAfter(x) && quietThrough(x))
  if (
    !control ||
    !pool.some(x => direct(false)(x) && anonRefused(x) && quietThrough(x)) ||
    !anonDeriveOfOb.some(quietThrough)
  )
    return rej('intervening_mutation', 'O_b denial control lies past an O_b state change')
  // OB R5: a derivation bound only through enclosing parent P_b also needs principal_a's own direct read of P_b refused
  // canary-free inside a mutation-free window (a served one means P_b is readable / shared, the clone authorized).
  // c60-e882e018db: the parent control is bound to P_b's own address, read off a hop that addresses P_b: the derivation's
  // or principal_b's anchor create's path cut right after P_b's one whole segment, on that hop's origin, keeping its
  // query and tenant-context headers. A refused read of another route naming P_b (a role-gated `?folder=P_b` audit, an
  // unknown `/P_b/settings` sub-route) never witnesses P_b unreadable; P_b absent or repeated in a path never binds.
  const parentTwin =
    (p: string) =>
    (x: TenancyCanaryExchange): boolean => {
      const f = fact(x)
      return [pf, af].some(ref => {
        const segs = pathOf(ref).split('/'),
          i = segs.indexOf(p)
        return (
          i > 0 &&
          segs.lastIndexOf(p) === i &&
          pathOf(f) === segs.slice(0, i + 1).join('/') &&
          sameOrigin(ref, f) &&
          keepsQueryAndHeadersOf(ref, f)
        )
      })
    }
  for (const p of viaParents) {
    const reads = pool.filter(x => {
      const f = fact(x)
      return (
        !isAnonExchange(x) &&
        normStr(x.actorPersona) === attackerP &&
        f.isReadOperation &&
        sameOrigin(pf, f) &&
        surelyAfter(x, f, anchor, af) &&
        targetsExactObject(x, p, f, true) &&
        !targetsExactObject(x, victimId, f) &&
        !targetsExactObject(x, copyId, f)
      )
    })
    if (reads.some(x => !refused(x)))
      return rej('victim_anchor_public_or_shared', `enclosing parent ${p} direct read served`)
    const twin = parentTwin(p)
    if (!reads.some(x => twin(x) && quietThrough(x)))
      return rej(
        'missing_direct_read_denied_control',
        `enclosing parent ${p} read control required`,
      )
  }
  const controlId = control.exchangeId
  const ok: TenancyCanaryVerdict = {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode: 'derived_copy',
    transport: pf.transport,
    operationKey: pf.operationKey,
    rejectedBy: null,
    reason:
      relation.kind === 'same_tenant_peer'
        ? `Confirmed peer derived_copy (${attackerP} -> ${normStr(mint.ownerPersona)} in ${victimT}) on ${pf.operationKey}`
        : `Confirmed cross-tenant derived_copy (${attackerT} -> ${victimT}) on ${pf.operationKey}`,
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
