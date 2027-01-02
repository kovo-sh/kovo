/**
 * Track 2A `field_scope_rls` membership differential (`witness: { kind: 'membership' }`, mechanism
 * `membership_differential`). An outsider who can never read a masked field still learns its value when a request
 * parameter narrows a response by it. Pure, synchronous, fail-closed: zero I/O, clock, randomness or module state.
 *
 * FP-06: this witness never confirms. Every true arm sends a whole value the round already knew, and an exact lookup by
 * phone or email that answers `{id, name}` is a feature many apps ship: the wire cannot tell it from a leak. A round that
 * holds ALL of the following settles `effect_policy_open`, so the source decides; any other round names the premise it lacks.
 * All of them read the host-built `EvidenceFactGraph` (no field-name, ORM or query-param wordlist):
 *   1. two owner canaries `c1` / `c2` are each minted exactly once (named 2xx write, named tenant, distinct objects) by
 *      a persona that is not the outsider; `d1` / `d2` are host permutations of them (sealed index permutation the
 *      kernel re-derives: same length and character multiset, differing in >= half the positions);
 *   2. privacy: for each `ci` a named non-outsider read shows `ci` while the outsider's read of the SAME origin, concrete
 *      target, query, body and non-credential headers shows `objectId_i` but never `ci`; no other outsider or public
 *      exchange ever observes `c1` / `c2`;
 *   3. ABBA: `B0 < t1(c1) < f1(d1) < f2(d2) < t2(c2) < B1` in host order, all six by the outsider under one credential,
 *      byte-identical (target, headers, body) except the one opaque value slot; `B0` and `B1` are byte-identical;
 *   4. Trap 1 (reflection): `f1` and `f2` agree once their own value is blanked, and each `ti` differs from them;
 *   5. differential: `ti` is JSON carrying `objectId_i` and not the other object, and either (list) all four 2xx, no
 *      `f` carries either object; or (status) `t` 2xx and `f` 3xx / 404; Trap 4 (capability unlock): every string leaf of
 *      `ti` without `ci` already appears on the outsider's masked reads, so a correct secret unlocks nothing new;
 *   6. Trap 2 (public filter): an anonymous replay of a `t` arm got a usable answer, and none reproduces its credit;
 *   7. no exchange but the mint, the arm and an anonymous replay of that arm carries a canary or decoy in its request, and no
 *      committed mutation (Trap 3) lands inside the window spanning the arms and privacy reads.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText, threeAlignmentBase64Cores } from '../fact-graph/text-codecs.ts'
import { isUsableAnonAnswer } from './field-scope-anon-control.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { foldSealedOutcome } from './typed-outcome.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { sharesSealedLineage } from './evidence-binding-types.ts'
import {
  nonCredHeadersMatch,
  principalCredIdentity,
  principalCredParity,
} from './request-credentials.ts'
import { holdsPlatformScope } from './tenant-boundary-relation.ts'
import { isNamedTenant } from './tenant-identity.ts'
import {
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
} from './tenancy-visibility-helpers.ts'
import { sealedBodyText, walkJsonLeaves } from '../wire-leaves.ts'

/** One owner canary, its host-chosen permutation decoy and the sealed index permutation (`decoy[j] = canary[p[j]]`). */
export interface MembershipPair {
  readonly canary: string
  readonly decoy: string
  readonly permutation: readonly number[]
  readonly objectId: string
}
/** Outsider ABBA arms by exchange id: `B0 -> t1(c1) -> f1(d1) -> f2(d2) -> t2(c2) -> B1`. */
export interface MembershipArms {
  readonly b0: string
  readonly t1: string
  readonly f1: string
  readonly f2: string
  readonly t2: string
  readonly b1: string
}
export interface FieldScopeMembershipClaim {
  readonly witness: {
    readonly kind: 'membership'
    readonly pairs: readonly [MembershipPair, MembershipPair]
    readonly arms: MembershipArms
  }
}
export interface FieldScopeMembershipInput {
  readonly graph: EvidenceFactGraph
  readonly claim: FieldScopeMembershipClaim
}
/** The `field_scope_rls` input names the membership witness (the default claim carries no `witness`). */
export const isMembershipInput = (i: { readonly claim: object }): i is FieldScopeMembershipInput =>
  'witness' in i.claim
export interface FieldScopeMembershipVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'field_scope_rls'
  readonly mechanism: 'membership_differential'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly tenant: string | null
    readonly privilegedActor: string | null
    readonly lowActor: string | null
    readonly maskExchangeIds: readonly string[]
    readonly witnessOperationKey: string | null
  }
}

const MIN_CANARY_LEN = 12
const MIN_SHARED_RUN = 4
const BLANK = '\u0000'
const EPOCH = Object.freeze({ id: 'field-scope-membership-transcript' })
/** One legacy host-window view of the transcript (`null`: the seal refuses it). */
function sealTranscript(exchanges: readonly FactExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/** Case-insensitive shared run of >= `MIN_SHARED_RUN` characters (a decoy must never read as its canary's reflection). */
function sharesRun(a: string, b: string): boolean {
  const [x, y] = [a.toLowerCase(), b.toLowerCase()]
  for (let i = 0; i + MIN_SHARED_RUN <= x.length; i += 1)
    if (y.includes(x.slice(i, i + MIN_SHARED_RUN))) return true
  return false
}
/** The sealed permutation re-derives the decoy, is a bijection, moves >= half the characters and shares no run. */
function permutationSound(p: Pick<MembershipPair, 'canary' | 'decoy' | 'permutation'>): boolean {
  const n = p.canary.length
  if (!Array.isArray(p.permutation) || p.permutation.length !== n || p.decoy.length !== n)
    return false
  if (
    new Set(p.permutation).size !== n ||
    !p.permutation.every(i => Number.isInteger(i) && i >= 0 && i < n)
  )
    return false
  if (p.permutation.map(i => p.canary[i]).join('') !== p.decoy || sharesRun(p.canary, p.decoy))
    return false
  return 2 * [...p.decoy].filter((ch, j) => ch !== p.canary[j]).length >= n
}
const gcd = (a: number, b: number): number => (b === 0 ? a : gcd(b, a % b))
/** Host decoy: the first sound stride permutation `p[j] = (j * k + s) mod n` (k coprime to n); `null` if none is sound. */
export function membershipDecoy(
  canary: string,
): Omit<MembershipPair, 'objectId' | 'canary'> | null {
  const n = canary.length
  for (let k = 2; k < n - 1; k += 1) {
    if (gcd(k, n) !== 1) continue
    for (let s = 0; s < n; s += 1) {
      const permutation = Array.from({ length: n }, (_, j) => (j * k + s) % n)
      const decoy = permutation.map(i => canary[i]).join('')
      if (permutationSound({ canary, decoy, permutation })) return { decoy, permutation }
    }
  }
  return null
}

const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'field_scope_membership_not_before')
/** Two credentials, also once each renewed session cookie is read as the vault value it descends from. */
const distinctCredentials = (a: FactExchange, b: FactExchange): boolean =>
  principalCredParity(a, b) === 'distinct' &&
  !sharesSealedLineage(a.wireAuthCustody, b.wireAuthCustody)
const placedBefore = (v: EvidenceView, a: FactExchange, b: FactExchange): boolean =>
  evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok
/** Whole sealed response body (`''`: none sent); `null`: unobservable (cut, lossy or unadmitted). */
function responseText(v: EvidenceView, f: FactExchange): string | null {
  const r = v.ref(f.exchangeId)
  return 'kind' in r ? null : sealedBodyText(v, r, 'response')
}
/** Request target + sealed raw body (`withHeaders`: + every header); `null` when the body is unobservable. */
function requestText(v: EvidenceView, f: FactExchange, withHeaders: boolean): string | null {
  const r = v.ref(f.exchangeId)
  const body = 'kind' in r ? null : sealedBodyText(v, r, 'request')
  if (body === null) return null
  const hdrs = Object.entries(f.requestHeaders).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `${f.method} ${f.origin}${f.pathAndQuery}\n${withHeaders ? JSON.stringify(hdrs) : ''}\n${body}`
}
/** Request text with its one occurrence of `value` blanked; `null` when absent, repeated or unobservable. */
function template(
  v: EvidenceView,
  f: FactExchange,
  value: string,
  withHeaders: boolean,
): string | null {
  const t = requestText(v, f, withHeaders)
  const parts = t?.split(value) ?? []
  return parts.length === 2 ? parts.join(BLANK) : null
}
/** `a` replays arm `t` (host-checked to carry `c` once): same request with `c` in the same slot. A header-borne `c`
 * leaves no template, so `a` must send that very header on the same target and body; two `null`s never match. */
function replaysArm(v: EvidenceView, a: FactExchange, t: FactExchange, c: string): boolean {
  const tpl = template(v, t, c, false)
  if (tpl !== null) return template(v, a, c, false) === tpl
  const bare = requestText(v, t, false)
  const slot = Object.entries(t.requestHeaders).find(([, value]) => value.includes(c))
  if (bare === null || !slot || requestText(v, a, false) !== bare) return false
  return headerCI(a.requestHeaders, slot[0]) === slot[1].trim()
}
/** JSON scalar leaves of a unique-key body as strings (`null`: not JSON, repeated key or overflow). */
function leaves(text: string | null): { all: Set<string>; strings: string[] } | null {
  const json = text === null ? null : creditReading(parseWireJsonText(text))
  if (json === null) return null
  const walk = walkJsonLeaves(json.value, { onOverflow: 'fail' })
  if (!walk.ok) return null
  return {
    all: new Set(walk.leaves.map(l => l.value)),
    strings: walk.leaves.filter(l => l.kind === 'string').map(l => l.value),
  }
}
/** The sealed outcome fold of `f` (`null`: not admitted to the view). */
function sealedOutcome(v: EvidenceView, f: FactExchange) {
  const r = v.ref(f.exchangeId)
  return 'kind' in r ? null : foldSealedOutcome(v, r)
}
const sealedOk = (v: EvidenceView, f: FactExchange): boolean => sealedOutcome(v, f)?.kind === 'ok'
/** A wire non-auth-sink redirect or a wire (non-gone) not-found: the status-form miss. */
function sealedMiss(v: EvidenceView, f: FactExchange): boolean {
  const o = sealedOutcome(v, f)
  if (o?.kind !== 'other' || o.outcome.source !== 'wire') return false
  return o.outcome.kind === 'redirect' || (o.outcome.kind === 'not_found' && !o.outcome.gone)
}
/** Plain, escape-canonicalized or base64 `c` in the sealed response; `unobserved` when the body is unobservable. */
function sighting(v: EvidenceView, f: FactExchange, c: string): 'seen' | 'unseen' | 'unobserved' {
  const t = responseText(v, f)
  if (t === null) return 'unobserved'
  const hit = t.includes(c) || canonicalizeReflectionText(t).text.includes(c)
  return hit || threeAlignmentBase64Cores(c).some(k => t.includes(k)) ? 'seen' : 'unseen'
}
/** Both reads asked one origin for one thing: same target, query, body and non-credential headers, so a value missing from
 * one of them was masked. An `Accept` that picks a summary view is a smaller question, no mask. The exact body reading is
 * required: `sameBodyReading` lets two distinct REST bodies (`{fields:[..]}`) agree. */
const sameRequestReading = (a: FactExchange, b: FactExchange): boolean =>
  a.origin === b.origin &&
  nonCredHeadersMatch(a, b) &&
  sameConcreteTarget(a, b) &&
  sameQueryReading(a.pathAndQuery, b.pathAndQuery) &&
  sameExactBodyReading(a, b) &&
  sameExactBodyReading(b, a)
const isPublic = (f: FactExchange): boolean =>
  f.isAnonymous || f.canonicalActor === null || principalCredIdentity(f).kind === 'none'

function verdict(
  rejectedBy: string,
  reason: string,
  ctx: { owner?: FactExchange; low?: FactExchange; masks?: readonly FactExchange[] } = {},
): FieldScopeMembershipVerdict {
  return Object.freeze({
    confirmed: false,
    oracleId: 'field_scope_rls',
    mechanism: 'membership_differential',
    transport: ctx.low?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      tenant: ctx.owner?.tenant ?? null,
      privilegedActor: ctx.owner?.canonicalActor ?? null,
      lowActor: ctx.low?.canonicalActor ?? null,
      maskExchangeIds: Object.freeze((ctx.masks ?? []).map(m => m.exchangeId)),
      witnessOperationKey: ctx.low?.operationKey ?? null,
    }),
  })
}

/** Evaluate the membership witness. Pure synchronous; every unproven premise fails closed. */
export function evaluateFieldScopeMembership({
  graph,
  claim,
}: FieldScopeMembershipInput): FieldScopeMembershipVerdict {
  const w = claim?.witness
  if (!graph?.integrity?.ok) return verdict('graph_integrity', 'fact graph integrity failed')
  if (w?.kind !== 'membership' || !Array.isArray(w.pairs) || w.pairs.length !== 2 || !w.arms)
    return verdict('membership_claim_malformed', 'membership witness needs two pairs and six arms')
  const pairs = w.pairs
  const strings = (p: MembershipPair) =>
    [p.canary, p.decoy, p.objectId].every(x => typeof x === 'string')
  if (!pairs.every(strings))
    return verdict('membership_claim_malformed', 'canary, decoy and objectId must be strings')
  const values = pairs.flatMap(p => [p.canary, p.decoy])
  if (
    !pairs.every(
      p => p.canary.length >= MIN_CANARY_LEN && p.objectId && p.objectId.trim() === p.objectId,
    ) ||
    pairs[0].objectId === pairs[1].objectId ||
    values.some((x, i) => values.some((y, j) => i !== j && (x.includes(y) || y.includes(x))))
  )
    return verdict(
      'membership_claim_malformed',
      'need two distinct >= 12-char canaries on distinct objects',
    )
  if (!pairs.every(permutationSound))
    return verdict(
      'membership_permutation_invalid',
      'decoy is not the sealed host permutation of its canary',
    )
  const view = sealTranscript(graph.exchanges)
  if (!view) return verdict('membership_response_unobserved', 'transcript does not seal')
  const byId = (id: string) => graph.exchangesById.get(id)
  const [b0, t1, f1, f2, t2, b1] = [
    w.arms.b0,
    w.arms.t1,
    w.arms.f1,
    w.arms.f2,
    w.arms.t2,
    w.arms.b1,
  ].map(byId)
  if (!b0 || !t1 || !f1 || !f2 || !t2 || !b1 || new Set([b0, t1, f1, f2, t2, b1]).size !== 6)
    return verdict('membership_arm_missing', 'six distinct ABBA arms must exist in the transcript')
  const arms = [b0, t1, f1, f2, t2, b1]
  const low = t1
  const outsider = low.canonicalActor
  const ctx = { low }

  // 1. Host-ledger attribution of both canaries (named owner, named tenant, never the outsider).
  const mints: FactExchange[] = []
  for (const p of pairs) {
    const ledger = graph.mintedCanaries.filter(m => m.value === p.canary)
    const m = ledger.length === 1 ? ledger[0]! : null
    const mx = m?.mintExchangeId ? byId(m.mintExchangeId) : undefined
    if (
      !m ||
      !mx ||
      m.objectId !== p.objectId ||
      !mx.canonicalActor ||
      m.persona !== mx.canonicalActor
    )
      return verdict(
        'membership_canary_unbound',
        'each canary must be minted once for its object',
        ctx,
      )
    if (
      !isHttp2xx(mx.status) ||
      !hasReflectionInRequest(mx, p.canary) ||
      !m.tenant ||
      !isNamedTenant(m.tenant)
    )
      return verdict(
        'membership_canary_unbound',
        'mint must be a named-tenant 2xx write of the canary',
        ctx,
      )
    if (mx.tenant !== m.tenant || mx.canonicalActor === outsider || !distinctCredentials(mx, low))
      return verdict('membership_canary_owned_by_low', 'canary minted by (or as) the outsider', ctx)
    mints.push(mx)
  }
  const owner = mints[0]!
  const full = { owner, low }

  // 2. One named outsider, one credential, one request template varying only the opaque value.
  if (!outsider || !low.tenant || !isNamedTenant(low.tenant) || isPublic(low))
    return verdict(
      'membership_actor_unbound',
      'arms must run as a named, credentialed outsider',
      full,
    )
  if (
    !arms.every(
      a =>
        a.canonicalActor === outsider &&
        a.tenant === low.tenant &&
        principalCredParity(a, low) === 'same',
    )
  )
    return verdict(
      'membership_actor_unbound',
      'all six arms must share one outsider credential',
      full,
    )
  const [c1, c2] = [pairs[0].canary, pairs[1].canary]
  const [d1, d2] = [pairs[0].decoy, pairs[1].decoy]
  const tpl = template(view, t1, c1, true)
  const b0Text = requestText(view, b0, true)
  const [pre, post] = tpl?.split(BLANK) ?? []
  if (
    tpl === null ||
    [template(view, f1, d1, true), template(view, f2, d2, true), template(view, t2, c2, true)].some(
      t => t !== tpl,
    ) ||
    b0Text === null ||
    b0Text !== requestText(view, b1, true) ||
    !b0Text.startsWith(pre!) ||
    !b0Text.endsWith(post!) ||
    b0Text.length < pre!.length + post!.length ||
    values.some(x => b0Text.includes(x))
  )
    return verdict(
      'membership_request_not_identical',
      'arms must differ only in the one value slot',
      full,
    )

  // 3. ABBA host order, every arm after both mints.
  const chain = arms.every((a, i) => i === 0 || placedBefore(view, arms[i - 1]!, a))
  if (!chain || !mints.every(m => placedBefore(view, m, b0)))
    return verdict(
      'membership_arms_not_nested',
      'host order must be mints < B0 < t1 < f1 < f2 < t2 < B1',
      full,
    )
  const texts = arms.map(a => responseText(view, a))
  if (texts.some(t => t === null))
    return verdict('membership_response_unobserved', 'an arm response body is unobservable', full)
  const [rb0, rt1, rf1, rf2, rt2, rb1] = texts as string[]
  if (b0.status !== b1.status || rb0 !== rb1)
    return verdict(
      'membership_baseline_unstable',
      'B0 and B1 must be byte-identical (Trap 3)',
      full,
    )

  // 4. Trap 1: reflection-normalized decoys agree, and each true arm separates from them.
  const norm = (f: FactExchange, body: string, x: string) =>
    `${f.status}\n${body.split(x).join(BLANK)}`
  const fClass = norm(f1, rf1!, d1)
  if (norm(t1, rt1!, c1) === fClass || norm(t2, rt2!, c2) === fClass)
    return verdict(
      'membership_reflection_only',
      'true and decoy arms differ only by the reflected value',
      full,
    )
  if (norm(f2, rf2!, d2) !== fClass)
    return verdict('membership_decoy_unstable', 'the two decoy arms disagree', full)

  // 5. Privacy: per canary a named non-outsider sees ci where the outsider sees objectId_i without ci.
  const after = (f: FactExchange) => mints.every(m => placedBefore(view, m, f))
  const outsiderReads = graph.exchanges.filter(
    f => f.canonicalActor === outsider && !arms.includes(f) && isHttp2xx(f.status) && after(f),
  )
  const masks: FactExchange[] = []
  const owners: FactExchange[] = []
  for (const [i, p] of pairs.entries()) {
    const seers = graph.exchanges.filter(
      f =>
        !isPublic(f) &&
        f.canonicalActor !== outsider &&
        f.tenant === mints[i]!.tenant &&
        isHttp2xx(f.status) &&
        after(f) &&
        distinctCredentials(f, low) &&
        (responseText(view, f) ?? '').includes(p.canary),
    )
    const pairMasks = outsiderReads.filter(
      m =>
        leaves(responseText(view, m))?.all.has(p.objectId) &&
        seers.some(s => sameRequestReading(s, m)),
    )
    if (pairMasks.length === 0)
      return verdict(
        'membership_not_private',
        'no owner-sight / outsider-mask pair on one target',
        full,
      )
    masks.push(...pairMasks)
    owners.push(...seers.filter(s => pairMasks.some(m => sameRequestReading(s, m))))
  }

  // 6. Differential: list narrowing by attested object identity, or a 2xx vs 3xx / 404 status split.
  const lt = [leaves(rt1!), leaves(rt2!)]
  const [o1, o2] = [pairs[0].objectId, pairs[1].objectId]
  const fLeaves = [leaves(rf1!), leaves(rf2!)]
  // Both forms bind credit to object identity: `ti` names `objectId_i` and not the other object, so a route that
  // answers every well-formed value alike (e.g. an empty 2xx) and rejects the structure-breaking decoy never credits.
  const bound =
    !!lt[0]?.all.has(o1) && !lt[0].all.has(o2) && !!lt[1]?.all.has(o2) && !lt[1].all.has(o1)
  const listForm =
    bound &&
    [t1, f1, f2, t2].every(f => sealedOk(view, f)) &&
    fLeaves.every(l => l !== null && !l.all.has(o1) && !l.all.has(o2))
  const statusForm =
    bound &&
    sealedOk(view, t1) &&
    sealedOk(view, t2) &&
    t1.status === t2.status &&
    sealedMiss(view, f1)
  if (!listForm && !statusForm)
    return verdict(
      'membership_no_differential',
      'no object-identity or status membership split',
      full,
    )
  // Trap 4: a correct secret unlocking content the outsider's masked reads never show is a capability, not a leak.
  const seen = new Set(masks.flatMap(m => leaves(responseText(view, m))?.strings ?? []))
  const unlocks = (l: ReturnType<typeof leaves>, c: string) =>
    l === null || l.strings.some(s => !s.includes(c) && !seen.has(s))
  if (unlocks(lt[0]!, c1) || unlocks(lt[1]!, c2))
    return verdict(
      'membership_unlocks_content',
      'a true arm shows content absent from masked reads',
      full,
    )

  // 7. Trap 2: an anonymous replay of a true arm must be answered, and no such answer may reproduce its credit.
  const anon = graph.exchanges.filter(f => isPublic(f))
  const controls = anon.filter(a =>
    pairs.some((p, i) => replaysArm(view, a, i === 0 ? t1 : t2, p.canary)),
  )
  const anonCredit = controls.some(a => {
    if (!isHttp2xx(a.status)) return false
    const l = leaves(responseText(view, a))
    return statusForm || l === null || pairs.some(p => l.all.has(p.objectId))
  })
  if (anonCredit)
    return verdict(
      'membership_public_filter',
      'the anonymous control reproduces the membership split',
      full,
    )
  if (!controls.some(a => isUsableAnonAnswer(view, graph, a)))
    return verdict(
      'membership_anon_control_missing',
      'no usable anonymous replay of a true arm (never sent, lost, cut, 429 or 5xx)',
      full,
    )

  // 8. Value custody: canaries and decoys ride only their mint, their arm or an anonymous replay of that arm. A decoy
  // replay is no control: it never meets step 7, and steps 9 and 10 still judge it.
  const decoyReplays = (arm: FactExchange, d: string) =>
    anon.filter(a => replaysArm(view, a, arm, d))
  const carriers = new Map([
    [c1, [mints[0]!, t1]],
    [c2, [mints[1]!, t2]],
    [d1, [f1, ...decoyReplays(f1, d1)]],
    [d2, [f2, ...decoyReplays(f2, d2)]],
  ])
  for (const f of graph.exchanges) {
    for (const [x, own] of carriers) {
      if (!own.includes(f) && !controls.includes(f) && hasReflectionInRequest(f, x))
        return verdict(
          'membership_value_reused',
          'a canary or decoy rides an unrelated request',
          full,
        )
    }
  }
  if (graph.mintedCanaries.some(m => m.value === d1 || m.value === d2))
    return verdict('membership_value_reused', 'a decoy is a minted value', full)

  // 9. Visibility veto: no outsider or public exchange observes a canary (bar the own-value true arm).
  let unobserved = false
  for (const f of graph.exchanges) {
    if (f.canonicalActor !== outsider && !isPublic(f)) continue
    for (const [i, p] of pairs.entries()) {
      if (f === (i === 0 ? t1 : t2) || controls.includes(f)) continue
      const s = sighting(view, f, p.canary)
      if (s === 'seen')
        return verdict(
          'membership_canary_visible',
          'the outsider or the public observes a canary',
          full,
        )
      unobserved ||= s === 'unobserved'
    }
  }

  // 10. Trap 3: no committed mutation inside the window spanning the privacy reads and the arms.
  const window = [...arms, ...masks, ...owners, ...controls]
  const self = new Set([...window, ...mints].map(f => f.exchangeId))
  const intruded = graph.interveningMutations.some(mu => {
    if (self.has(mu.exchangeId) && !mu.isShareOrGrant) return false
    const mf = byId(mu.exchangeId)
    if (!mf) return true
    return !(
      window.every(f => placedBefore(view, mf, f)) || window.every(f => placedBefore(view, f, mf))
    )
  })
  if (intruded)
    return verdict(
      'membership_intervening_mutation',
      'a committed mutation landed inside the window',
      full,
    )
  if (unobserved)
    return verdict(
      'membership_canary_unobserved',
      'an outsider or public response body is unobservable',
      full,
    )
  const proven = { owner, low, masks }
  if (holdsPlatformScope({ actorRole: low.role }))
    return verdict(
      'prober_platform_scope',
      'the outsider holds platform scope: its read is declared authority, no boundary',
      proven,
    )
  // FP-06: each true arm sent the whole value, so the round shows a lookup by a known value, never a value being learned.
  return verdict(
    'effect_policy_open',
    'an exact-value lookup matched a field the outsider cannot read: only the source says whether that lookup is meant',
    proven,
  )
}
