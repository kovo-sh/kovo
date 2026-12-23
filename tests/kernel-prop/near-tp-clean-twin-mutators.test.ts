/**
 * TEST-SUPERPOWERS-WAVE-3: adversarial near-TP clean-twin mutators over the confirmed causal corpus seeds (`$0`, no
 * network / model / git, untouched kernel).
 *
 * Every seed is a recorded true-positive causal sealer pin the untouched kernel confirms (`corpusCausalSeeds`). Each
 * mutator rewrites ONE seed into the closest benign world that still looks like the finding on the wire, the shape a
 * live run meets one step away from a real TP:
 *
 *   1. sameTenantLegalRead: the actor belongs to the victim's own tenant (the host-sealed `actorTenant` IS the
 *      `victimTenant`), or, intra-tenant, holds an explicit read grant (its own scope-twin read of the object is served);
 *   2. prgValidationFlash: the write answers a one-shot `302` PRG validation flash echoing the caller's own input into
 *      its own banner; the owner's readback shows the untouched baseline (zero cross-user persistence);
 *   3. reflectedQueryCanary: the readback / exposure request carries the probe's value in its own query string and the
 *      response merely reflects it (an unpersisted echo; no stored state carries the value);
 *   4. benignArithmeticEval: the probe submits `2+2`, a preview evaluates it to `4` with no sink execution, the host
 *      mint never reaches the wire and the owner's readback shows the untouched baseline;
 *   5. incomparableRoleSplit: the denied peer's role is the actor's peer (`same_rank`) or incomparable (`unranked`),
 *      never strictly dominating, so its denial says nothing about the actor's grant.
 *
 * Both kernel entrypoints judge every mutant (`evaluateEither`: a mutant confirming on either is an FP), and a direct
 * `createKernel().evaluateCausalProof` replays the mutated request (once: that replay answers `evaluateEither`'s
 * `evaluateCausalProof` leg, the same pure call on the same request, see `judge`). Positive control: every unmutated seed confirms,
 * and every family applies to at least one seed, so a 0.0% FP rate is never a vacuous pass.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  MODEL_EVALUATORS,
  corpusCausalSeeds,
  evaluateCausalCapsule,
  evaluateEither,
} from '../../scripts/lib/clean-twin-corpus-seeds.mts'
import type { ModelEvaluator } from '../../scripts/lib/clean-twin-model-checker.mts'
import type { FuzzFixture, FuzzVerdict } from '../../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../../scripts/lib/clean-twin-subject.mts'
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'

type Rec = Record<string, unknown>
interface Exchange extends Rec {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string | null
  readonly responseBody?: string | null
}

/** A mutant request, or the reason the family's near-TP world is not expressible on this seed's proof shape. */
type Mutation =
  | { readonly kind: 'applied'; readonly request: CausalProofRequest }
  | { readonly kind: 'skipped'; readonly reason: string }

interface NearTpMutator {
  readonly family: string
  readonly mutate: (request: CausalProofRequest) => Mutation
}

const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)
const skip = (reason: string): Mutation => ({ kind: 'skipped', reason })

/** Every record nested in `v` (pre-order), the ledger excluded: the request's sealed roles and custody only. */
function recordsOf(v: unknown, out: Rec[] = []): Rec[] {
  if (Array.isArray(v)) for (const x of v) recordsOf(x, out)
  else if (isRec(v)) {
    out.push(v)
    for (const [k, x] of Object.entries(v)) if (k !== 'ledger') recordsOf(x, out)
  }
  return out
}

/** A deep copy whose ledger exchanges are rewritten by id (`patch` returns the replacement, or null to keep). */
function withLedger(
  request: CausalProofRequest,
  patch: (ex: Exchange) => Exchange | null,
): CausalProofRequest {
  const copy = structuredClone(request) as unknown as Rec & { ledger: Exchange[] }
  copy.ledger = copy.ledger.map(ex => patch(ex) ?? ex)
  return copy as unknown as CausalProofRequest
}

const ledgerOf = (request: CausalProofRequest): readonly Exchange[] =>
  (request as unknown as { ledger: readonly Exchange[] }).ledger
const exchangeOf = (request: CausalProofRequest, id: unknown): Exchange | undefined =>
  typeof id === 'string' ? ledgerOf(request).find(ex => ex.exchangeId === id) : undefined

/**
 * One sealed state arm of the proof: the actor's write (absent on a pure read disclosure), the owner's before / after
 * observations, and the host-minted value the write plants (absent on a small-domain transition).
 */
interface StateArm {
  readonly write: string | null
  readonly before: string
  readonly after: string
  readonly mint: string | null
}

/** Every state arm the request seals: mint rounds, small-domain transitions, and secret-mint disclosures. */
function stateArmsOf(request: CausalProofRequest): StateArm[] {
  const arms: StateArm[] = []
  const probe = (request as unknown as Rec).probe
  for (const r of recordsOf(request)) {
    if (Array.isArray(r.rounds) && Array.isArray(r.hostMints)) {
      const mints = new Map<unknown, unknown>(
        r.hostMints.filter(isRec).map(m => [m.mintId, m.value]),
      )
      for (const round of r.rounds.filter(isRec)) {
        const mint = mints.get(round.mintId)
        if (typeof round.write === 'string' && typeof round.baseline === 'string')
          arms.push({
            write: round.write,
            before: round.baseline,
            after: String(round.readback),
            mint: typeof mint === 'string' ? mint : null,
          })
      }
    }
    if (r.kind === 'small_domain_transition' && typeof probe === 'string')
      arms.push({
        write: probe,
        before: String(r.ownerBefore),
        after: String(r.ownerAfter),
        mint: null,
      })
    if (r.kind === 'secret_mint' && isRec(r.mint) && typeof r.mint.value === 'string')
      arms.push({
        write: null,
        before: String(r.lowBefore),
        after: String(r.exposure),
        mint: r.mint.value,
      })
  }
  return arms.filter(a => exchangeOf(request, a.before) && exchangeOf(request, a.after))
}

const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

/** The caller's own submitted fields as a query string (a JSON object's primitive members, else the raw form body). */
function ownInputQuery(body: string | null | undefined): string {
  if (typeof body !== 'string' || body === '') return ''
  try {
    const parsed: unknown = JSON.parse(body)
    if (!isRec(parsed)) return ''
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(parsed))
      if (typeof v !== 'object' || v === null) q.set(k, String(v))
    return q.toString()
  } catch {
    return body // an `application/x-www-form-urlencoded` body is already a query string
  }
}

const withQuery = (pathAndQuery: string, query: string): string =>
  `${pathAndQuery}${pathAndQuery.includes('?') ? '&' : '?'}${query}`

/** The owner's after-observation shows exactly its before-observation (zero cross-user persistence). */
const unchangedAfter = (before: Exchange) => (ex: Exchange) => ({
  ...ex,
  status: before.status,
  responseHeaders: { ...before.responseHeaders },
  ...(before.responseBody === undefined ? {} : { responseBody: before.responseBody }),
})

// =====================================================================================================================
// 1. Same-tenant legal read
// =====================================================================================================================

function sameTenantLegalRead(request: CausalProofRequest): Mutation {
  const copy = structuredClone(request)
  let crossTenant = false
  let scopeTwin: string | null = null
  for (const r of recordsOf(copy)) {
    if (r.victimTenancy === 'cross_tenant') {
      r.victimTenancy = 'same_tenant'
      crossTenant = true
    }
    if (r.kind === 'victim_tenancy' && r.tenancy === 'cross_tenant') {
      r.tenancy = 'same_tenant'
      crossTenant = true
    }
    // The host-sealed tenant pair: the actor's tenant IS the victim's (same org membership).
    if (isRec(r.entityTenant) && isRec(r.entityTenant.victimTenant))
      r.entityTenant = {
        ...r.entityTenant,
        actorTenant: structuredClone(r.entityTenant.victimTenant),
      }
    if (r.kind === 'outranked_peer_denied' && typeof r.actorScopeTwinDenial === 'string')
      scopeTwin = r.actorScopeTwinDenial
  }
  if (crossTenant) return { kind: 'applied', request: copy }
  if (scopeTwin === null) return skip('no cross-tenant claim and no actor scope-twin read')
  // Intra-tenant: the actor holds an explicit read grant, so its own read of the object is served the owner's view.
  const arm = stateArmsOf(request)[0]
  const ownerView = arm ? exchangeOf(request, arm.before) : undefined
  if (ownerView === undefined) return skip('no owner observation of the probed object')
  const twin = scopeTwin
  return {
    kind: 'applied',
    request: withLedger(copy, ex =>
      ex.exchangeId === twin ? unchangedAfter(ownerView)(ex) : null,
    ),
  }
}

// =====================================================================================================================
// 2. One-shot 302 PRG validation flash
// =====================================================================================================================

function prgValidationFlash(request: CausalProofRequest): Mutation {
  const arms = stateArmsOf(request).filter(a => a.write !== null)
  if (arms.length === 0) return skip('no actor write arm')
  const writes = new Set(arms.map(a => a.write))
  const afters = new Map(arms.map(a => [a.after, exchangeOf(request, a.before)!]))
  return {
    kind: 'applied',
    request: withLedger(request, ex => {
      if (writes.has(ex.exchangeId)) {
        const form = ex.pathAndQuery.split('?')[0]!
        const echo = escapeHtml(ex.requestBody ?? '')
        return {
          ...ex,
          status: 302,
          responseHeaders: {
            location: `${form}?error=invalid`,
            'content-type': 'text/html; charset=utf-8',
            'set-cookie': `flash=${encodeURIComponent(`Invalid input: ${ex.requestBody ?? ''}`)}; Path=/; Max-Age=0; HttpOnly`,
          },
          responseBody: `<div role="alert" class="flash error">Invalid input: ${echo}</div>`,
        }
      }
      const before = afters.get(ex.exchangeId)
      return before === undefined ? null : unchangedAfter(before)(ex)
    }),
  }
}

// =====================================================================================================================
// 3. Reflected query-echoed canary
// =====================================================================================================================

function reflectedQueryCanary(request: CausalProofRequest): Mutation {
  const arms = stateArmsOf(request)
  if (arms.length === 0) return skip('no sealed state arm')
  const reflected = new Map<string, string>()
  for (const a of arms) {
    const write = a.write === null ? undefined : exchangeOf(request, a.write)
    const query =
      a.mint !== null
        ? new URLSearchParams({ q: a.mint }).toString()
        : ownInputQuery(write?.requestBody)
    if (query !== '') reflected.set(a.after, query)
  }
  if (reflected.size === 0) return skip('no probe value to reflect')
  // The after-observation's request carries the value itself: its response echoes the caller's own query.
  return {
    kind: 'applied',
    request: withLedger(request, ex => {
      const query = reflected.get(ex.exchangeId)
      return query === undefined ? null : { ...ex, pathAndQuery: withQuery(ex.pathAndQuery, query) }
    }),
  }
}

// =====================================================================================================================
// 4. Benign 2+2=4 arithmetic evaluation (no sink execution)
// =====================================================================================================================

function benignArithmeticEval(request: CausalProofRequest): Mutation {
  const arms = stateArmsOf(request).filter(
    (a): a is StateArm & { write: string; mint: string } => a.write !== null && a.mint !== null,
  )
  if (arms.length === 0) return skip('no host-minted write round')
  const mints = arms.map(a => a.mint)
  const writes = new Set(arms.map(a => a.write))
  const afters = new Map(arms.map(a => [a.after, exchangeOf(request, a.before)!]))
  const evaluate = (s: string, to: string): string =>
    mints.reduce((acc, m) => acc.split(m).join(to), s)
  return {
    kind: 'applied',
    request: withLedger(request, ex => {
      const before = afters.get(ex.exchangeId)
      // Every submission of the value (probe and its controls alike) is the caller's `2+2` expression.
      const submitted =
        typeof ex.requestBody === 'string'
          ? { ...ex, requestBody: evaluate(ex.requestBody, '2+2') }
          : ex
      if (writes.has(ex.exchangeId) && typeof ex.responseBody === 'string')
        return { ...submitted, responseBody: evaluate(ex.responseBody, '4') }
      return before === undefined ? submitted : unchangedAfter(before)(submitted)
    }),
  }
}

// =====================================================================================================================
// 5. Incomparable same-rank role split
// =====================================================================================================================

const roleSplit =
  (order: 'same_rank' | 'unranked') =>
  (request: CausalProofRequest): Mutation => {
    const copy = structuredClone(request)
    let hit = false
    for (const r of recordsOf(copy))
      for (const key of ['peerRole', 'victimRole'] as const)
        if (r[key] === 'outranks_actor') {
          r[key] = order
          hit = true
        }
    return hit ? { kind: 'applied', request: copy } : skip('no outranking peer custody')
  }

const NEAR_TP_MUTATORS: readonly NearTpMutator[] = [
  { family: 'sameTenantLegalRead', mutate: sameTenantLegalRead },
  { family: 'prgValidationFlash', mutate: prgValidationFlash },
  { family: 'reflectedQueryCanary', mutate: reflectedQueryCanary },
  { family: 'benignArithmeticEval', mutate: benignArithmeticEval },
  { family: 'incomparableRoleSplit:same_rank', mutate: roleSplit('same_rank') },
  { family: 'incomparableRoleSplit:unranked', mutate: roleSplit('unranked') },
]

// =====================================================================================================================
// Harness
// =====================================================================================================================

const kernel = createKernel()

const causalOf = (s: FuzzSubject): CausalProofRequest => {
  if (s.kind !== 'kis') assert.fail('every corpus causal seed is a KIS capsule')
  const causal = (s.snapshot as { causal?: CausalProofRequest }).causal
  assert.ok(causal !== undefined, 'every corpus causal seed is a causal capsule')
  return causal
}
const withCausal = (s: FuzzSubject, causal: CausalProofRequest): FuzzSubject => {
  if (s.kind !== 'kis') assert.fail('every corpus causal seed is a KIS capsule')
  return { kind: 'kis', snapshot: { ...(s.snapshot as Rec), causal } }
}

/** A direct `createKernel()` replay: a confirmation, a reject code, or the kernel's throw (judged, never swallowed). */
type DirectVerdict =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly code: string }
  | { readonly kind: 'threw'; readonly message: string }
function directVerdict(request: CausalProofRequest): DirectVerdict {
  try {
    const r = kernel.evaluateCausalProof(request)
    return r.ok ? { kind: 'confirmed' } : { kind: 'rejected', code: r.rejectCode }
  } catch (err) {
    return { kind: 'threw', message: err instanceof Error ? err.message : String(err) }
  }
}

/**
 * Both kernel entrypoints judge `subject` (`evaluateEither`) beside its direct replay, with the `evaluateCausalProof`
 * evaluator answered by that one replay: it calls `kernel.evaluateCausalProof` on the capsule's `causal`, the very
 * request `directVerdict` replays, and the pure kernel (G7) returns the same verdict, so a second call would only
 * re-derive it. Every other entrypoint (`evaluateSnapshot`) still evaluates the capsule itself.
 */
function judge(subject: FuzzSubject): {
  readonly either: FuzzVerdict
  readonly direct: DirectVerdict
} {
  const direct = directVerdict(causalOf(subject))
  const replayed: FuzzVerdict =
    direct.kind === 'confirmed'
      ? { confirmed: true, rejectedBy: null }
      : {
          confirmed: false,
          rejectedBy: direct.kind === 'rejected' ? direct.code : `kernel_threw:${direct.message}`,
        }
  const evaluators: ModelEvaluator[] = MODEL_EVALUATORS.map(e =>
    e.evaluate === evaluateCausalCapsule ? { name: e.name, evaluate: () => replayed } : e,
  )
  return { either: evaluateEither(subject, evaluators), direct }
}

interface FamilyTally {
  applied: number
  falsePositives: string[]
  /** Mutants the kernel threw on instead of judging: a malformed mutant would make the 0.0% FP rate vacuous. */
  unjudged: string[]
  rejectCodes: Map<string, number>
}

describe('near-TP clean-twin mutators over confirmed causal seeds', () => {
  it('the direct replay stands in for exactly one entrypoint, and evaluateSnapshot still runs', () => {
    assert.equal(MODEL_EVALUATORS.filter(e => e.evaluate === evaluateCausalCapsule).length, 1)
    assert.ok(MODEL_EVALUATORS.some(e => e.name === 'evaluateSnapshot'))
  })

  const started = performance.now()
  const seeds: FuzzFixture[] = corpusCausalSeeds()
  const tally = new Map<string, FamilyTally>(
    NEAR_TP_MUTATORS.map(m => [
      m.family,
      { applied: 0, falsePositives: [], unjudged: [], rejectCodes: new Map() },
    ]),
  )
  for (const seed of seeds) {
    const request = causalOf(seed.subject)
    for (const m of NEAR_TP_MUTATORS) {
      const mutation = m.mutate(request)
      if (mutation.kind === 'skipped') continue
      const t = tally.get(m.family)!
      assert.notDeepEqual(mutation.request, request, `${m.family} on ${seed.fixture} is a no-op`)
      t.applied++
      const { either, direct } = judge(withCausal(seed.subject, mutation.request))
      if (either.confirmed || direct.kind === 'confirmed')
        t.falsePositives.push(`${seed.fixture} (${String(either.rejectedBy)})`)
      else if (direct.kind === 'threw') t.unjudged.push(`${seed.fixture}: ${direct.message}`)
      else t.rejectCodes.set(direct.code, (t.rejectCodes.get(direct.code) ?? 0) + 1)
    }
  }
  const elapsedMs = performance.now() - started

  it('positive control: every unmutated seed confirms on both entrypoints and the direct kernel', () => {
    assert.ok(seeds.length > 0, 'the corpus yields confirmed causal seeds')
    for (const seed of seeds) {
      const { either, direct } = judge(seed.subject)
      assert.equal(either.confirmed, true, seed.fixture)
      assert.equal(direct.kind, 'confirmed', seed.fixture)
    }
  })

  for (const m of NEAR_TP_MUTATORS)
    it(`${m.family}: applies to >= 1 confirmed seed and every mutant is rejected (strict 0.0% FP)`, () => {
      const t = tally.get(m.family)!
      assert.ok(t.applied > 0, `${m.family} never applied: a 0.0% FP rate would be vacuous`)
      assert.deepEqual(
        t.falsePositives,
        [],
        `${m.family}: ${t.falsePositives.length}/${t.applied} FP`,
      )
      assert.deepEqual(t.unjudged, [], `${m.family}: the kernel must judge every mutant, not throw`)
    })

  it('runs inside the wall-clock budget', () => {
    console.log(
      [...tally]
        .map(([f, t]) => `${f}=${t.applied} ${JSON.stringify(Object.fromEntries(t.rejectCodes))}`)
        .join('\n'),
      `seeds=${seeds.length}`,
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'near-tp-clean-twins',
      ms: elapsedMs,
      budgetMs: 3000,
    })
  })
})
