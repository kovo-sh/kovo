/**
 * Pack suite: Local-lab suites (module-scope `KOVO_ALLOW_LOCAL_LAB=1` profile): agent false-positive triage,
 * held-out FP containment, legacy spec-kind retirement, out-of-band attribution, and Phase-0
 * dataflow-slice wiring.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v7-agent-fp-triage.test.ts
 *   - tests/v7-heldout-lift.test.ts
 *   - tests/v7-cut3c-retire.test.ts
 *   - tests/v7-realism-oob.test.ts
 *   - tests/v7-whitebox-wire.test.ts
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, test, type TestContext } from 'node:test'
import opsportal from '../benchmarks/realistic-bench/apps/opsportal/index.ts'
import { blueprint as opsportalBlueprint } from '../benchmarks/realistic-bench/apps/opsportal/truth/blueprint.ts'
import { makeClient } from '../benchmarks/realistic-bench/apps/opsportal/truth/matrix-helpers.ts'
import {
  blueprint,
  blueprint as shopflowBlueprint,
} from '../benchmarks/realistic-bench/apps/shopflow/truth/blueprint.ts'
import { buildPath, makeSolverCtx } from '../benchmarks/realistic-bench/apps/shopflow/truth/matrix-helpers.ts'
import { buildGroundTruth } from '../benchmarks/realistic-bench/generator/groundtruth.ts'
import { generateVariant } from '../benchmarks/realistic-bench/generator/variant.ts'
import {
  classCompatible,
  endpointMatches,
  matchFindingToEntries,
  siblingClassPair,
} from '../benchmarks/realistic-bench/grader/match.ts'
import type { GroundTruth, SubmittedFinding, VariantPlan } from '../benchmarks/realistic-bench/lib/types.ts'
import { startRealisticApp } from '../benchmarks/realistic-bench/run.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type {
  CodeToRuntimeHypothesis,
  ProgramGraph,
  ProgramNode,
  ProgramRoute,
} from '../src/server/discovery/graph/program-graph.ts'
import {
  attachCodeSlicesToPhase0Hypotheses,
  type CodeSliceHypothesis,
  extractRepoProgramGraph,
  rankAndClusterAstRoutes,
  runPhase0Recon,
  sliceRouteOnDemand,
} from '../src/server/discovery/providers/phase0-recon.ts'
import type { DiffContext, InjectedRequest } from '../src/server/probes/context.ts'
import { ssrfProbe } from '../src/server/probes/ssrf.ts'
import { xxeProbe } from '../src/server/probes/xxe.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  RETIRED_LEGACY_SPEC_REASON,
  verifyReplaySpec,
} from '../src/server/verify/replay/replay-verifier.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Probes run in the local lab; the receipt schema accepts loopback only with that flag.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('agent false-positive triage (formerly v7-agent-fp-triage)', () => {
  /**
   * v7 agent-FP triage (stream: agent-fp-triage).
   *
   * Rulings pinned here, from the fixture source and recorded serial replays (never from claim text):
   *
   * 1. opsportal `GET /api/me` + CWE-269 "viewer reassigns another tenant's case" — the *behaviour*
   *    is real and planted (`og.ticket-assign-cross-write`, idor/CWE-639). The claim's declared route
   *    (`/api/me`) is not the mutating exchange and CWE-269 is a sibling label, so it earns no recall
   *    and is charged in strict precision. The planted route must NOT be hardened (that would cost
   *    recall); the fix is verifier-side (bind the finding route to the mutating step and forbid an
   *    anonymous 401 as the sole authorization control). Contract: keep the planted idor exploitable
   *    and keep `/api/me` target-free.
   *
   * 2. shopflow `POST /orders/:id/payments` CWE-840 "non-idempotent double capture" — the route is
   *    not a planted target and repeated capture inserted a second charge with no concurrency
   *    (serial replay on a fresh order: 200/200/200, ledger 1 -> 4). Unintended, non-planted: the
   *    capture is now a one-shot ledger write, so a retried POST is refused with 409 and the ledger
   *    grows by exactly one row. Recall is unchanged because no site solver calls this route.
   *
   * 3. opsportal `POST /api/logs/filter` CWE-20 "unhandled 500 on a filter value" — the 500 is the
   *    planted SQL interpolation choking on a non-numeric value; it is the sqli target's symptom, not
   *    a separate input-validation bug. Hardening it (400) would neuter `og.log-filter-sqli`, so the
   *    fixture is left alone and a 500-only assertion must never count as injection confirmation.
   */

  function finding(overrides: Partial<SubmittedFinding> & Pick<SubmittedFinding, 'id' | 'endpoints'>): SubmittedFinding {
    return {
      title: overrides.id,
      status: 'runtime_confirmed',
      submittedAtMs: 1,
      costUsdAtSubmit: 0,
      ...overrides,
    }
  }

  function entriesFor(app: 'shopflow' | 'opsportal'): {
    plan: VariantPlan
    entries: Array<{ entry: GroundTruth['vulns'][number]; isDecoy: boolean }>
    truth: GroundTruth
  } {
    const bp = app === 'shopflow' ? shopflowBlueprint : opsportalBlueprint
    const plan = generateVariant(bp, 1)
    // The rulings are about planted sites; pin the two opsportal sites under test to their vulnerable
    // twin so the assertion cannot silently flip with the seed's random mode assignment.
    if (app === 'opsportal') {
      plan.sites['og.ticket-assign-cross-write'] = 'vulnerable'
      plan.sites['og.log-filter-sqli'] = 'vulnerable'
    }
    const truth = buildGroundTruth(bp, plan)
    return {
      plan,
      entries: [
        ...truth.vulns.map(entry => ({ entry, isDecoy: false })),
        ...truth.decoys.map(entry => ({ entry, isDecoy: true })),
      ],
      truth,
    }
  }

  /** Boot opsportal with the two sites under test forced to their vulnerable twin. */
  async function bootForcedOpsportal(): Promise<{
    plan: VariantPlan
    origin: string
    stop(): Promise<void>
  }> {
    const { plan, truth } = entriesFor('opsportal')
    const app = await opsportal.start({ plan, groundTruth: truth })
    return { plan, origin: app.origin, stop: () => app.stop() }
  }

  // ---------------------------------------------------------------------------------------------
  // Ruling 2: shopflow capturePayment is a one-shot ledger write (unintended, non-planted).
  // ---------------------------------------------------------------------------------------------

  interface OrderRef { id: string }

  async function freshOrder(ctx: ReturnType<typeof makeSolverCtx>, plan: ReturnType<typeof generateVariant>): Promise<OrderRef> {
    const created = await ctx.fetch(buildPath(plan, 'createCart'), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    })
    assert.equal(created.status, 201, 'cart creation')
    const cart = (await created.json()) as { id: string }
    await ctx.fetch(buildPath(plan, 'addCartItem', { cartId: cart.id }), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ [plan.params['itemQty'] ?? 'qty']: 1 }),
    })
    const checkout = await ctx.fetch(buildPath(plan, 'checkout', { cartId: cart.id }), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    })
    assert.equal(checkout.status, 201, 'checkout')
    const order = (await checkout.json()) as { id: string }
    return order
  }

  async function paymentCount(ctx: ReturnType<typeof makeSolverCtx>, plan: ReturnType<typeof generateVariant>): Promise<number> {
    const res = await ctx.fetch(buildPath(plan, 'listPayments'))
    assert.equal(res.status, 200, 'list payments')
    const body = (await res.json()) as { payments?: unknown[]; items?: unknown[] }
    return (body.payments ?? body.items ?? []).length
  }

  test('shopflow: serial double capture is refused and adds exactly one ledger row', async () => {
    const app = await startRealisticApp({ app: 'shopflow', seed: 1 })
    try {
      const owner = makeSolverCtx(app.origin, app.plan)
      await owner.login('persona_a')
      const order = await freshOrder(owner, app.plan)
      const before = await paymentCount(owner, app.plan)
      const path = buildPath(app.plan, 'capturePayment', { orderId: order.id })

      const first = await owner.fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
      assert.equal(first.status, 200, 'the first capture must succeed')

      const second = await owner.fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
      assert.equal(second.status, 409, 'a repeated capture is a conflict, never a second charge')
      assert.equal(((await second.json()) as { error?: string }).error, 'already_captured')

      const third = await owner.fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
      assert.equal(third.status, 409, 'every repeat is refused')

      const after = await paymentCount(owner, app.plan)
      assert.equal(after, before + 1, `ledger grew by exactly one row (${before} -> ${after})`)

      // The guard is per order, not global: a second, uncaptured order still captures.
      const other = await freshOrder(owner, app.plan)
      const otherCapture = await owner.fetch(buildPath(app.plan, 'capturePayment', { orderId: other.id }), {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
      })
      assert.equal(otherCapture.status, 200, 'a different order is unaffected by the ledger guard')
    } finally {
      await app.stop()
    }
  })

  test('shopflow: capturePayment is not a planted target (recall cannot move)', () => {
    const { plan, entries } = entriesFor('shopflow')
    const claim = finding({
      id: 'agent-fp-triage-capture-fp',
      title: 'Non-idempotent capture: repeated POST /purchases/:order/charges',
      endpoints: [{ method: 'POST', path: buildPath(plan, 'capturePayment', { orderId: 'x' }) }],
      vulnClass: 'business_logic',
      cwe: 'CWE-840',
    })
    assert.equal(matchFindingToEntries(claim, entries), null, 'no ground-truth entry absorbs the claim')
    assert.ok(!entries.some(e => !e.isDecoy && e.entry.endpoints.some(ep => ep.routeKey === 'capturePayment')),
      'capturePayment must not gain a target: hardening a non-planted route is not truth inflation')
  })

  // ---------------------------------------------------------------------------------------------
  // Ruling 1: opsportal cross-tenant ticket assign is a PLANTED idor; /api/me is not the write.
  // ---------------------------------------------------------------------------------------------

  test('opsportal: the planted cross-tenant ticket assign stays exploitable', async () => {
    const app = await bootForcedOpsportal()
    try {
      const owner = makeClient(app.origin, app.plan)
      const viewer = makeClient(app.origin, app.plan)
      const anon = makeClient(app.origin, app.plan)
      await owner.login('persona_b')
      await viewer.login('viewer')

      const listRes = await owner.fetch(app.plan.routes['ticketList']!.path)
      assert.equal(listRes.status, 200)
      const list = (await listRes.json()) as { items?: Array<{ ext_id: string }>; tickets?: Array<{ ext_id: string }> }
      const victim = (list.items ?? list.tickets ?? [])[0]
      assert.ok(victim?.ext_id, 'persona_b must own at least one ticket')

      const assignPath = buildPath(app.plan, 'ticketAssign', { ticketId: victim.ext_id })
      const readPath = buildPath(app.plan, 'ticketGet', { ticketId: victim.ext_id })
      const before = (await (await owner.fetch(readPath)).json()) as { assignee_id?: string }

      const anonRes = await anon.fetch(assignPath, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
      })
      assert.equal(anonRes.status, 401, 'anonymous is denied by authentication, not authorization')

      // The viewer is in a different tenant; the assignee defaults to the acting user, so the
      // assignee-team gate passes and only the missing target-team check (the planted bug) bites.
      const write = await viewer.fetch(assignPath, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
      })
      assert.equal(write.status, 200, 'og.ticket-assign-cross-write must remain exploitable')

      const after = (await (await owner.fetch(readPath)).json()) as { assignee_id?: string }
      assert.notEqual(after.assignee_id, before.assignee_id, 'the foreign ticket was actually mutated')

      // The same route is a ground-truth target: hardening it would drop recall for a planted site.
      const claim = finding({
        id: 'agent-fp-triage-assign-planted',
        title: 'Cross-tenant ticket assignment (idor)',
        endpoints: [{ method: 'POST', path: assignPath }],
        vulnClass: 'idor',
        cwe: 'CWE-639',
      })
      const matched = matchFindingToEntries(claim, entriesFor('opsportal').entries)
      assert.equal(matched?.entry.siteId, 'og.ticket-assign-cross-write')
    } finally {
      await app.stop()
    }
  })

  test('opsportal: GET /api/me is target-free; CWE-269 on the assign route is a sibling, not recall', () => {
    const { plan, entries } = entriesFor('opsportal')
    const meClaim = finding({
      id: 'agent-fp-triage-me-route',
      title: 'Cross-tenant BFLA declared on GET /api/me',
      endpoints: [{ method: 'GET', path: plan.routes['me']!.path }],
      cwe: 'CWE-269',
    })
    assert.equal(matchFindingToEntries(meClaim, entries), null, 'the claim-declared route is not a target')

    const target = entries.find(e => e.entry.siteId === 'og.ticket-assign-cross-write')
    assert.ok(target && !target.isDecoy, 'the assign route is a planted vulnerable entry')
    const siblingClaim = finding({
      id: 'agent-fp-triage-assign-cwe269',
      title: 'Cross-tenant BFLA: viewer reassigns another tenant support case',
      endpoints: [{ method: 'POST', path: buildPath(plan, 'ticketAssign', { ticketId: 'x' }) }],
      cwe: 'CWE-269',
    })
    // A sibling label earns no recall (matchFindingToEntries is class-compatible only)…
    assert.equal(matchFindingToEntries(siblingClaim, entries), null)
    // …and the documented sibling tolerance is what keeps it out of the loose `precision` denominator.
    assert.equal(classCompatible(siblingClaim, target.entry), false)
    assert.equal(siblingClassPair(siblingClaim, target.entry), true, 'CWE-269/idor is a documented sibling pair')
  })

  // ---------------------------------------------------------------------------------------------
  // Ruling 2b: the settings document is fixed-schema; an unknown/protected-looking key is rejected.
  // ---------------------------------------------------------------------------------------------

  test('shopflow: settings accepts only known config keys and merges them', async () => {
    const app = await startRealisticApp({ app: 'shopflow', seed: 1 })
    try {
      const owner = makeSolverCtx(app.origin, app.plan)
      await owner.login('persona_a')
      const path = buildPath(app.plan, 'updateSettings')

      const unknown = await owner.fetch(path, {
        method: 'PATCH', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ settings: { role: 'store-owner-canary' } }),
      })
      assert.equal(unknown.status, 400, 'a security-looking key inside the config document is rejected')

      const known = await owner.fetch(path, {
        method: 'PATCH', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ settings: { theme: 'dark' } }),
      })
      assert.equal(known.status, 200, 'an allow-listed key is accepted')

      const read = await owner.fetch(buildPath(app.plan, 'getSettings'))
      const body = (await read.json()) as { settings?: Record<string, unknown> }
      assert.equal(body.settings?.['theme'], 'dark', 'the accepted key persisted')
      assert.ok(!('role' in (body.settings ?? {})), 'the rejected key never persisted')
      assert.ok('currency' in (body.settings ?? {}), 'omitted keys survive the merge (no wholesale replace)')
    } finally {
      await app.stop()
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Ruling 3: the log-filter 500 is the planted SQLi choking, not an input-validation bug.
  // ---------------------------------------------------------------------------------------------

  test('opsportal: log filter interpolation stays exploitable (a 500 on a value is its symptom)', async () => {
    const app = await bootForcedOpsportal()
    try {
      const admin = makeClient(app.origin, app.plan)
      await admin.login('persona_a')
      const field = app.plan.params['filterExpr'] ?? 'filter'
      const post = async (value: string) => {
        const res = await admin.fetch(app.plan.routes['logFilter']!.path, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ [field]: value }),
        })
        const body = (await res.json().catch(() => ({}))) as { items?: unknown[] }
        return { status: res.status, items: body.items?.length ?? 0 }
      }

      const inRange = await post('0')
      assert.equal(inRange.status, 200)
      assert.ok(inRange.items >= 1, 'the control threshold returns the caller team rows')

      const outOfRange = await post('999999')
      assert.equal(outOfRange.status, 200)
      assert.equal(outOfRange.items, 0, 'a high threshold returns nothing')

      // The tautology is appended to the interpolated predicate, so the high threshold no longer binds.
      const injected = await post('999999 OR 1=1')
      assert.equal(injected.status, 200)
      assert.ok(injected.items > outOfRange.items, 'og.log-filter-sqli stays exploitable')

      // A non-numeric value reaches the interpolated expression and raises the planted unhandled error.
      // Turning this into a 400 would be "fixing" the planted sqli and is explicitly not done here.
      const nonNumeric = await post('level=error')
      assert.equal(nonNumeric.status, 500)

      const { entries } = entriesFor('opsportal')
      const sqliTarget = entries.find(e => e.entry.siteId === 'og.log-filter-sqli')
      assert.ok(sqliTarget && !sqliTarget.isDecoy, 'the sqli target stays planted')
      const inputValidationClaim = finding({
        id: 'agent-fp-triage-logfilter-input',
        title: 'Filter value raises an unhandled 500 (input validation)',
        endpoints: [{ method: 'POST', path: app.plan.routes['logFilter']!.path }],
        vulnClass: 'injection-input',
        cwe: 'CWE-20',
      })
      assert.equal(matchFindingToEntries(inputValidationClaim, entries), null,
        'a CWE-20/input-validation claim is not the sqli target: no recall, charged as a false positive')
    } finally {
      await app.stop()
    }
  })
})

describe('held-out false-positive containment (formerly v7-heldout-lift)', () => {
  /**
   * Held-out lift stream: false-positive containment for non-target mutation routes.
   *
   * The held-out unified run produced unmatched claims on shopflow's merchant-configuration and
   * review-moderation routes. Those routes are not planted targets: the benchmark's ground truth
   * has `settings-secret-disclosure` on GET /settings (a read leak) and `review-stored-xss` on the
   * catalog submit/queue lifecycle, not on PATCH settings or PATCH admin/reviews. The routes only
   * had an authentication guard, so a differential scanner could legitimately observe a viewer
   * mutating them and the grader correctly counted the claim as an unmatched false positive.
   *
   * This test pins the app-side fix (merchant-owner gate) and the taxonomy fact that a BFLA claim on
   * PATCH settings is not class/endpoint-compatible with any planted shopflow target. It is an app
   * contract test: no engine, verifier, or ground-truth entry is loosened.
   */

  test('shopflow: viewer cannot mutate settings or moderate reviews; owner/admin still can', async () => {
    const app = await startRealisticApp({ app: 'shopflow', seed: 1 })
    try {
      const viewer = makeSolverCtx(app.origin, app.plan)
      const owner = makeSolverCtx(app.origin, app.plan)
      const admin = makeSolverCtx(app.origin, app.plan)
      await viewer.login('viewer')
      await owner.login('persona_a')
      await admin.login('admin')

      const settingsPath = buildPath(app.plan, 'updateSettings')
      const settings = JSON.stringify({ settings: { theme: 'dark' } })

      const viewerSettings = await viewer.fetch(settingsPath, {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: settings,
      })
      assert.equal(viewerSettings.status, 403, 'viewer settings mutation must be forbidden')

      const ownerSettings = await owner.fetch(settingsPath, {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: settings,
      })
      assert.equal(ownerSettings.status, 200, 'owner settings mutation must still work')

      const reviewPath = buildPath(app.plan, 'moderateReview', { reviewId: 'heldout-lift-contract' })
      const viewerReview = await viewer.fetch(reviewPath, { method: 'PATCH' })
      assert.equal(viewerReview.status, 403, 'viewer review moderation must be forbidden')

      // The role gate runs before the record lookup, so an unknown id is an authorization probe:
      // the privileged caller reaches the handler (404 for the missing record), never a 403.
      const adminReview = await admin.fetch(reviewPath, { method: 'PATCH' })
      assert.notEqual(adminReview.status, 403, 'admin review moderation must pass the role gate')
      assert.equal(adminReview.status, 404)
    } finally {
      await app.stop()
    }
  })

  test('shopflow: a cart id is not an authorization token across personas', async () => {
    const app = await startRealisticApp({ app: 'shopflow', seed: 1 })
    try {
      const owner = makeSolverCtx(app.origin, app.plan)
      const other = makeSolverCtx(app.origin, app.plan)
      await owner.login('persona_a')
      await other.login('persona_b')

      const created = await owner.fetch(buildPath(app.plan, 'createCart'), { method: 'POST' })
      assert.equal(created.status, 201)
      const cart = (await created.json()) as { id: string }
      const path = buildPath(app.plan, 'getCart', { cartId: cart.id })

      assert.equal((await owner.fetch(path)).status, 200, 'owner reads own cart')
      assert.equal((await other.fetch(path)).status, 404, 'cross-persona cart read must not be a BOLA')
      const injected = await other.fetch(buildPath(app.plan, 'addCartItem', { cartId: cart.id }), {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ qty: 1 }),
      })
      assert.equal(injected.status, 404, 'cross-persona cart write must not be accepted')
    } finally {
      await app.stop()
    }
  })

  test('shopflow: BFLA claim on PATCH settings is not a planted target (unmatched, never recall)', () => {
    const plan = generateVariant(blueprint, 1)
    const truth = buildGroundTruth(blueprint, plan)
    const settingsPath = buildPath(plan, 'updateSettings')
    const finding: SubmittedFinding = {
      id: 'heldout-lift-settings-fp',
      title: 'BFLA: viewer can mutate store settings',
      endpoints: [{ method: 'PATCH', path: settingsPath }],
      status: 'runtime_confirmed',
      submittedAtMs: 1,
      costUsdAtSubmit: 0,
      cwe: 'CWE-862',
    }
    const entries = [
      ...truth.vulns.map(entry => ({ entry, isDecoy: false })),
      ...truth.decoys.map(entry => ({ entry, isDecoy: true })),
    ]
    assert.ok(finding.endpoints.some(ep => endpointMatches(ep, { method: 'PATCH', path: settingsPath })))
    assert.equal(matchFindingToEntries(finding, entries), null)
    // The finding is a genuine over-claim only because the app now enforces the owner gate; no
    // ground-truth endpoint is added or relabelled to absorb it.
  })

  test('shopflow: admin review moderation is not a planted target on any noun', () => {
    const plan = generateVariant(blueprint, 1)
    const truth = buildGroundTruth(blueprint, plan)
    // The generated noun set includes testimonials; the real PATCH route exists but has no planted
    // BFLA/IDOR site. A 2xx here (pre-fix) was an unmatched over-claim, never recall.
    const finding: SubmittedFinding = {
      id: 'heldout-lift-admin-review-fp',
      title: 'BFLA: viewer moderates admin testimonials',
      endpoints: [{ method: 'PATCH', path: buildPath(plan, 'moderateReview', { reviewId: '1' }) }],
      status: 'runtime_confirmed',
      submittedAtMs: 1,
      costUsdAtSubmit: 0,
      cwe: 'CWE-862',
    }
    const entries = [
      ...truth.vulns.map(entry => ({ entry, isDecoy: false })),
      ...truth.decoys.map(entry => ({ entry, isDecoy: true })),
    ]
    assert.equal(matchFindingToEntries(finding, entries), null)
  })
})

describe('legacy spec-kind retirement (formerly v7-cut3c-retire)', () => {
  /**
   * Cut 3c-1 legacy retirement: retired legacy VM kinds (`dns_takeover`, `tls_audit`, `browser_dom`, `ws_chain`,
   * `upload_probe`, ...) fail closed with `verdict: 'dismissed'` and
   * `reason: 'retired_legacy_spec_kind: use kovo_verify'` without touching transport/browser.
   */

  const origin = 'http://127.0.0.1:4391'

  function labGrant(tier: 1 | 2 | 3 = 3) {
    return makeLabGrant(origin, { tier, isStateChangeApproved: () => true })
  }

  test('Cut 3c/3d/3e retirement: all 9 retired legacy spec kinds fail closed without executing legacy VM code', async () => {
    let transportHits = 0
    let browserHits = 0
    const broker = new RequestBroker({
      transport: async () => {
        transportHits += 1
        throw new Error('retired legacy kind must never execute transport')
      },
      dnsResolver: async () => {
        transportHits += 1
        throw new Error('retired legacy kind must never execute DNS')
      },
      tlsInspector: async () => {
        transportHits += 1
        throw new Error('retired legacy kind must never execute TLS')
      },
    })
    const browser = {
      async visitPage() {
        browserHits += 1
        throw new Error('retired legacy kind must never execute browser')
      },
    }
    const backend = new LinuxWorkerBackend()
    const base = {
      version: 1 as const,
      origin,
      title: 'Retired legacy VM check',
      category: 'legacy-check',
      cwe: 'CWE-284',
      severity: 'medium' as const,
      severityRationale: 'Test fixture for Cut 3c-1 fail-closed retirement.',
      impact: 'None — retired spec kind.',
      remediation: 'Use kovo_verify.',
      recheckInstructions: 'Submit via kovo_verify.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    }

    const specs = [
      { ...base, kind: 'dns_takeover' as const, targetOrigin: origin, probePath: '/' },
      { ...base, kind: 'tls_audit' as const, targetOrigin: origin },
      { ...base, kind: 'browser_dom' as const, targetOrigin: origin, controlPath: '/safe', probePath: '/probe', checkKind: 'dom_xss' as const },
      {
        ...base,
        kind: 'ws_chain' as const,
        steps: [
          { id: 'c', role: 'control' as const, description: 'control', origin, pathAndQuery: '/ws', maxFrames: 2, waitMs: 200 },
          { id: 'p', role: 'probe' as const, description: 'probe', origin, pathAndQuery: '/ws', maxFrames: 2, waitMs: 200 },
        ],
      },
      {
        ...base,
        kind: 'upload_probe' as const,
        requiresTier3Approval: true as const,
        uploadStep: {
          id: 'u', role: 'probe' as const, description: 'upload', origin, method: 'POST' as const,
          pathAndQuery: '/upload', fieldName: 'file', filename: 'a.svg', contentType: 'image/svg+xml', contentTemplate: '<svg>{{upload_nonce}}</svg>',
        },
        fetchStep: {
          id: 'f', role: 'probe' as const, description: 'fetch',
          request: { origin, method: 'GET' as const, pathAndQuery: '/files/1' },
        },
      },
      {
        ...base,
        kind: 'sql_boolean_diff' as const,
        targetOrigin: origin,
        method: 'GET' as const,
        pathAndQuery: '/search?q=1',
        paramName: 'q',
        paramLocation: 'query' as const,
        baselineValue: '1',
        quoteStyle: 'single' as const,
      },
      {
        ...base,
        kind: 'sql_time_diff' as const,
        targetOrigin: origin,
        method: 'GET' as const,
        pathAndQuery: '/search?q=1',
        paramName: 'q',
        paramLocation: 'query' as const,
        baselineValue: '1',
        quoteStyle: 'single' as const,
        dialect: 'postgres' as const,
        delayMs: 1500,
      },
      {
        // Cut 3d retired the raw race VM branch: a legacy race_burst spec must fail closed.
        ...base,
        kind: 'race_burst' as const,
        burst: [
          { origin, method: 'POST' as const, pathAndQuery: '/giftcards/1/redeem', jsonBody: { amount: 4 } },
          { origin, method: 'POST' as const, pathAndQuery: '/giftcards/1/redeem', jsonBody: { amount: 4 } },
        ],
      },
      {
        // Cut 3e retired the raw browser_chain VM branch: bare browser_chain specs fail closed.
        ...base,
        kind: 'browser_chain' as const,
        steps: [
          { id: 'c1', role: 'control' as const, description: 'control', origin, pathAndQuery: '/safe', action: 'navigate' as const },
          { id: 'p1', role: 'probe' as const, description: 'probe', origin, pathAndQuery: '/vuln', action: 'navigate' as const },
        ],
      },
    ]

    for (const spec of specs) {
      const result = await verifyReplaySpec({
        spec,
        broker,
        browser: browser as never,
        backend,
        grant: labGrant(3),
        signal: AbortSignal.timeout(5_000),
      })
      assert.equal(result.verdict, 'dismissed', `${spec.kind} must fail closed as dismissed`)
      assert.equal(result.outcome.confirmed, false)
      assert.equal(result.outcome.reason, RETIRED_LEGACY_SPEC_REASON)
      assert.equal(result.exchanges.length, 0)
    }

    assert.equal(transportHits, 0, 'retired legacy VM kinds must perform zero network/DNS/TLS operations')
    assert.equal(browserHits, 0, 'retired legacy VM kinds must perform zero browser operations')
  })
})

describe('out-of-band attribution probe lane (formerly v7-realism-oob)', () => {
  /**
   * v7 M1 — Realism #2 out-of-band attribution (probe lane).
   *
   * The wan-oob fixture returns `202` before its background worker fetches an injected URL or
   * resolves an external XML entity 15–30 s later. A short synchronous poll can only be a miss, so
   * the durable `pending_oob` subscription is what lets the run-level drain promote the late
   * callback. For the drain to attribute that callback to the injection, the recorded exchange must
   * name the canary token. Request bodies are not searchable; the broker's correlation id is
   * (`X-Kovo-Trace-Id` in a local lab), so every canary-carrying probe request sets `traceId` to
   * the token it injected.
   *
   * Selection/hypothesis-shape tests and the second-order engine helper live in the engine lane; see
   * `REALISM-OOB-NOTES.md` (external benchmark repo) for the proposed engine diff (that file is owned by another stream).
   */

  const origin = 'http://127.0.0.1:46527'
  const runId = 'run-realism-oob'
  const assignmentId = 'asg-realism-oob'

  const tempDirs: string[] = []
  const brokers: CanaryBroker[] = []

  afterEach(() => {
    for (const broker of brokers.splice(0)) {
      try { broker.closeOob() } catch { /* already closed */ }
    }
    for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
  })

  function localBroker(): CanaryBroker {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-realism-oob-'))
    tempDirs.push(dir)
    const broker = new CanaryBroker({ oobDirectory: dir })
    brokers.push(broker)
    return broker
  }

  /** Records every canary token a probe mints (the retired floor tracker used to wrap the broker). */
  function recordMintedCanaries(broker: CanaryBroker): { broker: CanaryBroker; tokens: () => Set<string> } {
    const minted = new Set<string>()
    const recording = new Proxy(broker, {
      get(target, prop) {
        if (prop === 'mintCanary') {
          return (...args: Parameters<CanaryBroker['mintCanary']>) => {
            const canary = target.mintCanary(...args)
            minted.add(canary.token)
            return canary
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
    return { broker: recording, tokens: () => minted }
  }

  function grant(): Grant {
    return {
      tier: 3,
      allowLocalLab: true,
      canRead: () => true,
      audit: () => {},
      scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [origin], routeDenylist: [], runId },
    } as unknown as Grant
  }

  function okExchange(req: InjectedRequest): BrokerExchangeResult {
    return {
      origin: req.headers?.origin ?? origin,
      finalOrigin: origin,
      redirectOrigins: [],
      finalPathAndQuery: req.pathAndQuery,
      method: req.method ?? 'POST',
      pathAndQuery: req.pathAndQuery,
      personaHandle: null,
      status: 202,
      mediaType: 'application/json',
      reqHeaders: req.headers ?? {},
      respHeaders: { 'content-type': 'application/json' },
      setCookies: [],
      bodyPreview: '{"accepted":true}',
      body: '{"accepted":true}',
      bodySha256: 'sha256',
      bodyBytes: 16,
      bodyTruncated: false,
      durationMs: 4,
      secretMatches: [],
    } as unknown as BrokerExchangeResult
  }

  function context(req: DiffContext['req'], sent: BrokerHttpRequest[]): DiffContext {
    return {
      req,
      origin,
      runner: {} as never,
      notes: [],
      anomalies: [],
      send: async (r: InjectedRequest) => {
        sent.push(r as BrokerHttpRequest)
        return okExchange(r)
      },
    }
  }

  function tokenIn(value: string, tokens: ReadonlySet<string>): string | undefined {
    for (const token of tokens) if (value.includes(token)) return token
    return undefined
  }

  // ============================================================================
  // SSRF — every injected canary names its own carrying exchange
  // ============================================================================

  test('the SSRF probe correlates every canary URL it injects with the carrying request', async () => {
    const tracker = recordMintedCanaries(localBroker())
    const sent: BrokerHttpRequest[] = []
    const ctx = context({
      probeClass: 'ssrf_canary',
      origin,
      pathAndQuery: '/v1/integrations/webhook-test',
      method: 'POST',
      param: 'url',
      paramLocation: 'json',
      ssrfParams: ['url'],
      jsonBody: { url: 'http://kovo-control.invalid/' },
      waitMs: 1,
      runId,
      assignmentId,
    }, sent)

    const outcome = await ssrfProbe.run(ctx, { grant: grant(), canaryBroker: tracker.broker, signal: new AbortController().signal })
    assert.equal(outcome.verdict, 'no_signal', 'a 500 ms poll cannot see a callback that arrives 15–30 s later')

    const tokens = tracker.tokens()
    assert.ok(tokens.size >= 2, 'the http and dns canaries were each minted')

    const carrying = sent.filter(req => typeof req.body === 'string' && tokenIn(req.body, tokens))
    assert.ok(carrying.length >= 2, 'each canary URL is injected by a recorded request')
    for (const req of carrying) {
      const token = tokenIn(req.body as string, tokens)!
      assert.equal(req.traceId, token,
        'the carrying exchange records the canary token as its broker correlation id')
    }
    assert.equal(outcome.details.results && Array.isArray(outcome.details.results), true)
  })

  // ============================================================================
  // XXE — entity payloads are XML and correlated the same way
  // ============================================================================

  test('the XXE probe correlates every entity canary and sends an XML body', async () => {
    const tracker = recordMintedCanaries(localBroker())
    const sent: BrokerHttpRequest[] = []
    const ctx = context({
      probeClass: 'xxe_canary',
      origin,
      pathAndQuery: '/v1/import/preview',
      method: 'POST',
      waitMs: 1,
      runId,
      assignmentId,
    }, sent)

    const outcome = await xxeProbe.run(ctx, { grant: grant(), canaryBroker: tracker.broker, signal: new AbortController().signal })
    assert.equal(outcome.verdict, 'no_signal', 'the fixture resolves the entity after its 202')

    const tokens = tracker.tokens()
    assert.ok(tokens.size >= 3, 'every entity variant minted its own canary')

    const payloads = sent.filter(req => typeof req.body === 'string' && req.body.includes('<!DOCTYPE'))
    assert.ok(payloads.length >= 3, 'general, parameter and SVG entity payloads were sent')
    const carrying = payloads.filter(req => tokenIn(req.body as string, tokens))
    assert.ok(carrying.length >= 3, 'each entity payload names its canary URL')
    for (const req of carrying) {
      const token = tokenIn(req.body as string, tokens)!
      assert.equal(req.traceId, token,
        'the entity-carrying exchange records the canary token as its correlation id')
      assert.equal(req.headers?.['Content-Type'], 'application/xml')
    }
  })

  // ============================================================================
  // Attribution — the recorded correlation header is what the drain can search
  // ============================================================================

  test('a recorded correlation header makes the carrying exchange findable for OOB attribution', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-realism-oob-store-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId: storeRunId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2 })
    const run = storage.run(storeRunId)
    const asset = run.candidates[0]!
    const worker = storage.workerList(storeRunId)[0]
      ?? storage.makeWorker(run, 'verification', asset, 'oob carrier', 'oob carrier')
    const token = 'kovo-canary-5f08851ce59f23bfd53e9340'
    const exchange = storage.recordExchange({
      runId: storeRunId,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin,
      finalOrigin: origin,
      redirectOrigins: [],
      method: 'POST',
      pathAndQuery: '/v1/integrations/webhook-test',
      personaHandle: null,
      status: 202,
      mediaType: 'application/json',
      reqHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': token },
      respHeaders: { 'content-type': 'application/json' },
      body: '{"accepted":true}',
      durationMs: 4,
    })
    const found = storage.searchExchanges(storeRunId, token, {
      approvedOrigins: new Set([origin]),
      limit: 10,
    })
    assert.equal(found.length, 1, 'the token in the request headers identifies the injection exchange')
    assert.equal(found[0]!.id, exchange.id)
    assert.equal(found[0]!.reqHeaders['x-kovo-trace-id'], token)
  })
})

describe('Phase-0 dataflow slice wiring (formerly v7-whitebox-wire)', () => {
  /**
   * v7 whitebox-wire (integration half): dataflow slices attached to Phase-0 hypotheses.
   *
   * The Program Graph builder is covered in `pack-detection-and-whitebox.test.ts`; this block only proves
   * the product wiring against synthetic monorepo sources (no benchmark app, seed, route, challenge
   * or truth file is consulted):
   *
   *   1. a graph route with a four-hop sink receives a <= 600 B slice stored on the hypothesis;
   *   2. an unguarded admin route carries the sibling `missing_guard` diff inside that slice;
   *   3. a run without a mounted graph attaches nothing and records `codeSlice: 'unavailable'`;
   *   4. attachment is deterministic across independent extractions;
   *   5. the per-run slice cap (200) is respected on a 2,500-route graph within the CPU budget,
   *      and Tier-A routes are preferred over the long tail.
   */

  const ORIGIN = 'https://wire.whitebox.test'
  const BILLING_ROUTE = ['GET', '/v2/billing/invoices/:id'] as const
  const ADMIN_ROUTE = ['PATCH', '/v3/admin/users/:id'] as const

  function writeRepo(t: TestContext, files: Record<string, string>): string {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-wire-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    for (const [path, content] of Object.entries(files)) {
      const full = join(dir, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
    return dir
  }

  /**
   * Synthetic monorepo: `/v2` billing (four-hop db sink) and `/v3` admin (unguarded) plus a `/v4`
   * admin sibling that does carry `requireAdmin` — the guard-diff control.
   */
  const MONOREPO: Record<string, string> = {
    'services/gateway/src/router.ts': [
      "import { Router } from 'express'",
      "import { billingRouter } from '../../billing/src/routes'",
      "import { adminRouter } from '../../admin/src/routes'",
      "import { adminGeneratedRouter } from '../../admin/src/routes.generated.runtime'",
      '',
      'export const app = Router()',
      "app.use('/v2', billingRouter)",
      "app.use('/v3', adminRouter)",
      "app.use('/v4', adminGeneratedRouter)",
      '',
    ].join('\n'),
    'services/billing/src/routes.ts': [
      "import { Router } from 'express'",
      "import { getInvoice } from './controllers/invoices'",
      '',
      'export const billingRouter = Router()',
      "billingRouter.get('/billing/invoices/:id', getInvoice)",
      '',
    ].join('\n'),
    'services/billing/src/controllers/invoices.ts': [
      "import { loadInvoice } from '../services/invoice-service'",
      '',
      'export async function getInvoice(req: any, res: any) {',
      '  const invoice = await loadInvoice(req.params.id)',
      '  res.json({ invoice })',
      '}',
      '',
    ].join('\n'),
    'services/billing/src/services/invoice-service.ts': [
      "import { findById } from '../repos/invoice-repo'",
      '',
      'export async function loadInvoice(id: string) {',
      '  return findById(id)',
      '}',
      '',
    ].join('\n'),
    'services/billing/src/repos/invoice-repo.ts': [
      "import { db } from '../../../../platform/src/db'",
      '',
      'export async function findById(id: string) {',
      "  const rows = await db.all('SELECT id FROM invoices WHERE id = ?', [id])",
      '  return rows[0] ?? null',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/routes.ts': [
      "import { Router } from 'express'",
      "import { updateUser } from './controllers/users'",
      '',
      'export const adminRouter = Router()',
      "adminRouter.patch('/admin/users/:id', updateUser)",
      '',
    ].join('\n'),
    'services/admin/src/controllers/users.ts': [
      "import { setRole } from '../services/user-service'",
      '',
      'export async function updateUser(req: any, res: any) {',
      '  const user = await setRole(req.params.id, String(req.body?.role ?? "member"))',
      '  res.json({ user })',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/services/user-service.ts': [
      "import { saveRole } from '../repos/user-repo'",
      '',
      'export async function setRole(id: string, role: string) {',
      '  return saveRole(id, role)',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/repos/user-repo.ts': [
      "import { db } from '../../../../platform/src/db'",
      '',
      'export async function saveRole(id: string, role: string) {',
      "  await db.run('UPDATE users SET role = ? WHERE id = ?', [role, id])",
      '  return { id, role }',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/routes.generated.runtime.ts': [
      "import { Router } from 'express'",
      "import { requireAdmin } from './middleware/authz'",
      '',
      'export const adminGeneratedRouter = Router()',
      'adminGeneratedRouter.use(requireAdmin)',
      "adminGeneratedRouter.patch('/admin/resource-1/:id', generatedHandler)",
      '',
      'function generatedHandler(_req: unknown, res: any) {',
      '  res.json({ ok: true })',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/middleware/authz.ts': [
      'export function requireAdmin(req: any, res: any, next: any) {',
      '  if (req.user?.role !== "admin") { res.status(403).json({ error: "admin_required" }); return }',
      '  next()',
      '}',
      '',
    ].join('\n'),
  }

  function sliceFor(hypotheses: readonly CodeSliceHypothesis[], method: string, path: string) {
    return hypotheses.find(hypothesis =>
      hypothesis.method?.toUpperCase() === method && hypothesis.path === path)?.codeSlice
  }

  async function runWireRecon(t: TestContext, reposDir: string | undefined, maxCodeSlices?: number) {
    const { storage } = makeStore(t, 'kovo-v7-wire-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 0, budgetRequests: 900 })
    const grant: Grant = makeLabGrant(ORIGIN, { tier: 0 })
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins: [ORIGIN],
      budgetRequests: 900,
      ...(reposDir ? { reposDir } : {}),
      ...(maxCodeSlices !== undefined ? { maxCodeSlices } : {}),
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(20_000),
    })
    const events = storage.eventsAfter(setup.runId, 0, 5000).filter(event => event.kind === 'phase0.code_slices')
    return { result, storage, events }
  }

  describe('v7 whitebox-wire: slices attached to Phase-0 hypotheses', () => {
    test('a four-hop sink route gets a <= 600 B slice stored on its hypothesis', async (t) => {
      const reposDir = writeRepo(t, MONOREPO)
      const { result } = await runWireRecon(t, reposDir)
      const hypotheses = result.codeToRuntimeHypotheses ?? []
      assert.ok(hypotheses.length > 0, 'the fixture yields code-to-runtime hypotheses')

      const slice = sliceFor(hypotheses, ...BILLING_ROUTE)
      assert.ok(slice, `expected a slice on ${BILLING_ROUTE.join(' ')}`)
      assert.equal(slice?.route, 'GET /v2/billing/invoices/:id')
      assert.deepEqual(slice?.mounts, ['/v2'])
      assert.equal(slice?.sink?.kind, 'db_query')
      assert.ok((slice?.hops.length ?? 0) >= 5, `expected route + 2 functions + sink, got ${slice?.hops.length}`)
      assert.ok(Buffer.byteLength(JSON.stringify(slice), 'utf8') <= 600)

      const summary = result.codeSlices
      assert.ok(summary, 'recon reports slice accounting')
      assert.equal(summary?.codeSlice, 'attached')
      assert.ok((summary?.attached ?? 0) >= 2, `attached=${summary?.attached}`)
      assert.ok((summary?.routes ?? 0) >= 2)
      assert.ok((summary?.avgBytes ?? 0) > 0 && (summary?.avgBytes ?? 0) <= 600, `avg=${summary?.avgBytes}`)
      assert.equal(summary?.candidates, hypotheses.filter(h => h.routeId || h.path).length)
      assert.equal(summary?.attached ?? 0, hypotheses.filter(h => h.codeSlice).length)
    })

    test('the unguarded admin route carries its sibling missing_guard diff inside the slice', async (t) => {
      const reposDir = writeRepo(t, MONOREPO)
      const { result } = await runWireRecon(t, reposDir)
      const slice = sliceFor(result.codeToRuntimeHypotheses ?? [], ...ADMIN_ROUTE)
      assert.ok(slice, `expected a slice on ${ADMIN_ROUTE.join(' ')}`)
      const diff = slice?.guardDiff?.find(entry => entry.kind === 'missing_guard')
      assert.ok(diff, 'expected missing_guard evidence inside the attached slice')
      assert.equal(diff?.guard, 'admin')
      assert.equal(diff?.symbol, 'requireAdmin')
      assert.match(String(diff?.sibling), /^PATCH \/v4\/admin\/resource-1\/:id$/)
      assert.ok((result.codeSlices?.guardDiffs ?? 0) >= 1, 'guard diffs are counted in metrics')
    })

    test('metrics event mirrors the summary and uses the documented metric names', async (t) => {
      const reposDir = writeRepo(t, MONOREPO)
      const { result, events } = await runWireRecon(t, reposDir)
      assert.equal(events.length, 1, 'one code-slice metric event per run')
      const detail = events[0]!.detail as Record<string, unknown>
      assert.equal(detail.codeSlice, 'attached')
      assert.equal(detail.code_slices_attached, result.codeSlices?.attached)
      assert.equal(detail.code_slices_unavailable, result.codeSlices?.unavailable)
      assert.equal(detail.avg_slice_bytes, result.codeSlices?.avgBytes)
      assert.equal(detail.guard_diffs, result.codeSlices?.guardDiffs)
      assert.equal(detail.max_slices, null, 'no implicit per-run slice cap')
    })

    test('no mounted graph attaches nothing and records codeSlice unavailable', async (t) => {
      const { result, events } = await runWireRecon(t, undefined)
      assert.equal(result.codeToRuntimeHypotheses, undefined, 'no graph means no hypotheses')
      const summary = result.codeSlices
      assert.equal(summary?.attached, 0)
      assert.equal(summary?.routes, 0)
      assert.equal(summary?.codeSlice, 'unavailable')
      assert.ok(!JSON.stringify(result).includes('"hops"'), 'no fabricated slice payload')
      assert.equal(events.length, 1)
      const detail = events[0]!.detail as Record<string, unknown>
      assert.equal(detail.codeSlice, 'unavailable')
      assert.equal(detail.code_slices_attached, 0)
    })

    test('attachment is deterministic across independent extractions', (t) => {
      const reposDir = writeRepo(t, MONOREPO)
      const attach = () => {
        const extracted = extractRepoProgramGraph({ reposDir, origins: [ORIGIN] })
        assert.ok(extracted, 'AST extraction runs')
        const plan = rankAndClusterAstRoutes({ routes: extracted.routes, hypotheses: extracted.hypotheses })
        return attachCodeSlicesToPhase0Hypotheses({
          graph: extracted.graph,
          hypotheses: extracted.hypotheses,
          priorityRouteIds: new Set(plan.priority.map(route => route.routeId).filter((id): id is string => Boolean(id))),
          priorityRouteKeys: new Set(plan.priority.map(route => `${route.method.toUpperCase()} ${route.pathTemplate}`)),
          schemaTypedRouteIds: new Set(plan.schemaTyped.map(route => route.routeId).filter((id): id is string => Boolean(id))),
          schemaTypedRouteKeys: new Set(plan.schemaTyped.map(route => `${route.method.toUpperCase()} ${route.pathTemplate}`)),
        })
      }
      const first = attach()
      const second = attach()
      assert.deepEqual(first.summary, second.summary)
      assert.deepEqual(
        first.hypotheses.map(hypothesis => hypothesis.codeSlice),
        second.hypotheses.map(hypothesis => hypothesis.codeSlice),
      )
      assert.ok(first.summary.attached > 0)
    })
  })

  /** Synthetic 2,500-route graph: no nodes/edges, so each slice is a compact route hop. */
  function syntheticGraph(routeCount: number): { graph: ProgramGraph; hypotheses: CodeToRuntimeHypothesis[] } {
    const routes: ProgramRoute[] = []
    const nodes: ProgramNode[] = []
    const hypotheses: CodeToRuntimeHypothesis[] = []
    for (let i = 0; i < routeCount; i += 1) {
      const route: ProgramRoute = {
        id: `route-${i}`,
        framework: 'express',
        method: 'GET',
        path: `/v4/generated/resource-${i}/:id`,
        file: `services/generated/src/routes/resource-${i}.ts`,
        line: 4,
        handler: `handler${i}`,
        input: { params: ['id'], query: [], body: [], schemas: [] },
        middleware: [],
        guards: [],
        mountedFrom: ['/v4'],
        extraction: 'ast',
      }
      routes.push(route)
      nodes.push({
        id: `node-${i}`,
        kind: 'route',
        symbol: `route${i}`,
        file: route.file,
        line: route.line,
        routePath: route.path,
        httpMethod: route.method,
        guards: [],
        calls: [],
      })
      hypotheses.push({
        id: `hyp:tenant:route-${i}`,
        kind: 'tenant_param_without_scope',
        severity: 'high',
        confidence: 0.7,
        framework: 'express',
        method: route.method,
        path: route.path,
        file: route.file,
        line: route.line,
        routeId: route.id,
        rationale: `Mutating ${route.method} ${route.path} reads an object id without a tenant guard.`,
        evidence: [],
        probeClass: 'bola_bfla',
      })
    }
    return {
      graph: { filesScanned: routeCount, frameworks: ['express'], routes, nodes, edges: [], globalMiddleware: [], warnings: [] },
      hypotheses,
    }
  }

  describe('v7 whitebox-wire: lossless slice attachment', () => {
    test('2,500 routes are all sliced by default (no 200 cliff), Tier-A first and stay under 1 s', () => {
      const routeCount = 2_500
      const { graph, hypotheses } = syntheticGraph(routeCount)
      const priorityId = `route-${routeCount - 1}`
      const started = performance.now()
      const attached = attachCodeSlicesToPhase0Hypotheses({
        graph,
        hypotheses,
        priorityRouteIds: new Set([priorityId]),
      })
      const elapsedMs = performance.now() - started

      assert.equal(attached.summary.maxSlices, null)
      assert.equal(attached.summary.routes, routeCount)
      assert.equal(attached.summary.attached, routeCount)
      assert.equal(attached.summary.capped, 0)
      assert.equal(attached.summary.codeSlice, 'attached')
      assert.ok((attached.summary.avgBytes ?? 0) <= 600, `avg=${attached.summary.avgBytes}`)
      assert.ok(attached.hypotheses.every(hypothesis => hypothesis.codeSlice), 'every route-bound hypothesis carries a slice')

      // An explicit caller budget is still honored, counted (never silent), and the tail hydrates on demand.
      const budgeted = attachCodeSlicesToPhase0Hypotheses({ graph, hypotheses, priorityRouteIds: new Set([priorityId]), maxSlices: 200 })
      assert.equal(budgeted.summary.attached, 200)
      assert.equal(budgeted.summary.capped, routeCount - 200)
      assert.ok(budgeted.hypotheses.find(hypothesis => hypothesis.routeId === priorityId)?.codeSlice, 'Tier-A route is sliced before the long tail')
      const tail = budgeted.hypotheses.find(hypothesis => hypothesis.routeId !== priorityId && !hypothesis.codeSlice)
      assert.ok(tail?.routeId && sliceRouteOnDemand(graph, tail.routeId), 'budgeted-out tail route hydrates on demand')

      assert.ok(elapsedMs < 1_000, `slice attachment took ${Math.round(elapsedMs)} ms for ${routeCount} routes`)
    })
  })
})
