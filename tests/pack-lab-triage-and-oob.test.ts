/**
 * Pack suite: Local-lab suites (module-scope `KOVO_ALLOW_LOCAL_LAB=1` profile): agent false-positive triage,
 * held-out FP containment, legacy spec-kind retirement, and out-of-band attribution.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v7-agent-fp-triage.test.ts
 *   - tests/v7-heldout-lift.test.ts
 *   - tests/v7-cut3c-retire.test.ts
 *   - tests/v7-realism-oob.test.ts
 * (The tests/v7-whitebox-wire.test.ts Phase-0 dataflow-slice block was deleted with the Program-Graph crawler.)
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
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
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  RETIRED_LEGACY_SPEC_REASON,
  verifyReplaySpec,
} from '../src/server/verify/replay/replay-verifier.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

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
