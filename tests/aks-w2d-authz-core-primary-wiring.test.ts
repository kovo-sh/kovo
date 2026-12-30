/**
 * AKS W2d: the AuthZ cores are the primary judges of a round on an attested fork. The first half holds the kernel facade
 * to the core it binds, over the recorded wire RBAC rounds. The second half proves rounds over the production in-process
 * seam (no internal mocks): a single-route foreign read the legacy tenancy kernel confirms by itself is an open policy
 * (`AKS-M4-READ-IDOR`), sealed without a confirmed capsule, and reaches Tier 2 as an open lead.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateWireRbac } from '../src/server/kernel/authz/wire-rbac-core.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import {
  WIRE_RBAC_MEMBER_ID,
  wireRbacInputOf,
  wireRbacOutcomeOf,
  type WireRbacPin,
} from './helpers/parity-wire-rbac-round.ts'

useAuthzLoopbackHost()

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const pins = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .map(f => readFileSync(new URL(f, CORPUS), 'utf8'))
  .filter(text => text.includes('"wireRbacPins"'))
  .flatMap(text => (JSON.parse(text) as { wireRbacPins: readonly WireRbacPin[] }).wireRbacPins)

describe('the kernel facade binds the wire RBAC core', () => {
  const kernel = createKernel()
  /** The core's own verdict beside the facade's, both spelled as a pin spells them. */
  const judge = ({ claim, hops }: WireRbacPin) => {
    const { input } = wireRbacInputOf({ claim, memberId: WIRE_RBAC_MEMBER_ID, hops })
    const bound = kernel.settleWireRbac(input)
    const facade =
      bound.kind === 'effect_policy_open'
        ? bound.reason
        : bound.verdict.confirmed
          ? 'confirmed'
          : bound.verdict.rejectedBy
    return { facade, own: wireRbacOutcomeOf(evaluateWireRbac(input)) }
  }

  for (const side of ['tp', 'fp'] as const)
    test(`${side === 'tp' ? 'TP twin: ' : ''}every recorded ${side} round keeps the core's verdict`, () => {
      const of = pins.filter(p => p.side === side)
      assert.ok(of.length > 0)
      for (const pin of of) {
        const { facade, own } = judge(pin)
        assert.equal(facade, own, pin.id)
        assert.equal(facade, pin.expected, pin.id)
        assert.equal(facade === 'confirmed', side === 'tp', pin.id)
      }
    })
})

/** Mia reads Olga's report in its one spelling; `hop`: her extra read (a suffix of her own report) between the plant and the probe. */
const singleRoute = (hop: '' | '/comments' | null): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + id)
${hop === null ? '' : `await kovo.user('mia').fetch('/api/reports/' + own + '${hop}')`}
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`

describe('a foreign read on an attested fork', () => {
  const round = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }
  const REOPENED = 'coding_prove.authz.authz_effect.confirmation_reopened'
  type Proved = Awaited<ReturnType<typeof proveOnForks>>
  const leadsOf = ({ rows }: Proved) => selectWireLeads({ rows, confirmed: [] }).leads
  /** Each sealed kernel input replays to the verdict it was sealed with. */
  const assertReplays = ({ rows, why }: Proved): void => {
    for (const { snapshot } of rows)
      if (snapshot.custody === undefined)
        assert.equal(evaluateSnapshot(snapshot)?.confirmed, snapshot.verdict.confirmed, why)
  }

  test('a read nobody was ever refused is an open policy, never a confirmation', async () => {
    const r = await proveOnForks({ ...round, script: singleRoute(null), guard: 'none' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
    assert.ok(r.rows.length > 0, r.why)
    for (const { snapshot } of r.rows) {
      assert.equal(snapshot.outcome, 'rejected', r.why)
      assert.equal(snapshot.reasonCode, 'effect_policy_open', r.why)
    }
    const cores = r.rows.filter(({ snapshot: s }) => 'authzCore' in s && s.authzCore !== undefined)
    assert.ok(cores.length > 0, r.why)
    for (const { snapshot } of cores)
      assert.deepEqual(
        evaluateSnapshot(snapshot),
        {
          confirmed: false,
          reasonCode: 'effect_policy_open',
          rejectedBy: 'effect_policy_open',
          reason: 'never_refused',
        },
        'an open policy replays as open, never as a confirmation',
      )
    for (const row of r.rows)
      if (!cores.includes(row)) assert.equal(evaluateSnapshot(row.snapshot), null, r.why)
    const leads = leadsOf(r)
    assert.equal(leads.length, 1, r.why)
    assert.equal(leads[0]!.admitClass, 'premise_gap')
    assert.equal(leads[0]!.disposition, 'open')
  })

  test('TP twin: the same read, refused in its canonical spelling, confirms on the core', async () => {
    const r = await proveOnForks({ ...round, script: crossScript(true), guard: 'raw_path' })
    assert.equal(r.out.confirmed, true, r.why)
    assert.equal(r.out.reasonCode, 'same_operation_refusal', r.why)
    assert.ok((r.counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0, r.why)
    assert.equal(r.counters[REOPENED], undefined, r.why)
    assertReplays(r)
  })

  test('clean twin: a guarded report confirms nothing and reopens nothing', async () => {
    const r = await proveOnForks({ ...round, script: singleRoute(null), guard: 'decoded_path' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.counters[REOPENED], undefined, r.why)
    assertReplays(r)
  })

  test('her own report re-read in the window leaves the round closed: open policy, never confirmed', async () => {
    const r = await proveOnForks({ ...round, script: singleRoute(''), guard: 'none' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
    const refusals = Object.keys(r.counters).filter(k => k.includes('.authz_effect.refused.'))
    assert.deepEqual(refusals, [], r.why)
    assertReplays(r)
  })

  test('a round the core refuses keeps its own settlement and its replayable capsules', async () => {
    const r = await proveOnForks({ ...round, script: singleRoute('/comments'), guard: 'none' })
    const refused = 'coding_prove.authz.authz_effect.refused.in_fork_intervening_mutation'
    assert.ok((r.counters[refused] ?? 0) > 0, r.why)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
    assert.equal(r.out.confirmed, false, r.why)
    assert.ok(r.rows.length > 0, r.why)
    for (const { snapshot } of r.rows) assert.equal(snapshot.outcome, 'rejected', r.why)
    assertReplays(r)
  })
})
