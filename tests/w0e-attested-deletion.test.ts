import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { controlGapEffectOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  reachesClaim,
  wireReachabilityOf,
} from '../src/server/verify/policy-corroboration/probe-reachability.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ID = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
const ITEM = `/api/items/${ID}`
const OPEN = 'effect_policy_open'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'principal_a', tenant: 'tenant-a', role: 'member', token: 'fixture-a' },
  { handle: 'principal_b', tenant: 'tenant-a', role: 'owner', token: 'fixture-b' },
]

type Twin = 'deleted' | 'scoped' | 'rival_write' | 'own_row' | 'outranking_probe'
type Oracle = 'intra_tenant_rbac' | 'tenancy_canary'

async function prove(
  t: TestContext,
  twin: Twin,
  status = 404,
  oracle: Oracle = 'intra_tenant_rbac',
) {
  const reader = twin === 'own_row' ? 'principal_a' : 'principal_b'
  const personas =
    twin === 'outranking_probe'
      ? PERSONAS.map((p, i) => ({ ...p, role: i === 0 ? 'admin' : 'member' }))
      : PERSONAS
  let present = true
  let title = 'plan'
  const origin = await startJsonFixture(t, personas, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST' && url.pathname === '/api/jobs') return [201, { id: 'job-1' }]
    if (method === 'POST' && url.pathname === '/api/items') {
      title = String(json.title)
      return [201, { id: ID, title }]
    }
    if (url.pathname !== ITEM) return [404, { error: 'missing' }]
    if (actor === 'principal_a' && (reader !== actor || url.searchParams.has('check'))) {
      if (twin !== 'scoped') present = false
      return [status, { error: 'missing' }]
    }
    return present ? [200, { id: ID, title }] : [404, { error: 'missing' }]
  })
  const capture = loopbackKisCapture(t, origin, personas)
  const { host, counters } = loopbackProveHost(t, origin, personas, {
    kernelSnapshots: capture.port,
  })
  const tenancySetup = `await kovo.control('victimSetup', () => kovo.user('${reader}').fetch('/api/items', {
    method: 'POST', json: {title: kovo.mint('victimCanary')}
  }));`
  const script = `
    ${oracle === 'tenancy_canary' ? tenancySetup : ''}
    const read = () => kovo.user('${reader}').fetch('${ITEM}');
    await kovo.control('privilegedControl', read);
    await kovo.control('beforeRead', read);
    ${twin === 'rival_write' ? "await kovo.user('principal_b').fetch('/api/jobs', {method:'POST'});" : ''}
    await kovo.probe(() => kovo.user('principal_a').fetch('${ITEM}${twin === 'own_row' ? '?check=1' : ''}'));
    await kovo.control('afterRead', read);
  `
  const input = { oracle, script, ...(oracle === 'tenancy_canary' ? { mode: 'read' } : {}) }
  const { outcome, hostGap } = await host.runProofScriptDecisive(input)
  assert.equal(outcome.confirmed, false)
  assert.ok(hostGap, outcome.reasonCode ?? outcome.failedStage ?? 'expected recorded facts')
  const snapshot = captureHostGapSnapshot(hostGap, hostGap.custody)
  return { outcome, snapshot, counters }
}

function select(snapshot: KernelInputSnapshotV1) {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  assert.ok(probe)
  const { leads } = selectWireLeads({ rows: [{ id: 'deletion', snapshot }], confirmed: [] })
  return {
    reach: wireReachabilityOf(probe, snapshot),
    effect: controlGapEffectOf(snapshot, probe),
    leads,
  }
}

describe('advisory admission for an attested counterparty deletion', { concurrency: true }, () => {
  for (const status of [404, 500]) {
    test(`a counterparty's row disappears across a probe answered ${status}`, async t => {
      const { outcome, snapshot, counters } = await prove(t, 'deleted', status)
      assert.equal(outcome.reasonCode, OPEN)
      assert.equal(counters.get('coding_prove.rbac.attested_deletion'), 1)
      assert.equal(snapshot.outcome, 'rejected')
      const { reach, effect, leads } = select(snapshot)
      assert.deepEqual(reach, { kind: 'attested_deletion' })
      assert.equal(reachesClaim(reach, true), true)
      assert.equal(reachesClaim(reach, false), false)
      assert.deepEqual(effect, { kind: 'state_delta' })
      assert.equal(leads.length, 1)
      const [lead] = leads
      assert.ok(lead)
      const [intake] = selectUnifiedReviewCandidates(
        {
          leads: [storedLeadOf('run', lead)],
          witnessesOf: stored => leadWitnessesOf([leadWitness(stored, snapshot)]),
          settledChoices: new Map(),
          observedDenialsOf: () => [],
          authority: NO_RUN_AUTHORITY,
          effects: WIRE_ONLY,
          secrets: [],
          source: NO_SOURCE_FACTS,
        },
        hostDrawOf({ kind: 'seeded', seed: 1 }),
      )
      assert.equal(intake?.kind, 'review')
      assert.equal(intake.case.effect.kind, 'state_delta')
    })
  }

  for (const twin of ['scoped', 'rival_write', 'own_row', 'outranking_probe'] as const) {
    test(`rejects the ${twin} twin`, async t => {
      const { outcome, snapshot, counters } = await prove(t, twin)
      assert.notEqual(outcome.reasonCode, OPEN)
      assert.equal(counters.has('coding_prove.rbac.attested_deletion'), false)
      const { reach, effect, leads } = select(snapshot)
      assert.equal(reach.kind, 'unreached')
      assert.deepEqual(effect, { kind: 'none' })
      assert.equal(leads.length, 0)
    })
  }

  test('same-tenant tenancy standing leaves the deletion to policy review', async t => {
    const { outcome, snapshot, counters } = await prove(t, 'deleted', 404, 'tenancy_canary')
    assert.equal(outcome.reasonCode, OPEN)
    assert.equal(counters.get('coding_prove.tenancy.standing.effect_policy_open'), 1)
    assert.equal(select(snapshot).leads.length, 1)
  })

  test('rejects the same readback when it came from a different fork', async t => {
    const { snapshot } = await prove(t, 'deleted')
    const facts = snapshot.facts.map(f =>
      f.exchangeId === snapshot.claims.after
        ? { ...f, stateUniverse: { kind: 'fork', forkId: 'other-fork' } as const }
        : f,
    )
    const { reach, effect, leads } = select({ ...snapshot, facts })
    assert.equal(reach.kind, 'unreached')
    assert.deepEqual(effect, { kind: 'none' })
    assert.equal(leads.length, 0)
  })
})

/**
 * A member's `DELETE` answered 403 twice that removed the owner's item anyway, beside an older sibling. `siblingRead`: the
 * owner reads the sibling again at the end, the leg the refused-then-done kernel needs to rule out an expired collection.
 */
async function proveRefusedDelete(t: TestContext, siblingRead: boolean, lands = true) {
  const items = new Map<string, string>()
  const ids = ['i1', 'i2']
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST') {
      const id = ids[items.size]!
      items.set(id, String(json.title))
      return [201, { id, title: json.title }]
    }
    const id = url.pathname.split('/').at(-1)!
    if (method === 'DELETE') {
      if (lands) items.delete(id)
      return [403, { error: 'forbidden' }]
    }
    return items.has(id) ? [200, { id, title: items.get(id) }] : [404, { error: 'missing' }]
  })
  const { port } = loopbackKisCapture(t, origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: port })
  const script = `
    const owner = kovo.user('principal_b');
    const create = title => owner.fetch('/api/items', { method: 'POST', json: { title } });
    const read = id => owner.fetch('/api/items/' + id);
    const remove = () => kovo.user('principal_a').fetch('/api/items/i2', { method: 'DELETE' });
    await create(kovo.mint('mutationCanary'));
    await read('i1');
    await read('i1');
    await create(kovo.mint('mutationCanary'));
    await read('i2');
    await read('i2');
    await kovo.probe(remove);
    await remove();
    await kovo.control('afterRead', () => read('i2'));
    ${siblingRead ? "await read('i1');" : ''}
  `
  const outcome = await host.runProofScript({ oracle: 'intra_tenant_rbac', script })
  return { outcome, counters, dump: JSON.stringify({ outcome, counters: [...counters] }) }
}

describe('a refused DELETE that landed: the kernel judges it before policy review', () => {
  const ATTESTED = 'coding_prove.rbac.attested_deletion'

  // The host's own anonymous `DELETE` precedes a tagged one, so the kernel still refuses this live window. The confirming
  // twin is pinned at the settlement in `prove-rbac-refused-then-done-reroute.test.ts`.
  test('the live host asks the kernel first; its reject leaves the deletion to policy review', async t => {
    const { outcome, counters, dump } = await proveRefusedDelete(t, true)
    assert.equal(outcome.confirmed, false, dump)
    assert.equal(outcome.reasonCode, OPEN, dump)
    assert.match(String(outcome.hint), / refused_then_done=\w+/, dump)
    assert.equal(counters.get(ATTESTED), 1, dump)
  })

  test('the same round without the sibling leg stays open on its attested deletion', async t => {
    const { outcome, counters, dump } = await proveRefusedDelete(t, false)
    assert.equal(outcome.confirmed, false, dump)
    assert.equal(outcome.reasonCode, OPEN, dump)
    assert.equal(counters.get(ATTESTED), 1, dump)
  })

  test('clean twin: a refusal that held neither confirms nor stays open', async t => {
    const { outcome, counters, dump } = await proveRefusedDelete(t, true, false)
    assert.equal(outcome.confirmed, false, dump)
    assert.notEqual(outcome.reasonCode, OPEN, dump)
    assert.equal(counters.has(ATTESTED), false, dump)
  })
})
