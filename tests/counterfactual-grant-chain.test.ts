/**
 * P46 `stripCitedGrants`: an anonymous read rejected behind a chain of grants is explained by peeling the exchange the
 * unchanged kernel cites, one hop at a time. Any reject that is not a grant citation, and any cited grant the proof itself
 * rests on, leaves the snapshot rejected. Every verdict here comes from the real kernel.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  analyzeCounterfactuals,
  applyCounterfactualEdits,
  type CounterfactualStats,
  evaluateSnapshot,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { anonymousReadRound } from './helpers/anonymous-read-round.ts'

const ownerPost = (exchangeId: string, seq: number, path: string, requestBody: unknown) => ({
  ...anonymousReadRound().victimSetupExchange!,
  ...{ exchangeId, seq, path, status: 200 },
  requestBody: JSON.stringify(requestBody),
  responseBody: '{"ok":1}',
  responseJson: { ok: 1 },
})
const SHARE = '/api/items/n2048/share'
const share = ownerPost('share', 3, SHARE, { subject: 'anyone' })
const publish = ownerPost('publish', 4, SHARE, { subject: 'anyone', role: 'viewer' })
const early = ownerPost('early', 1, SHARE, { subject: 'anyone', role: 'editor' })
const ROUND = ['anon_setup', 'prb', 'setup', 'tenant_b_read']

interface Arms {
  readonly transcript?: TenancyCanaryExchange[]
  readonly prior?: TenancyCanaryExchange[]
  readonly controls?: TenancyCanaryExchange[]
  readonly refused?: boolean
}
/** The confirming anonymous read with owner grants recorded inside its window and earlier in the run. */
function snapshot(arms: Arms): KernelInputSnapshotV1 {
  const base = anonymousReadRound({
    setup: { seq: 2 },
    anon_setup: { seq: 6 },
    tenant_b_read: { seq: 7 },
    prb: {
      seq: 8,
      ...(arms.refused
        ? { status: 401, responseJson: { error: 'no' }, responseBody: '{"error":"no"}' }
        : {}),
    },
  })
  const input: TenancyCanaryInput = {
    ...base,
    controlExchanges: [...(base.controlExchanges ?? []), ...(arms.controls ?? [])],
    transcript: [...(base.transcript ?? []), ...(arms.transcript ?? [])],
    priorRunGrants: arms.prior ?? [],
  }
  return captureTenancyCanarySnapshot(input, evaluateAnonymousPrivateRead(input), {
    opId: 'GET /api/items/:id',
  })
}
const strip = (s: KernelInputSnapshotV1) => applyCounterfactualEdits(s, ['stripCitedGrants'])
const idsOf = (s: KernelInputSnapshotV1) => s.facts.map(f => f.exchangeId).sort()
const without = (s: KernelInputSnapshotV1, id: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.filter(f => f.exchangeId !== id),
  claims: {
    ...s.claims,
    transcript: s.claims.transcript?.filter(x => x !== id) ?? null,
    priorRunGrants: (s.claims.priorRunGrants ?? []).filter(x => x !== id),
  },
})

test('a three-hop grant chain spanning the window and earlier rounds peels to a confirming variant', () => {
  const s = snapshot({ transcript: [share, publish], prior: [early] })
  assert.equal(s.reasonCode, 'intervening_share_or_grant')
  const before = structuredClone(s)
  // The chain is real: dropping any single grant leaves another one vetoing.
  for (const id of ['share', 'publish', 'early']) {
    const r = evaluateSnapshot(without(s, id))
    assert.equal(r?.reasonCode, 'intervening_share_or_grant', `only ${id} dropped`)
    assert.equal(r?.citations?.role, 'grant')
  }
  const peeled = strip(s)
  assert.ok(peeled)
  assert.deepEqual(idsOf(peeled), ROUND)
  assert.deepEqual(peeled.claims.transcript, ['anon_setup', 'tenant_b_read'])
  assert.deepEqual(peeled.claims.priorRunGrants, [])
  assert.equal(evaluateSnapshot(peeled)?.confirmed, true)
  assert.deepEqual(s, before, 'the captured snapshot is never mutated')
})

test('the solver reports the chain as one minimal single-edit unlock and counts every peel evaluation', () => {
  const statsOf = (s: KernelInputSnapshotV1) => {
    let stats: CounterfactualStats | undefined
    const unlocks = analyzeCounterfactuals([s], x => (stats = x))
    assert.ok(stats)
    return { unlocks, stats }
  }
  const one = statsOf(snapshot({ transcript: [share] }))
  const three = statsOf(snapshot({ transcript: [share, publish], prior: [early] }))
  for (const { unlocks, stats } of [one, three]) {
    assert.deepEqual(
      unlocks.map(u => [u.editSet, u.unlockedCount, u.byOriginalReason]),
      [[['stripCitedGrants'], 1, { intervening_share_or_grant: 1 }]],
    )
    assert.deepEqual(unlocks[0]!.candidateBypassPins, [
      {
        editSet: ['stripCitedGrants'],
        droppedEdit: 'stripCitedGrants',
        expectedConfirmed: false,
      },
    ])
    assert.equal(stats.unexplained, 0)
  }
  assert.equal(three.stats.kernelEvaluations - one.stats.kernelEvaluations, 2)
})

test('an uncited exchange beside the chain is kept', () => {
  const list: TenancyCanaryExchange = {
    ...ownerPost('list', 5, '/api/health', undefined),
    method: 'GET',
    requestBody: undefined,
  }
  const peeled = strip(snapshot({ transcript: [list, share, publish] }))
  assert.ok(peeled)
  assert.deepEqual(peeled.claims.transcript, ['anon_setup', 'tenant_b_read', 'list'])
  assert.ok(idsOf(peeled).includes('list'))
})

test('fail closed: a reject that cites no grant is never edited, even with a grant recorded', () => {
  const denied = snapshot({ transcript: [share], refused: true })
  assert.equal(denied.outcome, 'rejected')
  assert.notEqual(evaluateSnapshot(denied)?.citations?.role, 'grant')
  assert.equal(strip(denied), null)
  assert.deepEqual(analyzeCounterfactuals([denied]), [])
  assert.equal(strip(snapshot({})), null, 'a confirming snapshot has nothing to strip')
})

test('fail closed: a non-grant blocker behind the chain stops the peel and still rejects', () => {
  const edit = { ...ownerPost('edit', 5, '/api/items/n2048', { title: 'changed' }), method: 'PUT' }
  const s = snapshot({ transcript: [share, publish, edit] })
  assert.equal(s.reasonCode, 'intervening_share_or_grant')
  const peeled = strip(s)
  assert.ok(peeled)
  assert.deepEqual(peeled.claims.transcript, ['anon_setup', 'tenant_b_read', 'edit'])
  assert.equal(evaluateSnapshot(peeled)?.reasonCode, 'intervening_victim_mutation')
  assert.deepEqual(analyzeCounterfactuals([s]), [])
})

test('fail closed: a cited grant that also serves the proof makes the whole edit inapplicable', () => {
  const s = snapshot({ transcript: [share, publish] })
  assert.ok(strip(s))
  const bound: Record<string, KernelInputSnapshotV1> = {
    control: snapshot({ transcript: [share, publish], controls: [publish] }),
    mint: {
      ...s,
      canaries: [
        ...s.canaries,
        { ...s.canaries[0]!, value: `${s.canaries[0]!.value}b`, mintedInExchangeId: 'publish' },
      ],
    },
  }
  for (const [label, v] of Object.entries(bound)) {
    assert.equal(evaluateSnapshot(v)?.citations?.role, 'grant', label)
    assert.equal(strip(v), null, label)
  }
})
