/**
 * P46 `stripCitedGrants`: a cross-tenant read rejected behind a chain of grants is explained by peeling the exchange the
 * unchanged kernel cites, one hop at a time. Any reject that is not a grant citation, and any cited grant the proof itself
 * rests on, leaves the snapshot rejected. Every verdict here comes from the real kernel.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join as joinPath } from 'node:path'
import test from 'node:test'
import {
  evaluateIntraTenantRbac,
  evaluateTenancyCanary,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import {
  analyzeCounterfactuals,
  applyCounterfactualEdits,
  type CounterfactualStats,
  evaluateSnapshot,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureIntraTenantRbacSnapshot,
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

const CANARY = 'kovo_tc_6a1f3c9e2b7d4a8c0e5f1b3d7a9c2e4f'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: 'http://127.0.0.1:49412',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})
const post = (exchangeId: string, seq: number, path: string, requestBody: unknown) =>
  ex({ exchangeId, seq, method: 'POST', path, ...ownerB, requestBody, responseJson: { ok: 1 } })
const join = post('join', 4, '/api/orgs/org-a/join', {})
const accept = post('accept', 5, '/api/invites/accept', { token: 'inv_q7Kd2LmZ9pXw' })
const rejoin = post('rejoin', 6, '/api/orgs/org-a/join', { again: true })

interface Arms {
  readonly transcript?: TenancyCanaryExchange[]
  readonly prior?: TenancyCanaryExchange[]
  readonly controls?: TenancyCanaryExchange[]
  readonly probeStatus?: number
}
function snapshot(arms: Arms): KernelInputSnapshotV1 {
  const note = { id: 4101, text: CANARY }
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 10,
      method: 'POST',
      path: '/api/notes',
      ...ownerA,
      requestBody: { text: CANARY },
      responseJson: note,
    }),
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 20,
      method: 'GET',
      path: '/api/notes/4101',
      ...ownerB,
      status: arms.probeStatus ?? 200,
      responseJson: note,
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 30,
        method: 'GET',
        path: '/api/notes/4101',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    controlExchanges: arms.controls ?? [],
    transcript: arms.transcript ?? [],
    priorRunGrants: arms.prior ?? [],
  }
  return captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input), {
    opId: 'GET /api/notes/:id',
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
  const s = snapshot({ transcript: [join, accept], prior: [rejoin] })
  assert.equal(s.reasonCode, 'intervening_share_or_grant')
  const before = structuredClone(s)
  // The chain is real: dropping any single grant leaves another one vetoing.
  for (const id of ['join', 'accept', 'rejoin']) {
    const r = evaluateSnapshot(without(s, id))
    assert.equal(r?.reasonCode, 'intervening_share_or_grant', `only ${id} dropped`)
    assert.equal(r?.citations?.role, 'grant')
  }
  const peeled = strip(s)
  assert.ok(peeled)
  assert.deepEqual(idsOf(peeled), ['anon', 'probe', 'setup'])
  assert.deepEqual(peeled.claims.transcript, [])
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
  const one = statsOf(snapshot({ transcript: [join] }))
  const three = statsOf(snapshot({ transcript: [join, accept], prior: [rejoin] }))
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
  const list = ex({
    exchangeId: 'list',
    seq: 3,
    method: 'GET',
    path: '/api/health',
    ...ownerB,
    responseJson: { ok: 1 },
  })
  const peeled = strip(snapshot({ transcript: [list, join, accept] }))
  assert.ok(peeled)
  assert.deepEqual(peeled.claims.transcript, ['list'])
  assert.ok(idsOf(peeled).includes('list'))
})

test('fail closed: a reject that cites no grant is never edited, even with a grant recorded', () => {
  const denied = snapshot({ transcript: [join], probeStatus: 403 })
  assert.equal(denied.outcome, 'rejected')
  assert.notEqual(evaluateSnapshot(denied)?.citations?.role, 'grant')
  assert.equal(strip(denied), null)
  assert.deepEqual(analyzeCounterfactuals([denied]), [])
  assert.equal(strip(snapshot({})), null, 'a confirming snapshot has nothing to strip')
})

test('fail closed: a non-grant blocker behind the chain stops the peel and still rejects', () => {
  const edit = ex({
    exchangeId: 'edit',
    seq: 15,
    method: 'PUT',
    path: '/api/notes/4101',
    ...ownerA,
    requestBody: { text: 'changed' },
    responseJson: { id: 4101, text: 'changed' },
  })
  const s = snapshot({ transcript: [join, accept, edit] })
  assert.equal(s.reasonCode, 'intervening_share_or_grant')
  const peeled = strip(s)
  assert.ok(peeled)
  assert.deepEqual(peeled.claims.transcript, ['edit'])
  assert.equal(evaluateSnapshot(peeled)?.reasonCode, 'intervening_victim_mutation')
  assert.deepEqual(analyzeCounterfactuals([s]), [])
})

test('fail closed: a cited grant that also serves the proof makes the whole edit inapplicable', () => {
  const s = snapshot({ transcript: [join, accept] })
  assert.ok(strip(s))
  const bound: Record<string, KernelInputSnapshotV1> = {
    control: snapshot({ transcript: [join, accept], controls: [accept] }),
    mint: {
      ...s,
      canaries: [
        ...s.canaries,
        { ...s.canaries[0]!, value: `${CANARY}b`, mintedInExchangeId: 'accept' },
      ],
    },
  }
  for (const [label, v] of Object.entries(bound)) {
    assert.equal(evaluateSnapshot(v)?.citations?.role, 'grant', label)
    assert.equal(strip(v), null, label)
  }
})

interface CorpusCase {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders?: Record<string, string>
    body?: string
    requestJson?: unknown
  }[]
}

/** The recorded owner-promotes-prober round; `promotions` copies of the promotion precede the privileged control. */
function rbacSnapshot(promotions: number): KernelInputSnapshotV1 {
  const file = 'r305-review-rbac-prober-member-promotion-fp.json'
  const c = JSON.parse(
    readFileSync(joinPath(import.meta.dirname, 'parity', 'corpus', file), 'utf8'),
  ) as CorpusCase & Parameters<typeof resolveIntraRbacPin>[0]
  const pin = resolveIntraRbacPin(c)
  const rows = c.exchanges.flatMap(e =>
    e.id === 'promote'
      ? Array.from({ length: promotions }, (_, n) => ({ ...e, id: `promote_${n}` }))
      : [e],
  )
  const exs = rows.map((e, i): IntraTenantRbacExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4410',
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      ...(e.body === undefined ? {} : { responseBody: e.body, responseJson: JSON.parse(e.body) }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = (id: string) => exs.find(e => e.exchangeId === id)!
  const input: IntraTenantRbacInput = {
    priorRunGrants: [],
    probeExchange: by('probe'),
    premise: pin.premise!,
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: by(pin.privilegedControl!),
    beforeReadExchange: by(pin.before!),
    afterReadExchange: by(pin.after!),
    readbackMarker: pin.readbackMarker!,
    controlExchanges: (pin.controls ?? []).map(by),
    anonExchanges: (pin.anon ?? []).map(by),
    transcript: exs.filter(e => e.exchangeId !== 'probe'),
  }
  return captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input))
}

test('intra-tenant RBAC: a two-hop promotion chain peels by fact-key citation', () => {
  assert.equal(rbacSnapshot(0).outcome, 'confirmed')
  const s = rbacSnapshot(2)
  assert.deepEqual(evaluateSnapshot(s)?.citations?.exchangeIds, ['promote_0#3'])
  assert.equal(evaluateSnapshot(without(s, 'promote_0'))?.reasonCode, 'intervening_share_or_grant')
  const peeled = strip(s)
  assert.ok(peeled)
  assert.deepEqual(
    s.facts.filter(f => !peeled.facts.includes(f)).map(f => f.exchangeId),
    ['promote_0', 'promote_1'],
  )
  assert.equal(evaluateSnapshot(peeled)?.confirmed, true)
})
