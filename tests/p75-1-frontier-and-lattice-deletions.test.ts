/**
 * What a failed attempt may not close (Rung 1, `$0`, no internal mocks):
 *   - an operation with a proof family still open keeps its place, however often it was proved;
 *   - an operation answered only by a redirect prints where the redirect pointed;
 *   - an absent canary shows the target safe only when its owner was served it by the very same request. Any other probe is
 *     a defect of its own attempt: it vetoes no sibling and leaves `authz` open.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { NonceReflection } from '../src/server/core/coverage/nonce-reflection.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProbedInput } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { refutationOf } from '../src/server/verify/leads/lead-refutation.ts'
import {
  classifyKernelRejectCode,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { CANARY_ABSENT, ORIGIN, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['ada', 'bob'].map(id => ({ id, authenticated: true })),
  })
  let n = 0
  const spelled = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { origin: ORIGIN, method, path }
  }
  return {
    ledger,
    answer: (op: string, persona: string, status: number, to: string | null = null) => {
      const id = `x${++n}`
      const by = {
        persona,
        authenticated: true,
        status,
        locationTemplate: to,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
      const at = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
      const universe = { kind: 'canonical' } as const
      const out = ledger.recordExchange({ ...spelled(op), ...by, ...at, universe })
      assert.equal(out.kind, 'recorded')
    },
    judge: (
      op: string,
      persona: string,
      reasonCode: string,
      over: {
        oracle?: string
        nonceReflection?: NonceReflection
        probedInput?: ProbedInput
      } = {},
    ) => {
      const verdict = { kind: 'kernel_judged', outcome: 'open' } as const
      const proof = { oracle: 'tenancy_canary', persona, verdict, reasonCode, ...over }
      assert.equal(
        ledger.recordProve({
          attestedOwners: [],
          wireObservedServedIdParams: [],
          ...spelled(op),
          ...proof,
        }).kind,
        'recorded',
      )
    },
    source: (op: string) => {
      const { method, path } = spelled(op)
      adapter.declareSource([{ method, pathTemplate: path }])
    },
    /** Each open row as `kovo-board open` prints it: its operation, then its facts. */
    rows: () =>
      adapter.frontier().map(item => {
        const [, name = '', , ...facts] = renderFrontierItem(item, { kind: 'open' }).split('\t')
        return { op: name.replace(` @${ORIGIN}`, ''), facts }
      }),
  }
}

describe('the frontier', () => {
  it('keeps an operation in its place after a failed attempt', () => {
    const s = surface()
    for (const persona of ['ada', 'bob']) s.answer('GET /shared/7', persona, 200)
    s.answer('POST /drafts', 'ada', 201)
    s.answer('GET /mine', 'ada', 200)
    s.source('GET /unsent')
    const order = ['GET /shared/:id', 'POST /drafts', 'GET /mine', 'GET /unsent']
    assert.deepEqual(
      s.rows().map(r => r.op),
      order,
    )
    s.judge('GET /shared/7', 'bob', 'same_principal')
    s.judge('POST /drafts', 'ada', 'same_principal')
    const rows = s.rows()
    assert.deepEqual(
      rows.map(r => r.op),
      order,
    )
    const every = 'outstanding=authz,input_execution,header_contract'
    for (const [i, outstanding] of [`${every},disclosure`, every].entries()) {
      const row = rows[i]!
      assert.ok(row.facts.includes('proveAttempts=1'), row.op)
      assert.ok(row.facts.includes(outstanding), row.op)
    }
  })

  it('prints the raw target of a redirect, whatever it is', () => {
    const s = surface()
    s.answer('GET /mine', 'ada', 200)
    s.answer('GET /old', 'ada', 302, '/new')
    s.source('POST /unsent')
    s.answer('POST /orders', 'ada', 302, '/orders/:id')
    s.answer('POST /gate', 'ada', 302, '/login')
    s.answer('POST /bare', 'ada', 303)
    const rows = s.rows()
    assert.deepEqual(
      rows.map(r => r.op),
      ['GET /mine', 'GET /old', 'POST /unsent', 'POST /orders', 'POST /gate', 'POST /bare'],
    )
    const targets = rows.map(r => r.facts.filter(f => f.startsWith('redirectsTo=')))
    assert.deepEqual(targets, [
      ...[[], ['redirectsTo=/new'], []],
      ...[['redirectsTo=/orders/:id'], ['redirectsTo=/login'], []],
    ])
  })
})

const CANARY = 'kovo-owner-canary-77c0d1e2'

/** SYNTHETIC: a member's served `GET path` that lacks the owner's canary, beside `sighting`, which shows it. */
function absent(path: string, sighting: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  const round = publicObject(path)
  const [probe] = round.facts
  assert.ok(probe)
  const { responseJson: _, ...request } = probe
  const owner: KisFact = {
    ...{ ...request, exchangeId: 'owner', seq: 1, actorPersona: 'owner_b', actorTenant: 'team-b' },
    responseBody: JSON.stringify({ id: 7, note: CANARY }),
    ...sighting,
  }
  return {
    ...{ ...round, oracle: 'tenancy_canary', reasonCode: CANARY_ABSENT },
    facts: [owner, { ...probe, seq: 5 }],
    claims: { ...round.claims, transcript: ['p'], victimCanary: CANARY },
  }
}
const refutes = (s: KernelInputSnapshotV1) =>
  refutationOf(s, classifyKernelRejectCode(CANARY_ABSENT), CANARY_ABSENT, 'none')

describe('an absent canary', () => {
  it('shows the target safe when the owner was served it by the same request', () => {
    const snapshot = absent('/api/notes/7')
    assert.deepEqual(refutes(snapshot), { reach: 'own_oracle', alone: true })
    assert.equal(vetoesOf(snapshot).length, 1)
  })

  it('is a defect of its own attempt when nothing shows that the probe selected that object', () => {
    const inOrg = { path: '/api/orgs/7/notes' }
    const created = { method: 'POST', path: '/api/notes', status: 201 }
    const unclaimed = absent('/api/notes/7')
    const { victimCanary: _, ...claims } = unclaimed.claims
    for (const [why, snapshot] of [
      ['the owner saw it only in the create echo', absent('/api/notes/7', created)],
      ['another id', absent('/api/notes/8', { path: '/api/notes/7' })],
      ['the same id in another collection', absent('/api/orgs/7', inOrg)],
      ['the owner was served it only after the probe', absent('/api/notes/7', { seq: 9 })],
      ['an unordered sighting', absent('/api/notes/7', { seq: null })],
      ['a refused owner', absent('/api/notes/7', { status: 403 })],
      ['no canary in the owner answer', absent('/api/notes/7', { responseBody: '{"id":7}' })],
      ['the prober itself', absent('/api/notes/7', { actorPersona: 'member_a' })],
      ['an anonymous reader', absent('/api/notes/7', { actorPersona: null, isAnonymous: true })],
      ['another origin', absent('/api/notes/7', { origin: 'http://app-b.test' })],
      ['no claimed canary', { ...unclaimed, claims }],
    ] as const) {
      assert.deepEqual(refutes(snapshot), { reach: 'none', alone: false }, why)
      assert.deepEqual(vetoesOf(snapshot), [], why)
    }
  })

  it('reads the mint ledger of a capsule that claims no canary, and no seed the wire leaves open', () => {
    const claimed = absent('/api/notes/7')
    const { victimCanary: _, ...claims } = claimed.claims
    const seed = {
      ...{ value: CANARY, purpose: 'victim_seed', ownerPersona: 'owner_b', ownerTenant: 'team-b' },
      ...{ mintedInExchangeId: null, mintedSeq: null },
    }
    const other = { ...seed, value: 'kovo-owner-canary-5b20de91' }
    const ledger = { ...claimed, claims, canaries: [seed] }
    const elsewhere = absent('/api/notes/8', { path: '/api/notes/7' })
    const showing = ledger.facts.map(f =>
      f.exchangeId === claims.probe ? { ...f, responseBody: JSON.stringify(other) } : f,
    )
    assert.deepEqual(refutes(ledger), { reach: 'own_oracle', alone: true })
    assert.deepEqual(refutes({ ...ledger, canaries: [other, seed] }), refutes(ledger))
    for (const [why, snapshot] of [
      ['another object', { ...ledger, facts: elsewhere.facts }],
      ['a seed of the prober', { ...ledger, canaries: [{ ...seed, ownerPersona: 'member_a' }] }],
      ['another purpose', { ...ledger, canaries: [{ ...seed, purpose: 'authz_host_mint' }] }],
      ['another seed shown', { ...ledger, facts: showing, canaries: [seed, other] }],
    ] as const) {
      assert.deepEqual(refutes(snapshot), { reach: 'none', alone: false }, why)
      assert.deepEqual(vetoesOf(snapshot), [], why)
    }
  })

  it('settles no authz coverage by its code alone; a safe answer still does', () => {
    assert.equal(refutedReadingOf(CANARY_ABSENT), 'attempt_defect')
    assert.equal(refutedReadingOf(CANARY_ABSENT, 'owner_object'), 'target_safe')
    assert.equal(refutedReadingOf('same_principal', 'owner_object'), 'attempt_defect')
    const outstandingAfter = (reasonCode: string) => {
      const s = surface()
      s.answer('GET /notes/7', 'bob', 200)
      s.judge('GET /notes/7', 'bob', reasonCode)
      return s.rows()[0]?.facts.find(f => f.startsWith('outstanding='))
    }
    assert.equal(
      outstandingAfter(CANARY_ABSENT),
      'outstanding=authz,input_execution,header_contract,disclosure',
    )
    assert.equal(
      outstandingAfter('public_resource'),
      'outstanding=input_execution,header_contract,disclosure',
    )
  })

  it('an uninvoked browser binding tests its parameter only on a page rendered without the nonce', () => {
    const testedAfter = (nonceReflection?: NonceReflection) => {
      const s = surface()
      s.answer('GET /notes/7', 'bob', 200)
      const named = s.ledger.identityOf({ origin: ORIGIN, method: 'GET', path: '/notes/7' })
      assert.ok(named.kind === 'identified')
      s.ledger.recordParamSlots(named.identity.key, [{ name: 'q', location: 'query' }])
      const fact = nonceReflection === undefined ? {} : { nonceReflection }
      s.judge('GET /notes/7', 'bob', 'binding_not_invoked', {
        ...{ oracle: 'xss_reflected', ...fact },
        probedInput: { kind: 'params', params: [{ plane: 'query', name: 'q' }] },
      })
      // A resumed run reads the same fact back out of its checkpoint.
      const read = parseSurfaceCheckpoint(
        JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))),
      )
      assert.ok(read.kind === 'loaded', read.kind)
      const [proof] = read.surface.operations.flatMap(o => o.proofs)
      assert.equal(proof?.nonceReflection, nonceReflection)
      const facts = s.rows()[0]?.facts ?? []
      assert.ok(facts.includes('outstanding=authz,input_execution,header_contract,disclosure'))
      return facts.find(f => /^(testedBy|unsentParams)=/.test(f))
    }
    assert.equal(testedAfter('absent'), 'testedBy=xss_reflected(query:q)')
    assert.equal(testedAfter('live_markup'), 'unsentParams=query:q')
    assert.equal(testedAfter(), 'unsentParams=query:q')
  })
})
