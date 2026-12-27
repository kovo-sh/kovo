/**
 * Rung-1 (<5s, $0, real 127.0.0.1 apps through the production broker and prove host) pins of the settlement brokers:
 *   (1) a `kovo.fork` round settles on the fork its probe ran in: a cross-tenant read confirms with zero live hops and
 *       its enforcing twin never confirms; every fork is disposed with its round;
 *   (2) a failed fresh bracket leaves the round's slot assignment as it was, probe2's own pre-probe controls included;
 *   (3) a multipart write is re-bracketed with a fresh mint inside its structured body, or refused when no single mint
 *       occurrence names the leaf; the bracket is keyed on the write operation, never on the declared oracle, and a
 *       delete is never re-sent;
 *   (4) the anonymous control of a write is sent only with its canary leaf swapped, and never while the probe presents
 *       another principal's anti-forgery token the control jar cannot replace.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  liveSettlementBrokerPorts,
  type SettlementBrokerPorts,
  settlementBrokersOf,
} from '../src/server/verify/coding-prove/choreography/dischargers.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  bindRecordedEvidence,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'

// The loopback grant's lab opt-in: the broker admits the round's own writes to its 127.0.0.1 app.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string, tenant: string): LoopbackPersona => ({
  handle,
  tenant,
  role: 'member',
  token: `sess-${handle}-4b1f0c77d2`,
})
const PERSONAS = [
  persona('owner', 'tenant-a'),
  persona('attacker', 'tenant-b'),
  persona('peer', 'tenant-c'),
]
const DENIED: FixtureReply = [403, { error: 'forbidden' }]
const GOAL = { tactic: 'NeedFreshRebracket', code: 'c', rewitness: [], source: 'unsat' } as const

// ---------------------------------------------------------------------------------------------------------------
// (1) Round-lifetime fork
// ---------------------------------------------------------------------------------------------------------------

/** One universe of a notes app; `enforced`: only a note's owner (and never the other tenants) reads it. */
async function notesUniverse(t: TestContext, enforced: boolean) {
  const notes = new Map<string, { owner: string; note: string }>()
  const wire: string[] = []
  const reply = ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const id = url.pathname.split('/')[3]
    if (id === undefined) {
      if (method === 'GET') return [200, { items: [] }]
      const fresh = crypto.randomUUID()
      notes.set(fresh, { owner: actor, note: String(json['note']) })
      return [201, { id: fresh, note: json['note'] }]
    }
    const held = notes.get(id)
    const hidden = actor === 'peer' || (enforced && held?.owner !== actor)
    return held === undefined || hidden
      ? [404, { error: 'not_found' }]
      : [200, { id, note: held.note }]
  }
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const out = reply(req)
    wire.push(`${req.actor ?? 'anonymous'} ${req.method} ${out[0]}`)
    return out
  })
  return { origin, wire }
}

async function forkedRead(t: TestContext, enforced: boolean) {
  const live = await notesUniverse(t, enforced)
  const forks: Awaited<ReturnType<typeof notesUniverse>>[] = []
  const disposed: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const fork = await notesUniverse(t, enforced)
        forks.push(fork)
        const forkId = `kovo_fork_${String(forks.length).padStart(16, '0')}`
        const dispose = async () => void disposed.push(forkId)
        return {
          kind: 'forked',
          fork: {
            forkId,
            origin: fork.origin,
            fsSentinel: { kind: 'not_armed' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            dbSnapshots: NO_FORK_DB,
            dispose,
          },
        }
      },
    },
  }
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, { forkUniverse })
  const out = await host.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: `await kovo.fork(async () => {
      const planted = await kovo.user('owner').fetch('/api/notes', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
      const { id } = await planted.json()
      await kovo.prove({ setup: planted, probe: () => kovo.user('attacker').fetch('/api/notes/' + id) })
    })`,
    timeoutMs: 8_000,
  })
  return { out, live, forks, disposed, counters }
}

describe('(1) a kovo.fork round settles on the fork its probe ran in', () => {
  test('vulnerable: the host controls reach the fork and the round stays open, with no live hop', async t => {
    const { out, live, forks, disposed, counters } = await forkedRead(t, false)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(live.wire, [])
    assert.equal(forks.length, 1, 'one fork for the one round')
    for (const fork of forks)
      assert.ok(fork.wire.includes('anonymous GET 401'), fork.wire.join(', '))
    assert.equal(disposed.length, 1)
    assert.ok((counters.get('coding_prove.fork.settlement_hop_dialed') ?? 0) > 0)
  })

  test('clean twin: the enforcing app never confirms, and its fork is disposed too (0 FP)', async t => {
    const { out, live, forks, disposed } = await forkedRead(t, true)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
    assert.ok(forks[0]?.wire.includes('attacker GET 404'), forks[0]?.wire.join(', '))
    assert.deepEqual(live.wire, [])
    assert.equal(disposed.length, forks.length)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (2) - (4) The live brokers over one open round
// ---------------------------------------------------------------------------------------------------------------

const TARGET = '/api/records/7301'

const TENANCY_WRITE = { oracle: 'cross_tenant_write', mode: 'write' }

async function openRound(
  t: TestContext,
  route: (req: FixtureRequest) => FixtureReply,
  call: { readonly oracle: string; readonly mode?: string } = TENANCY_WRITE,
) {
  const wire: string[] = []
  const bodies: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const out = route(req)
    wire.push(`${req.actor ?? 'anonymous'} ${req.method} ${out[0]}`)
    bodies.push(JSON.stringify(req.json))
    return out
  })
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, PERSONAS, log))
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-round-custody',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(PERSONAS),
    send: recording.send,
  })
  const used = new Set<string>()
  const input = { ...call, args: {} }
  const { state } = openRoundSandbox(core, 1, 1, input, used, new Map(), [], PROOF_ROUND_IO, null)
  const send = (who: string, req: ProveHttpRequest) => dispatchExchange(core, state, who, req)
  const ports = liveSettlementBrokerPorts(core, state, used, input)
  const mint = () =>
    String(roundMintApi(core, state, used, 'write')('mutationCanary', { format: 'slug' }))
  const tags = () => state.exchanges.map(e => e.roleTag ?? '-')
  return { state, send, ports, mint, wire, bodies, tags }
}

const patch = (title: string, headers: Record<string, string> = {}): ProveHttpRequest => ({
  method: 'PATCH',
  url: TARGET,
  headers: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify({ title }),
})

test('(2) a failed probe2 leaves no pre-probe control tagged beside the restored probe', async t => {
  const round = await openRound(t, ({ actor, method }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'GET') return [200, { id: 7301, title: 'plan' }]
    return actor === 'attacker' ? [200, { id: 7301 }] : DENIED
  })
  await round.send('owner', { method: 'GET', url: TARGET, role: 'beforeRead' })
  // Bound after it was sent, so no pre-probe control rode it.
  const probe = await round.send('attacker', patch(round.mint()))
  const tagged = { ...probe, roleTag: 'probe' }
  round.state.exchanges[round.state.exchanges.indexOf(probe)] = tagged
  const before = round.tags()
  assert.deepEqual(before, ['beforeRead', 'probe'])
  /** The host pipeline sends probe2's controls for real; probe2's own transport then fails. */
  const ports: SettlementBrokerPorts = {
    ...round.ports,
    sendHop: async (who, req) => {
      const sent = await round.ports.sendHop(who, req)
      if (req.role !== 'probe') return sent
      round.state.exchanges.splice(round.state.exchanges.indexOf(sent), 1)
      throw new Error('socket closed')
    },
  }
  const out = await settlementBrokersOf(round.state, ports, { spent: false }).freshRebracket()(GOAL)
  assert.equal(out.kind, 'unavailable', JSON.stringify(out))
  assert.ok(round.wire.includes('anonymous PATCH 401'), round.wire.join(', '))
  assert.deepEqual(round.tags().slice(0, 2), before)
  assert.ok(
    round
      .tags()
      .slice(2)
      .every(tag => tag === '-'),
    round.tags().join(', '),
  )
  assert.equal(round.state.exchanges[1], tagged)
})

describe('(3) the fresh bracket of a multipart write', () => {
  async function rebracket(t: TestContext, valuesOf: (plaintext: string) => readonly string[]) {
    const round = await openRound(t, () => [200, { id: 7301 }])
    await round.send('owner', { method: 'GET', url: TARGET, role: 'beforeRead' })
    round.mint()
    const [mint] = [...round.state.deltaMints.values()]
    if (mint?.kind !== 'string') assert.fail('a slug mint is a string delta')
    const sent = await round.send('attacker', { method: 'POST', url: TARGET })
    // SYNTHETIC: the loopback transport is text-only, so the recorded structured body is bound by hand.
    const multipartParts = [
      { name: 'owner', value: 'kept' },
      ...valuesOf(mint.value).map((value, i) => ({ name: `f${i}`, value })),
    ]
    const probe = { ...sent, roleTag: 'probe', wireRequestBody: { multipartParts } }
    round.state.exchanges[round.state.exchanges.indexOf(sent)] = probe
    const hops: ProveHttpRequest[] = []
    const ports: SettlementBrokerPorts = {
      ...round.ports,
      sendHop: async (who, req) => {
        hops.push(req)
        return req.role === 'probe' ? probe : round.ports.sendHop(who, req)
      },
    }
    const out = await settlementBrokersOf(round.state, ports, { spent: false }).freshRebracket()(
      GOAL,
    )
    return { out, hops, old: mint.value }
  }

  test('one mint leaf: probe2 carries a fresh mint in the same part, every other part verbatim', async t => {
    const { out, hops, old } = await rebracket(t, m => [m])
    assert.deepEqual(out, { kind: 'sent' })
    const probe2 = hops.at(-1)!
    assert.equal(probe2.body, undefined, 'never beside a text transcript')
    const [owner, title] = probe2.multipartParts!
    assert.deepEqual(owner, { name: 'owner', value: 'kept' })
    assert.equal(title!.name, 'f0')
    assert.ok(title!.value && !title!.value.includes(old))
  })

  test('no mint, or one repeated: nothing is sent', async t => {
    for (const [values, reason] of [
      [() => ['plain'], 'mint_free_write_replay_idempotent'],
      [(m: string) => [m, m], 'delta_mint_ambiguous'],
    ] as const) {
      const { out, hops } = await rebracket(t, values)
      assert.deepEqual(out, { kind: 'unavailable', reason })
      assert.deepEqual(hops, [])
    }
  })
})

describe('(3) the fresh bracket is keyed on the operation, not the declared oracle', () => {
  const bracket = async (
    t: TestContext,
    call: { readonly oracle: string; readonly mode?: string },
    reqOf: (mint: string) => ProveHttpRequest,
  ) => {
    const round = await openRound(t, () => [200, { id: 7301, title: 'plan' }], call)
    await round.send('owner', { method: 'GET', url: TARGET, role: 'beforeRead' })
    const sent = await round.send('attacker', reqOf(round.mint()))
    round.state.exchanges[round.state.exchanges.indexOf(sent)] = { ...sent, roleTag: 'probe' }
    const out = await settlementBrokersOf(round.state, round.ports, {
      spent: false,
    }).freshRebracket()(GOAL)
    return { out, wire: round.wire }
  }
  const probes = (wire: readonly string[], method: string) =>
    wire.filter(w => w.startsWith(`attacker ${method}`)).length

  test('a role-boundary write is re-sent once with a fresh mint', async t => {
    const { out, wire } = await bracket(t, { oracle: 'intra_tenant_rbac' }, patch)
    assert.deepEqual(out, { kind: 'sent' })
    assert.equal(probes(wire, 'PATCH'), 2, wire.join(', '))
  })

  test('a delete is never re-sent, whatever oracle or transport declares it', async t => {
    for (const [call, reqOf] of [
      [TENANCY_WRITE, (m: string) => ({ ...patch(m), method: 'DELETE' })],
      [{ oracle: 'cross_tenant_write', mode: 'delete' }, patch],
      [{ oracle: 'intra_tenant_rbac' }, (m: string) => ({ ...patch(m), method: 'DELETE' })],
    ] as const) {
      const { out, wire } = await bracket(t, call, reqOf)
      assert.deepEqual(out, { kind: 'unavailable', reason: 'delete_never_resent' })
      assert.equal(probes(wire, 'DELETE') + probes(wire, 'PATCH'), 1, wire.join(', '))
    }
  })
})

describe('(4) NeedAnonControl custody of a write probe', () => {
  const app = ({ actor, method }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    return method === 'GET'
      ? [200, { id: 7301 }, { 'x-csrf-token': 'tok-attacker-5521' }]
      : [200, { id: 7301 }]
  }
  const anonWrites = (wire: readonly string[]) => wire.filter(w => w.startsWith('anonymous PATCH'))
  const discharge = (round: Awaited<ReturnType<typeof openRound>>) =>
    settlementBrokersOf(round.state, round.ports, { spent: false }).anonControl()({
      ...GOAL,
      tactic: 'NeedAnonControl',
    })

  test('the control carries a swapped canary, never the probe own value', async t => {
    const round = await openRound(t, app)
    const sent = await round.send('attacker', patch(round.mint()))
    round.state.exchanges[round.state.exchanges.indexOf(sent)] = { ...sent, roleTag: 'probe' }
    assert.deepEqual(await discharge(round), { kind: 'sent' })
    assert.deepEqual(anonWrites(round.wire), ['anonymous PATCH 401'])
    const [probe, control] = round.bodies.filter(b => b.includes('title'))
    assert.notEqual(control, probe)
  })

  test('a write with no canary leaf, and a delete, are never replayed', async t => {
    for (const [req, reason] of [
      [patch('plain'), 'write_canary_unswappable'],
      [{ method: 'DELETE', url: TARGET }, 'destructive_probe_never_replayed'],
    ] as const) {
      const round = await openRound(t, app)
      const sent = await round.send('attacker', req)
      round.state.exchanges[round.state.exchanges.indexOf(sent)] = { ...sent, roleTag: 'probe' }
      assert.deepEqual(await discharge(round), { kind: 'unavailable', reason })
      assert.ok(!round.wire.some(w => /^anonymous (PATCH|DELETE)/.test(w)), round.wire.join(', '))
    }
  })

  test('a probe presenting a harvested token the control jar cannot replace is never replayed', async t => {
    const round = await openRound(t, app)
    await round.send('attacker', { method: 'GET', url: TARGET })
    const token = { 'x-csrf-token': 'tok-attacker-5521' }
    const sent = await round.send('attacker', patch(round.mint(), token))
    round.state.exchanges[round.state.exchanges.indexOf(sent)] = { ...sent, roleTag: 'probe' }
    assert.deepEqual(await discharge(round), {
      kind: 'unavailable',
      reason: 'anti_forgery_unarmed',
    })
    assert.deepEqual(anonWrites(round.wire), [])
  })
})
