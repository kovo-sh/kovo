/**
 * On a forkable target no round changes a shared persona's own principal on the live target (`<5s`, `$0`, zero LLM).
 *
 * The regression: a proof round's `PATCH` elevated a shared persona on the live target while its revert ran in an
 * explore round, on a disposable fork, so the persona stayed elevated for the rest of the run. Real prove host, round
 * sandbox and broker self-principal ledger over one stateful loopback server per universe; the lab's fork checkout
 * (the container boundary) is the one scripted edge.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { pinCanonicalRound } from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { liveHopRefusalMessage } from '../src/server/protocol/live-hop-concern.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

const RUN = 'p0-live-seal'
const ID = {
  admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
  bob: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02',
} as const
const BOB = `/api/users/${ID.bob}`

/** One universe of the target: its own copy of each user's role, and every write it served. */
async function serveUniverse(t: TestContext) {
  const roles = new Map<string, string>([
    [ID.admin, 'admin'],
    [ID.bob, 'member'],
  ])
  const writes: string[] = []
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += String(chunk)))
    req.on('end', () => {
      const path = req.url ?? '/'
      const caller = ID[req.headers['x-as'] as keyof typeof ID]
      const id = path === '/api/me' ? caller : path.split('/').at(-1)!
      if (req.method !== 'GET') {
        writes.push(`${req.method} ${path}`)
        if (roles.has(id)) roles.set(id, (JSON.parse(body) as { role: string }).role)
      }
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ id, role: roles.get(id) ?? null }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, writes, bobRole: () => roles.get(ID.bob) }
}

type Lab = 'forkable' | 'unforkable' | 'checkout_throws'

async function labOf(t: TestContext, lab: Lab) {
  const live = await serveUniverse(t)
  const forks: Awaited<ReturnType<typeof serveUniverse>>[] = []
  const disposed: string[] = []
  const counters: string[] = []
  const custody = new PersonaAuthCustody()
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: lab === 'unforkable' ? refusedAtS0('engine_unforkable') : forkableAtS0,
      fork: async () => {
        if (lab === 'unforkable') return { kind: 'unavailable', reason: 'engine_unforkable' }
        if (lab === 'checkout_throws') throw new Error('container start failed')
        const fork = await serveUniverse(t)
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
  const opts: CodingProveHostOptions = {
    ...proveHostTestPorts(),
    forkUniverse,
    sessionEndingRounds: sessionEndingRoundsOver(custody, RUN),
    runId: RUN,
    targetOrigin: live.origin,
    personas: attestedPersonas([
      testProvePersona('admin', 'tenant-a', 'admin'),
      testProvePersona('bob', 'tenant-a'),
    ]),
    onCounter: name => void counters.push(name),
    // The wire edge: a real socket to the universe the hop's dial names; the broker's ledger learns from each answer.
    send: async (persona, req, signal) => {
      const { pathname } = new URL(req.url)
      const method = req.method ?? 'GET'
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? live.origin}${pathname}`, {
        ...{ method, signal, headers: { 'x-as': persona ?? '' } },
        ...(typeof req.body === 'string' ? { body: req.body } : {}),
      })
      const body = await res.text()
      custody.selfPrincipals.observe(
        {
          ...{ runKey: RUN, handle: persona ?? '', origin: live.origin },
          ...{ pathAndQuery: pathname, method, status: res.status },
        },
        { body, mediaType: 'application/json' },
        { event: () => assert.fail('no truncation') },
      )
      return { status: res.status, headers: Object.fromEntries(res.headers), body }
    },
  }
  const host = createCodingProveHost(opts)
  /** Both personas read who they are, on a fork when the lab has one: the ledger then attests their ids. */
  const identify = async () => {
    const script = `for (const p of ['admin', 'bob']) await kovo.user(p).fetch('/api/me')`
    const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
    assert.equal(out.ok, true, JSON.stringify(out.error))
  }
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'intra_tenant_rbac', script, timeoutMs: 4_000 })
  const refusals = () =>
    counters.filter(c => c === 'coding_prove.fork.live_principal_write_refused').length
  /** A proof round pinned to the live target, as one that opened a page first is. */
  const pinnedRound = () => {
    const core = buildProveHostCore(opts)
    const [io, ids] = [{ args: {} }, new Set<string>()]
    const { state } = openRoundSandbox(core, 1, 1, io, ids, new Map(), [], PROOF_ROUND_IO, null)
    pinCanonicalRound(state.fork)
    const send = (persona: string, url: string, method = 'GET', json: object = {}) =>
      dispatchExchange(core, state, persona, {
        ...{ url, method },
        ...(method === 'GET' ? {} : { json }),
      })
    return { send, role: (role: string) => send('admin', BOB, 'PATCH', { role }) }
  }
  return { live, forks, disposed, opts, host, identify, prove, refusals, pinnedRound }
}

const setRole = (role: string) =>
  `await kovo.user('admin').fetch('${BOB}', { method: 'PATCH', json: { role: '${role}' } })`

describe('a forkable target: a shared principal is never changed on the live target', () => {
  it('the PATCH of a proof round lands on its own fork, so no live revert is ever owed', async t => {
    const lab = await labOf(t, 'forkable')
    await lab.identify()
    const out = await lab.prove(setRole('admin'))
    assert.equal(out.confirmed, false)
    assert.ok(lab.forks.some(f => f.bobRole() === 'admin'))
    const revert = await lab.host.runExploreScript({ script: setRole('member'), timeoutMs: 4_000 })
    assert.equal(revert.ok, true, JSON.stringify(revert.error))
    assert.deepEqual(
      lab.live.writes,
      [],
      'the revert died with its fork; the live target owed none',
    )
    assert.equal(lab.live.bobRole(), 'member')
    assert.equal(lab.refusals(), 0)
  })

  it('inside kovo.fork the write and its revert share one fork, and the live target sees neither', async t => {
    const lab = await labOf(t, 'forkable')
    await lab.identify()
    await lab.prove(`await kovo.fork(async () => { ${setRole('admin')}; ${setRole('member')} })`)
    const written = lab.forks.filter(f => f.writes.length > 0)
    assert.ok(written.length > 0, 'the probe ran')
    for (const fork of written) assert.ok(fork.writes.length >= 2 && fork.bobRole() === 'member')
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 0)
  })

  it("a run that never forked still refuses on its target's attestation, launching no fork to find out", async t => {
    const lab = await labOf(t, 'forkable')
    const round = lab.pinnedRound()
    for (const p of ['admin', 'bob']) await round.send(p, '/api/me')
    await assert.rejects(round.role('admin'), /fork_scope_unsupported.*kovo\.fork/)
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 1)
    assert.equal(lab.forks.length, 0)
  })

  it('a live page write naming the principal is refused by the same seal', async t => {
    const lab = await labOf(t, 'forkable')
    await lab.identify()
    const core = buildProveHostCore(lab.opts)
    const [io, ids] = [{ args: {} }, new Set<string>()]
    const { state } = openRoundSandbox(core, 1, 1, io, ids, new Map(), [], PROOF_ROUND_IO, null)
    pinCanonicalRound(state.fork)
    const pageWrite = (method: string) =>
      openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL).beforeSend({
        ...{ persona: 'admin', method, url: new URL(BOB, lab.live.origin) },
        ...{ headers: asRawCallerHeaders({}), body: { kind: 'none' } },
      })
    await assert.rejects(pageWrite('PATCH'), /fork_scope_unsupported/)
    await pageWrite('GET')
  })

  it("the prove-side seal tells the broker judge's refusal: one concern, one copy", async t => {
    const lab = await labOf(t, 'forkable')
    await lab.identify()
    const core = buildProveHostCore(lab.opts)
    const [io, ids] = [{ args: {} }, new Set<string>()]
    const { state } = openRoundSandbox(core, 1, 1, io, ids, new Map(), [], PROOF_ROUND_IO, null)
    pinCanonicalRound(state.fork)
    const recorder = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
    const send = recorder.beforeSend({
      ...{ persona: 'admin', method: 'PATCH', url: new URL(BOB, lab.live.origin) },
      ...{ headers: asRawCallerHeaders({}), body: { kind: 'none' } },
    })
    const broker = liveHopRefusalMessage('live_principal_write', 'script_http').slice(0, -1)
    await assert.rejects(send, (err: Error) =>
      err.message.startsWith(`fork_scope_unsupported — ${broker}. Usage:`),
    )
  })

  it('a checkout that breaks is no proof the target cannot fork: the write fails closed', async t => {
    const lab = await labOf(t, 'checkout_throws')
    await lab.identify()
    assert.match(JSON.stringify(await lab.prove(setRole('admin'))), /fork_unavailable/)
    await assert.rejects(lab.pinnedRound().role('admin'), /fork_scope_unsupported/)
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 1)
  })
})

describe('clean twins: the seal refuses nothing else', () => {
  it('a live write to a record that is no persona stays live and checks no fork out', async t => {
    const lab = await labOf(t, 'forkable')
    await lab.identify()
    const before = lab.forks.length
    await lab.pinnedRound().send('admin', '/api/notes/n-1', 'PATCH')
    assert.ok(lab.live.writes.includes('PATCH /api/notes/n-1'))
    assert.equal(lab.forks.length, before)
    assert.equal(lab.refusals(), 0)
  })

  it('a lab that answers it cannot fork keeps the write and its revert on the live target', async t => {
    const lab = await labOf(t, 'unforkable')
    await lab.identify()
    await lab.prove(`${setRole('admin')}; ${setRole('member')}`)
    assert.ok(lab.live.writes.length >= 2)
    assert.equal(lab.live.bobRole(), 'member')
    assert.equal(lab.refusals(), 0)
  })

  it('a write admitted before the principal was attested can still be reverted by its own round', async t => {
    const lab = await labOf(t, 'forkable')
    const round = lab.pinnedRound()
    await round.role('admin')
    for (const p of ['admin', 'bob']) await round.send(p, '/api/me')
    await round.role('member')
    assert.ok(lab.live.writes.length >= 2, 'the write and its revert both reached the live target')
    assert.equal(lab.live.bobRole(), 'member')
    assert.equal(lab.refusals(), 0)
  })
})
