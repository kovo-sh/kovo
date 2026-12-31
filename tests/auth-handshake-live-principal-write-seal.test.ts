/**
 * A `user.loginAs({ label, steps })` external-flow hop is judged by the same live principal-write seal as a script
 * fetch, page and cross-site hop (`<5s`, `$0`, zero LLM).
 *
 * A proof round of a forkable lab that is pinned to the live target (it opened a live-only plane first) must not change
 * a shared persona's own principal there: a later revert may reach only a disposable fork. The control sends the PATCH
 * as a script fetch; the candidate sends the same PATCH as an external-flow step. Real prove host, round sandbox,
 * handshake and broker self-principal ledger; fixture shape of `tests/forkable-live-mutation-seal.test.ts`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { pinCanonicalRound } from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'

const RUN = 'p1-19-handshake-seal'
const ID = {
  admin: '7a1d2c63-4f1e-4d2b-8b66-1e3f4b8c2d01',
  bob: '7a1d2c63-4f1e-4d2b-8b66-1e3f4b8c2d02',
} as const
const BOB = `/api/users/${ID.bob}`

/** One universe of the target: its own copy of each user's role, and every read and write it served. */
async function serveUniverse(t: TestContext) {
  const roles = new Map<string, string>([
    [ID.admin, 'admin'],
    [ID.bob, 'member'],
  ])
  const writes: string[] = []
  const reads: string[] = []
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
      } else reads.push(path)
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
  return { origin, writes, reads, bobRole: () => roles.get(ID.bob) }
}

async function forkableLab(t: TestContext) {
  const live = await serveUniverse(t)
  const counters: string[] = []
  const custody = new PersonaAuthCustody()
  const forks: Awaited<ReturnType<typeof serveUniverse>>[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const fork = await serveUniverse(t)
        forks.push(fork)
        const forkId = `kovo_fork_${String(forks.length).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: fork.origin, fsSentinel: { kind: 'not_armed' } },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE },
            ...{ dbSnapshots: NO_FORK_DB, dispose: async () => {} },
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
    // The wire edge: a step's own `x-as` header (the credential the flow carries) wins over the sending persona.
    send: async (persona, req, signal) => {
      const { pathname } = new URL(req.url)
      const method = req.method ?? 'GET'
      const as = req.headers?.['x-as'] ?? persona ?? ''
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? live.origin}${pathname}`, {
        ...{ method, signal, headers: { 'x-as': as } },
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
  /** One proof round pinned to the live target: script fetches and external-flow sign-ins share its state. */
  const core = buildProveHostCore(opts)
  const [io, ids] = [{ args: {} }, new Set<string>()]
  const { state } = openRoundSandbox(core, 1, 1, io, ids, new Map(), [], PROOF_ROUND_IO, null)
  pinCanonicalRound(state.fork)
  const handshake = openRoundAuthHandshake(core, state, {})
  const fetchAs = (persona: string, url: string, method = 'GET', json?: object) =>
    dispatchExchange(core, state, persona, { url, method, ...(json && { json }) })
  const identify = async () => {
    for (const p of ['admin', 'bob']) await fetchAs(p, '/api/me')
  }
  /** An external flow of one step that carries the admin's credential (`x-as`) itself. */
  const flowStep = (label: string, method: string, url: string, body?: string) => {
    const request = { method, url, headers: { 'x-as': 'admin' }, ...(body && { body }) }
    const flow = { label, steps: [{ request }] }
    return handshake.loginAs({ kind: 'external_flow', flow }, new AbortController().signal)
  }
  const prove = (script: string) =>
    createCodingProveHost(opts).runProofScript({
      ...{ oracle: 'intra_tenant_rbac', script, timeoutMs: 4_000 },
    })
  const refusals = () =>
    counters.filter(c => c === 'coding_prove.fork.live_principal_write_refused').length
  return { live, forks, identify, fetchAs, flowStep, prove, refusals }
}

const PATCH_BODY = JSON.stringify({ role: 'admin' })
/** The scripted target sets no session, so an admitted flow still fails, but only after its hop was answered. */
const NO_SESSION = { name: 'LoginAsError', status: 200 }

describe('a forkable target: a loginAs external-flow hop never changes a shared principal live', () => {
  it('control: the script fetch PATCH of a shared principal is refused before the wire', async t => {
    const lab = await forkableLab(t)
    await lab.identify()
    await assert.rejects(
      lab.fetchAs('admin', BOB, 'PATCH', { role: 'admin' }),
      /fork_scope_unsupported/,
    )
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 1)
  })

  it('the same PATCH as an external-flow step is refused too, and the live persona stays unchanged', async t => {
    const lab = await forkableLab(t)
    await lab.identify()
    const err = await lab.flowStep('elevate', 'PATCH', BOB, PATCH_BODY).then(
      () => null,
      (e: unknown) => e,
    )
    assert.deepEqual(
      lab.live.writes,
      [],
      'the external-flow PATCH reached the live target: no seal judged the handshake hop',
    )
    assert.equal(lab.live.bobRole(), 'member', 'the shared persona was elevated on the live target')
    assert.match(String(err), /fork_scope_unsupported.*kovo\.fork/)
    assert.equal(lab.refusals(), 1)
    // The refused flow released its label: the same sign-in may be tried again.
    await assert.rejects(lab.flowStep('elevate', 'GET', '/api/me'), NO_SESSION)
  })
})

describe('clean twins: the seal refuses no other external-flow hop', () => {
  it('a read-only external-flow step still reaches the live target', async t => {
    const lab = await forkableLab(t)
    await lab.identify()
    await assert.rejects(lab.flowStep('read', 'GET', BOB), NO_SESSION)
    assert.ok(lab.live.reads.includes(BOB))
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 0)
  })

  it('a sign-in POST that names no shared principal still reaches the live target', async t => {
    const lab = await forkableLab(t)
    await lab.identify()
    await assert.rejects(lab.flowStep('sign-in', 'POST', '/api/login', '{}'), NO_SESSION)
    assert.deepEqual(lab.live.writes, ['POST /api/login'])
    assert.equal(lab.refusals(), 0)
  })

  it('a proof round on its own fork sends the PATCH step there, never to the live target', async t => {
    const lab = await forkableLab(t)
    await lab.identify()
    await lab.prove(`
      try {
        await kovo.users.anon.loginAs({ label: 'elevate', steps: [
          { request: { method: 'PATCH', url: '${BOB}', headers: { 'x-as': 'admin' }, body: '${PATCH_BODY}' } },
        ] })
      } catch (err) { console.log('LOGIN ' + err.message) }`)
    assert.ok(lab.forks.some(f => f.bobRole() === 'admin'))
    assert.deepEqual(lab.live.writes, [])
    assert.equal(lab.refusals(), 0)
  })
})
