/**
 * Rung-1 (<5s, $0) contract of the chain ablation decoy of an auto-forked proof round: it rides its own hop's fork, so
 * it sees every value that fork's target drew at random. Real prove host, round sandbox, fact log and untouched kernel
 * over one loopback server per universe (a recording transport dials the one the hop names); the lab's fork checkout
 * (the container boundary) is scripted, and no two universes ever serve the same id, code or token.
 *   - TP: a chain whose earlier hop redeemed a random code, and one after a create + read of a random id, confirm on a
 *     forked round exactly as on a target that cannot fork;
 *   - 0 FP: their value-blind clean twins never confirm, nor does a value-blind consumer addressed by a random id (a
 *     decoy sent to another universe is denied there for the unknown id, not for the ablated value).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'

type Twin = 'vulnerable' | 'clean'
type Lab = 'forkable' | 'unforkable'

const PERSONAS = attestedPersonas(
  ['alice', 'bob'].map(id => ({
    ...{ id, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  })),
)

/** Sends each hop to the universe its dial names and records it, custody stamp included, on a strictly monotone clock. */
function recordingSend(factLog: HostFactLog): CodingProveHostOptions['send'] {
  let [seq, clock] = [0, 0]
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  return async (persona, req, signal, custody) => {
    const url = new URL(req.url)
    const pathAndQuery = `${url.pathname}${url.search}`
    const method = req.method.toUpperCase()
    const attestation = persona === 'anonymous' ? null : fakeBrokerPersonaAttestation(persona)
    const auth: Record<string, string> = attestation
      ? { authorization: `Bearer loopback-${persona}` }
      : {}
    const requestHeaders = { ...(req.headers ?? {}), ...auth }
    const startedAt = tick()
    const res = await fetch(`${req.forkDial?.loopbackOrigin ?? url.origin}${pathAndQuery}`, {
      ...{ method, headers: requestHeaders, signal },
      ...(req.body === undefined ? {} : { body: req.body }),
    })
    const body = await res.text()
    const responseHeaders = Object.fromEntries(res.headers)
    const exchangeId = `multi-hop:x${++seq}`
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      ...{ exchangeId, method, url: url.href, origin: url.origin, pathAndQuery },
      ...{ status: res.status, requestHeaders, rawRequestBody: req.body ?? null },
      ...{ responseHeaders, rawResponseBody: body, sessionRole: 'probe' },
      actor: attestation ? persona : null,
      actorTenant: attestation ? 't-a' : null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      ...{ startedAt, endedAt: tick() },
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
}

/** One universe: every id, code and token is random; the clean twin's `/act` routes never read their token. */
async function serveUniverse(t: TestContext, twin: Twin) {
  const [codes, tokens, orders] = [new Set<string>(), new Set<string>(), new Set<string>()]
  const hops: string[] = []
  const draw = (into: Set<string>): string => {
    const value = randomBytes(16).toString('hex')
    into.add(value)
    return value
  }
  const origin = await startJsonFixture(t, [], ({ method, url, headers }) => {
    const [, root, id, leaf] = url.pathname.split('/')
    hops.push(`${method} /${root}${leaf ? `/${leaf}` : ''}`)
    const holds = (key: string, set: Set<string>) => set.has(url.searchParams.get(key) ?? '')
    const act = () =>
      headers['authorization'] === undefined
        ? ([401, { error: 'unauthenticated' }] as const)
        : twin === 'clean' || holds('token', tokens)
          ? ([200, { done: true, action: 'rotate-keys', tenant_id: 't-b' }] as const)
          : ([403, { error: 'forbidden' }] as const)
    if (root === 'invite') return [200, { code: draw(codes) }]
    if (root === 'leak') return [200, { token: draw(tokens) }]
    if (root === 'redeem' && holds('invite', codes)) return [200, { token: draw(tokens) }]
    if (root === 'act') return act()
    if (root === 'orders' && method === 'POST') return [201, { id: draw(orders) }]
    if (root === 'orders' && orders.has(id ?? '')) return leaf === 'act' ? act() : [200, { id }]
    // An unknown order is refused like a foreign one (no id enumeration).
    if (root === 'orders') return [403, { error: 'forbidden' }]
    return [404, { error: 'not_found' }]
  })
  return { origin, hops }
}

async function proveChain(t: TestContext, twin: Twin, lab: Lab, script: string) {
  const live = await serveUniverse(t, twin)
  const forks: Awaited<ReturnType<typeof serveUniverse>>[] = []
  const disposed: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: lab === 'forkable' ? forkableAtS0 : refusedAtS0('engine_unforkable'),
      fork: async () => {
        if (lab === 'unforkable') return { kind: 'unavailable', reason: 'engine_unforkable' }
        const universe = await serveUniverse(t, twin)
        const forkId = `kovo_fork_${String(forks.push(universe)).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: universe.origin, ...FRESH_FORK_POD, ...FORK_IDLE },
            dbSnapshots: { kind: 'unavailable', reason: 'no_fork_db' },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  const factLog = new HostFactLog({ runId: 'multi-hop-chain' })
  const recording = bindRecordedEvidence(factLog, recordingSend(factLog))
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    ...{ forkUniverse, runId: 'multi-hop-chain', targetOrigin: live.origin, personas: PERSONAS },
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: recording.send,
  })
  const out = await host.runProofScript({ oracle: 'bfla', script })
  return { out, counters, live, forks, disposed }
}

/**
 * A random invite code, redeemed by a visitor for a random token, which alice's action consumes. The visitor sends it as `invite`:
 * the kernel reads a `code` argument as a credential, and a caller that holds one is no anonymous root.
 */
const REDEEMED_CODE = `
  const invite = await kovo.users.anon.fetch('/invite')
  const redeemed = await kovo.users.anon.fetch('/redeem?invite=' + (await invite.json()).code)
  await kovo.user('alice').fetch('/act?token=' + (await redeemed.json()).token)`

const CREATED = `
  const made = await kovo.user('bob').fetch('/orders', { method: 'POST', json: {} })
  const order = '/orders/' + (await made.json()).id`
const leakThenAct = (path: string) => `
  const leak = await kovo.users.anon.fetch('/leak')
  await kovo.user('alice').fetch(${path} + '?token=' + (await leak.json()).token)`

const CHAINS = {
  'an earlier hop redeemed a random code': REDEEMED_CODE,
  'a random id was created and read before the chain': `${CREATED}
  await kovo.user('bob').fetch(order)${leakThenAct(`'/act'`)}`,
  'the consumer is addressed by a random id': CREATED + leakThenAct(`order + '/act'`),
}

describe('chain ablation over target-random values', () => {
  for (const [name, script] of Object.entries(CHAINS))
    for (const lab of ['forkable', 'unforkable'] as const)
      for (const twin of ['vulnerable', 'clean'] as const)
        it(`${name}: ${twin} twin, ${lab} target`, async t => {
          const r = await proveChain(t, twin, lab, script)
          const why = `${JSON.stringify(r.out)} ${JSON.stringify([...r.counters])}`
          assert.equal(r.out.confirmed, twin === 'vulnerable', why)
          const refusals = [...r.counters.keys()].filter(c => c.includes('ablation_not_sent'))
          assert.deepEqual(refusals, [], 'the kernel judged a sent ablation control')
          assert.ok((r.counters.get('coding_prove.chain_ablation_sent') ?? 0) > 0, why)
          const rounds = lab === 'unforkable' ? 0 : twin === 'vulnerable' ? 2 : 1
          assert.equal(r.forks.length, rounds, 'one fork per round')
          assert.equal(r.disposed.length, rounds)
          if (lab === 'forkable') assert.deepEqual(r.live.hops, [])
        })
})
