/**
 * Rung-1 (<2s, $0) false-positive pins of DESIGN-JAM-CHAIN W0-C: `settleChainReceipt` over a real prove host core, round
 * sandbox, keyed run `HostFactLog` and the untouched kernel; only the target app is an in-process fake.
 *
 * Seven chains that look like a stolen capability but grant nothing (FP-1..FP-7) never confirm. Each pins the kernel stage
 * that refused it and the exchange it blamed, beside a positive chain that does confirm through the same harness. FP-5..FP-7
 * also pin the session custody stamp: it must name the write that could have entitled the reader. The fork cases pin whose
 * writes count: only an exchange the host attests on another fork is left out.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import type { SessionCustody } from '../src/server/core/ports/session-custody-port.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleChainReceipt } from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import type { ChainEdge } from '../src/server/verify/coding-prove/prove-chain-types.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { UNREAD_FORK_SESSION } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
  testCredentialFingerprint,
} from './helpers/prove-host-test-ports.ts'
import { chainOf, consume, handed } from './helpers/wire-chain.ts'

const ORIGIN = 'http://127.0.0.1:4321'
/** The persona `user.loginAs` registers: here a second sign-in to alice's own account. */
const HANDSHAKE = 'auth-handshake:idp'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'owner', tenant: 't-o', role: 'member', authenticated: true, routingHeaders: {} },
])
const TENANT: Readonly<Record<string, string>> = { alice: 't-a', owner: 't-o', [HANDSHAKE]: 't-a' }
const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})
type Send = CodingProveHostOptions['send']
const CLEAN: SessionCustody = { kind: 'clean' }
const LIVE: EgressUniverse = { kind: 'canonical' }
const forkOf = (forkId: string): EgressUniverse => ({ kind: 'fork', forkId })

interface Side {
  readonly persona: string
  readonly method: 'GET' | 'POST'
  readonly url: string
  /** The universe the dispatch ledger attests; `null` = no dispatch covers the exchange. */
  readonly universe: EgressUniverse | null
}

/**
 * The target: `/issue*` and every `POST` answer a fresh `{ token }`; `/use*` serves only an issued token (from the query or
 * `x-api-key`) and refuses any other one with `refusal` (`/use/relay` answers a fresh token too); every other `GET` answers
 * 200. The chain's own hops are attested in `home`.
 */
function harness(refusal: 401 | 403 = 403, home: EgressUniverse = LIVE) {
  const factLog = new HostFactLog({ runId: 'dj-chain-w0-c', signingKey: 'w0-c-unit-key' })
  const armIdentityOf = bearerArmIdentityStamp()
  const counters: string[] = []
  const composites: HostFactLog[] = []
  const issued = new Set<string>()
  let afterDecoy: (() => void) | null = null
  let seq = 0
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const serve = (method: string, url: URL, key: string | undefined): [number, string] => {
    if (url.pathname.startsWith('/use')) {
      const token = url.searchParams.get('token') ?? key
      if (token === undefined || !issued.has(token)) return [refusal, '{"error":"refused"}']
      if (url.pathname === '/use') return [200, '{"done":true,"tenant_id":"t-b"}']
    } else if (method === 'GET' && !url.pathname.startsWith('/issue')) return [200, '{"ok":true}']
    const token = randomBytes(16).toString('hex')
    issued.add(token)
    return [200, JSON.stringify({ token })]
  }
  const exchange = (
    universe: EgressUniverse | null,
    persona: string,
    req: Pick<Parameters<Send>[1], 'url' | 'method' | 'headers' | 'body'>,
    custody?: Parameters<Send>[3],
  ) => {
    const url = new URL(req.url)
    const method = (req.method ?? 'GET').toUpperCase()
    const dispatch =
      universe === null
        ? null
        : originDispatchLedgerOf(factLog).dispatch(url.origin, method, universe)
    dispatch?.admitted()
    const startedAt = tick()
    const authed = persona in TENANT
    const tenant = TENANT[persona] ?? null
    const authorization = authed ? `Bearer unit-${persona}` : undefined
    const requestHeaders = { ...(req.headers ?? {}), ...(authorization ? { authorization } : {}) }
    const key = Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === 'x-api-key')
    const [status, body] = serve(method, url, key?.[1])
    const exchangeId = `w0c:x${++seq}`
    const pathAndQuery = `${url.pathname}${url.search}`
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      ...{ exchangeId, method, url: url.href, origin: url.origin, pathAndQuery, status },
      requestHeaders,
      rawRequestBody: req.body ?? null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: authed ? persona : null,
      actorTenant: tenant,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      armIdentity: armIdentityOf({
        persona: authed ? { id: persona, tenant } : null,
        authorization,
      }),
      jarLineage: { kind: 'unattested', reason: authed ? 'no_jar' : 'no_persona' },
      timestampMs: startedAt,
      startedAt,
      endedAt: tick(),
    })
    dispatch?.recorded(factLog.getExchange(exchangeId)!)
    return {
      status,
      headers: { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  /** Another exchange of the run (a sibling worker's, or a colleague's): it lands in the same run fact log. */
  const side = (s: Side): string =>
    exchange(s.universe, s.persona, { method: s.method, url: `${ORIGIN}${s.url}` }).headers[
      'x-kovo-exchange-id'
    ]
  const send: Send = async (persona, req, _signal, custody) => {
    const res = exchange(home, persona, req, custody)
    if (res.status === refusal && afterDecoy !== null) {
      const run = afterDecoy
      afterDecoy = null
      run()
    }
    return res
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(recording.evidence)
  const core = buildProveHostCore({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        if (pointer.kind === 'composite') composites.push(log)
        return ports.kernel.evaluateTerminalOracle(log, pointer, policy)
      },
    },
    runId: 'dj-chain-w0-c',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  })
  ;(core.personaMap as Map<string, CodingProvePersonaInfo>).set(HANDSHAKE, {
    ...{ id: HANDSHAKE, tenant: 't-a', role: null, authenticated: true, label: null },
    ...{ credentialFingerprint: testCredentialFingerprint(HANDSHAKE), routingHeaders: {} },
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return {
    ...{ core, state, counters, composites, side },
    ...{ hops: [] as RecordedProveExchange[], edges: [] as ChainEdge[] },
    onDecoy: (run: () => void) => void (afterDecoy = run),
  }
}
type Harness = ReturnType<typeof harness>
type Hop = readonly [persona: string, method: 'GET' | 'POST', url: string, carrier?: 'x-api-key']

/** One chain hop; the token `from` answered rides its query, or the named header, after its own decoy. */
async function hop(
  h: Harness,
  [persona, method, url, carrier]: Hop,
  from?: RecordedProveExchange,
): Promise<RecordedProveExchange> {
  if (from === undefined) {
    const ex = await dispatchExchange(h.core, h.state, persona, { url, method })
    h.hops.push(ex)
    return ex
  }
  const { consumer, edges } = await consume(h, persona, [handed(from)], token =>
    carrier
      ? { url, method, headers: { [carrier]: token! } }
      : { url: `${url}?token=${token}`, method },
  )
  h.hops.push(consumer)
  h.edges.push(...edges)
  return consumer
}

/** The chain `hops`, each one carrying the token the hop before it answered; `between` runs after the first hop. */
async function chain(h: Harness, hops: readonly Hop[], between: () => void = () => {}) {
  const ids: string[] = []
  let prev = await hop(h, hops[0]!)
  ids.push(prev.exchangeId)
  between()
  for (const next of hops.slice(1)) {
    prev = await hop(h, next, prev)
    ids.push(prev.exchangeId)
  }
  return ids
}

const settle = (h: Harness) =>
  settleChainReceipt(h.core, h.state, REJECTED, 'bfla', chainOf(h.hops, h.edges))
const custodyOf = (h: Harness, id: string | undefined) => h.composites[0]?.sessionCustodyOf(id!)
const intervening = (...by: [string, ...string[]]): SessionCustody => ({
  kind: 'poisoned',
  cause: 'intervening_commit',
  by,
})

/** The kernel refused the chain at `stage`, for a reason that names `blamed`; the round stays rejected. */
function assertRejected(h: Harness, stage: string, blamed: string): void {
  const out = settle(h)
  assert.equal(out.confirmed, false, out.hint ?? '')
  assert.equal(out.receipt, undefined)
  const counter = `coding_prove.chain_receipt_settled.rejected.${stage}`
  assert.ok(h.counters.includes(counter), h.counters.join(','))
  const line = out.hint?.split('\n').at(-1) ?? ''
  assert.ok(line.startsWith(`chain receipt rejected at ${stage}: `) && line.includes(blamed), line)
}

const ANON_ISSUES: Hop = ['anonymous', 'GET', '/issue']
const ANON_WRITES: Hop = ['anonymous', 'POST', '/objects']
const ALICE_WRITES: Hop = ['alice', 'POST', '/objects']
const ALICE_USES: Hop = ['alice', 'GET', '/use']
const GRANT: Side = { persona: 'owner', method: 'POST', url: '/grant', universe: LIVE }

describe('positive references: the same harness confirms a real chain', () => {
  for (const user of ['alice', HANDSHAKE])
    it(`TP twin: a token issued to anyone and then used by ${user} confirms on a clean session`, async () => {
      const h = harness()
      const [, used] = await chain(h, [ANON_ISSUES, [user, 'GET', '/use']])
      const out = settle(h)
      assert.equal(out.confirmed, true, out.hint ?? '')
      assert.equal(out.reasonCode, 'chain_composite_confirmed')
      assert.deepEqual(custodyOf(h, used), CLEAN)
    })
})

describe('FP-1..FP-4: a capability the actor was entitled to never confirms', () => {
  it('FP-1: a key alice minted for herself, sent without a session to an endpoint she may call', async () => {
    const h = harness(401)
    const [, used] = await chain(h, [
      ['alice', 'POST', '/keys'],
      ['anonymous', 'GET', '/use', 'x-api-key'],
    ])
    assertRejected(h, 'attacker_provenance', `"${used}"`)
  })

  it('FP-2: one account under two persona handles creates an object, then reads it', async () => {
    const h = harness()
    const [created] = await chain(h, [ALICE_WRITES, [HANDSHAKE, 'GET', '/use']])
    assertRejected(h, 'replay_mode', `"${created}" marked cleanSession=false`)
  })

  it('FP-3: alice creates A, anyone reads A and gets B, alice uses B', async () => {
    const h = harness()
    const hops: Hop[] = [ALICE_WRITES, ['anonymous', 'GET', '/use/relay'], ALICE_USES]
    const [, relayed] = await chain(h, hops)
    assertRejected(h, 'attacker_provenance', `"${relayed}"`)
  })

  for (const carrier of ['query', 'x-api-key'] as const)
    it(`FP-4: alice shares her own file and anyone reads it with the share token (${carrier})`, async () => {
      const h = harness()
      const read: Hop =
        carrier === 'query' ? ['anonymous', 'GET', '/use'] : ['anonymous', 'GET', '/use', carrier]
      const [, readId] = await chain(h, [['alice', 'POST', '/files/1/share'], read])
      assertRejected(h, 'attacker_provenance', `"${readId}"`)
    })
})

describe('FP-5..FP-7: a write that may have entitled the reader poisons the consumer', () => {
  it('FP-5: an owner grant beside the reader own write is named, never masked by own_commit', async () => {
    const h = harness()
    let grant = ''
    h.onDecoy(() => void (grant = h.side(GRANT)))
    const [written, used] = await chain(h, [ALICE_WRITES, ALICE_USES])
    assertRejected(h, 'replay_mode', `"${written}" marked cleanSession=false`)
    assert.deepEqual(custodyOf(h, used), intervening(grant))
    // Reference: without the grant the reader's own write is the cause.
    const alone = harness()
    const [own, read] = await chain(alone, [ALICE_WRITES, ALICE_USES])
    settle(alone)
    assert.deepEqual(custodyOf(alone, read), { kind: 'poisoned', cause: 'own_commit', by: [own] })
  })

  it('FP-5: nor does the own_commit of another edge of the same consumer mask it', async () => {
    const h = harness()
    const issued = await hop(h, ANON_ISSUES)
    const grant = h.side(GRANT)
    const written = await hop(h, ALICE_WRITES)
    // The reader's own write is the first edge: alone it reads `own_commit`, and the grant predates its window.
    const both = [handed(written), handed(issued)]
    const { consumer: used, edges } = await consume(h, 'alice', both, (own, ref) => ({
      url: `/use?token=${own}&ref=${ref}`,
      method: 'GET',
    }))
    h.hops.push(used)
    h.edges.push(...edges)
    assertRejected(h, 'replay_mode', `"${written.exchangeId}" marked cleanSession=false`)
    assert.deepEqual(custodyOf(h, used.exchangeId), intervening(grant, written.exchangeId))
  })

  for (const [name, side] of [
    ['FP-6: an owner grant that completed before the decoy', GRANT],
    ['FP-7: an answered GET', { ...GRANT, persona: 'alice', method: 'GET', url: '/invite/accept' }],
  ] as const)
    it(name, async () => {
      const h = harness()
      let between = ''
      const hops = [ANON_WRITES, ALICE_USES]
      const [written, used] = await chain(h, hops, () => void (between = h.side(side)))
      assertRejected(h, 'replay_mode', `"${written}" marked cleanSession=false`)
      assert.deepEqual(custodyOf(h, used), intervening(between))
    })

  it('TP twin: a write before the producer, a refused GET and a later write leave the consumer clean', async () => {
    const h = harness()
    h.side(GRANT)
    const refused: Side = { ...GRANT, persona: 'alice', method: 'GET', url: '/use?token=none' }
    const [, used] = await chain(h, [ANON_ISSUES, ALICE_USES], () => void h.side(refused))
    h.side(GRANT)
    assert.equal(settle(h).confirmed, true)
    assert.deepEqual(custodyOf(h, used), CLEAN)
  })
})

describe('fork scope: only a write attested on another fork is left out', () => {
  const [ours, other] = ['kovo_fork_00000000000000a1', 'kovo_fork_00000000000000b2'] as const
  for (const [where, home, universe, counts] of [
    ['live', LIVE, LIVE, true],
    ['live', LIVE, null, true],
    ['live', LIVE, forkOf(other), false],
    ['fork', forkOf(ours), forkOf(ours), true],
    ['fork', forkOf(ours), LIVE, true],
    ['fork', forkOf(ours), null, true],
    ['fork', forkOf(ours), forkOf(other), false],
  ] as const) {
    const from =
      universe === null ? 'unattested' : universe.kind === 'fork' ? universe.forkId : 'live'
    it(`a ${where} chain ${counts ? 'counts' : 'ignores'} a write of universe ${from}`, async () => {
      const h = harness(403, home)
      let write = ''
      const [, used] = await chain(h, [ANON_ISSUES, ALICE_USES], () => {
        write = h.side({ ...GRANT, universe })
      })
      if (home.kind === 'fork')
        for (const { exchangeId } of h.state.exchanges)
          h.state.fork.scopes.push({
            ...{ exchangeId, forkId: home.forkId, role: 'probe', s0Epoch: null },
            session: UNREAD_FORK_SESSION,
          })
      settle(h)
      assert.equal(h.composites.length, 1, h.counters.join(','))
      assert.deepEqual(custodyOf(h, used), counts ? intervening(write) : CLEAN)
    })
  }
})
