/**
 * Rung-1 (<2s, $0) contract of KOVO-NEXT-P8A over a real prove host core + round sandbox, an in-process transport
 * recording every hop into one run `HostFactLog`, and the untouched kernel composite verifier:
 *   (1) a universal round (`kovo-run --prove`, no oracle) judges its chain under the settled / candidate underlying
 *       oracle's class, never the literal `universal`; a universal round naming no candidate refuses before the kernel;
 *   (2) an anonymous chain consumer gets its decoy-first ablation, stamped `ablation_control` and recorded under the
 *       isolated `chain_ablation:<persona>` ledger actor (never the anonymous persona id);
 *   (3) a host-registered `auth-handshake:*` actor whose hop carried its broker-attested captured credential acts a
 *       chain hop; the clean twins (an unattested wire credential; a clean-twin target serving any token) never
 *       confirm (0 FP);
 *   (4) all four causal edge kinds, the host-attested terminal data class (no hardcoded `metadata` ceiling), and all
 *       five `gradeComposite` archetypes derived from host facts only;
 *   (5) the `unescalatedFootholds` summary of the shared receipt plane.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { unescalatedFootholds } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { mintExchangeId } from '../src/server/core/ids/custody-ids.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { gradeComposite } from '../src/server/verify/composite-grade.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  chainCryptoEdgesOf,
  chainValueEdgeOf,
  compositeGradeOf,
  pivotHopOf,
  terminalDataClassOf,
  type JudgedChain,
} from '../src/server/verify/coding-prove/prove-chain-archetypes.ts'
import { settleRoundChain } from '../src/server/verify/coding-prove/prove-wire-chain.ts'
import {
  confirmedChainCompositeOf,
  settleChainReceipt,
} from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import type { ChainEdge, WireChain } from '../src/server/verify/coding-prove/prove-chain-types.ts'
import { confirmedOraclesOf } from '../src/server/verify/coding-prove/prove-confirmed-claims.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settledProofRounds } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
  testCredentialFingerprint,
} from './helpers/prove-host-test-ports.ts'
import { chainOf, consume, handed } from './helpers/wire-chain.ts'

const ORIGIN = 'http://127.0.0.1:4318'
const HANDSHAKE = 'auth-handshake:idp'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'victim', tenant: 't-v', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'boss', tenant: 't-v', role: 'admin', authenticated: true, routingHeaders: {} },
])
const TENANT: Readonly<Record<string, string>> = { alice: 't-a', victim: 't-v', [HANDSHAKE]: 't-v' }

const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})

/** The host persona the round's `user.loginAs` external flow registers (`prove-auth-handshake-round.ts`). */
const HANDSHAKE_INFO: CodingProvePersonaInfo = {
  id: HANDSHAKE,
  tenant: 't-v',
  role: null,
  authenticated: true,
  credentialFingerprint: testCredentialFingerprint(HANDSHAKE),
  label: null,
  routingHeaders: {},
}

/**
 * `act`: `denied` refuses an unissued token (vulnerable), `served` answers 200 for any token (clean twin).
 * `handshakeWire`: `attested` = the broker attests the handshake persona's wire credential, `none` = it attests none.
 * `opened`: what `/act` answers once it opens (default: another tenant's record).
 */
function harness(
  act: 'denied' | 'served',
  handshakeWire: 'attested' | 'none' = 'attested',
  opened = '{"done":true,"tenant_id":"t-b"}',
) {
  const factLog = new HostFactLog({ runId: 'p8a-chain' })
  const counters: string[] = []
  const composites: unknown[] = []
  const issued: string[] = []
  let seq = 0
  let created = ''
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, _signal, custody) => {
    const url = new URL(req.url)
    const startedAt = tick()
    const configured = PERSONAS.some(p => p.id === persona)
    const authed = configured || persona === HANDSHAKE
    const attested = configured || (persona === HANDSHAKE && handshakeWire === 'attested')
    const headers = {
      ...(req.headers ?? {}),
      ...(authed ? { authorization: `Bearer unit-${persona}` } : {}),
    }
    let status = 404
    let body = '{"error":"not_found"}'
    if (url.pathname === '/leak') {
      const token = randomBytes(16).toString('hex')
      issued.push(token)
      ;[status, body] = [200, JSON.stringify({ token })]
    } else if (url.pathname === '/items' && req.method?.toUpperCase() === 'POST') {
      const id = randomBytes(12).toString('hex')
      issued.push(id)
      created = `/items/${id}`
      ;[status, body] = [201, '{"ok":true}']
    } else if (url.pathname.startsWith('/items/')) {
      const found = act === 'served' || issued.includes(url.pathname.slice('/items/'.length))
      ;[status, body] = found ? [200, '{"item":1}'] : [404, '{"error":"not_found"}']
    } else if (url.pathname === '/act') {
      const token = url.searchParams.get('token')
      const ok = act === 'served' || (token !== null && issued.includes(token))
      ;[status, body] = ok ? [200, opened] : [403, '{"error":"forbidden"}']
    }
    const exchangeId = `p8a:x${++seq}`
    const method = (req.method ?? 'GET').toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    const attestation = attested ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      exchangeId,
      method,
      url: url.href,
      origin: url.origin,
      pathAndQuery,
      status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: authed ? persona : null,
      actorTenant: authed ? (TENANT[persona] ?? null) : null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      startedAt,
      endedAt: tick(),
    })
    return {
      status,
      headers: {
        'content-type': 'application/json',
        'x-kovo-exchange-id': exchangeId,
        ...(status === 201 ? { location: created } : {}),
      },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
      ...(status === 201 ? { headerCustody: { locationCount: 1, headerTruncated: false } } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(recording.evidence)
  const core = buildProveHostCore({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        if (pointer.kind === 'composite') composites.push(pointer.receipt)
        return ports.kernel.evaluateTerminalOracle(log, pointer, policy)
      },
    },
    runId: 'p8a-chain',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  })
  // What `user.loginAs` registers for its external flow (host registry, never a script value).
  ;(core.personaMap as Map<string, CodingProvePersonaInfo>).set(HANDSHAKE, HANDSHAKE_INFO)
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
  return { core, state, counters, composites, factLog, chain: null as WireChain | null }
}

type Harness = ReturnType<typeof harness>

/** `producer`'s leak hop, then `consumer`'s GET action carrying the bound token in its query. */
async function runChain(h: Harness, consumer: string, producer = 'anonymous') {
  const leak = await dispatchExchange(h.core, h.state, producer, { url: '/leak', method: 'GET' })
  const { consumer: act, edges } = await consume(h, consumer, [handed(leak)], token => ({
    url: `/act?token=${token}`,
    method: 'GET',
  }))
  h.chain = chainOf([leak, act], edges)
  return { leak, act }
}

/** Settle the chain `runChain` sent. */
const settle = (h: Harness, single: RoundExecutionResult, oracle: string) =>
  settleChainReceipt(h.core, h.state, single, oracle, h.chain!)

const has = (h: Harness, name: string): boolean => h.counters.includes(name)

describe('P8A universal terminal class', () => {
  it('a universal round judges its chain under the candidate oracle class, never `universal`', async () => {
    const h = harness('denied')
    await runChain(h, 'alice')
    const single: RoundExecutionResult = {
      ...REJECTED,
      witness: { kind: 'unconfirmed', candidates: ['bfla'], rejects: [], scopedVetoes: [] },
    }
    const out = settle(h, single, 'universal')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    const chain = confirmedChainCompositeOf(out.receipt ?? null)
    assert.ok(chain)
    assert.notEqual(chain.receipt.terminalVulnClass, 'universal')
    assert.equal(chain.receipt.terminalVulnClass, 'bfla')
    assert.equal(chain.verification.terminalVulnClass, 'bfla')
    assert.deepEqual(out.witness, {
      kind: 'settled',
      oracle: 'bfla',
      settledAs: { kind: 'chain_composite' },
      alsoConfirmed: [],
      markedProbeId: null,
      candidates: ['bfla'],
      unsettled: [],
    })
  })

  it('a class refused for its boundary leaves no other class alone to settle the round (0 FP)', async () => {
    const candidates = ['bfla', 'business_logic']
    const witness = { kind: 'unconfirmed', candidates, rejects: [], scopedVetoes: [] } as const
    const h = harness('denied', 'attested', '{"done":true}')
    await runChain(h, 'alice')
    const alone = { ...REJECTED, witness: { ...witness, candidates: ['business_logic'] } }
    assert.equal(settle(h, alone, 'universal').confirmed, true, 'the kernel confirms it alone')
    const out = settle(h, { ...REJECTED, witness }, 'universal')
    assert.equal(out.confirmed, false, out.hint ?? '')
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_terminal_boundary_unproven'))
  })

  /** A universal single-hop set that confirmed `query_differential` first and `bfla` second. */
  const confirmedSet = (round: number): RoundExecutionResult => {
    const confirmed = (oracle: string, path: string): RoundExecutionResult => ({
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      pathTemplate: path,
      receipt: {
        ...{ oracle, decidingExchangeId: `${oracle}:r${round}` },
        exchangeIds: [`${oracle}:r${round}`],
      },
    })
    return {
      ...confirmed('query_differential', '/search'),
      witness: {
        kind: 'settled',
        oracle: 'query_differential',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [
          {
            oracle: 'bfla',
            settledAs: { kind: 'mode', mode: null },
            result: confirmed('bfla', '/act'),
          },
        ],
        markedProbeId: null,
        candidates: ['query_differential', 'bfla'],
        unsettled: [],
      },
    }
  }

  it('TP twin: a composite of a later confirmation keeps every single-hop one in both rounds', async () => {
    const settleRound = async (round: number) => {
      const h = harness('denied')
      await runChain(h, 'alice')
      const out = settle(h, confirmedSet(round), 'universal')
      assert.ok(confirmedChainCompositeOf(out.receipt ?? null), h.counters.join(','))
      assert.equal(out.pathTemplate, '/act', "the composite names its own oracle's path")
      return out
    }
    const rounds = { r1: await settleRound(1), r2: await settleRound(2) }
    const { r1, r2 } = settledProofRounds('universal', rounds, () => undefined)
    for (const [i, r] of [r1, r2].entries()) {
      assert.deepEqual(confirmedOraclesOf('universal', r), ['bfla', 'query_differential', 'bfla'])
      assert.ok(confirmedChainCompositeOf(r.receipt ?? null))
      assert.ok(r.witness?.kind === 'settled')
      assert.deepEqual(r.witness.settledAs, { kind: 'chain_composite' })
      const [first] = r.witness.alsoConfirmed
      assert.deepEqual(first?.settledAs, { kind: 'mode', mode: null })
      assert.equal(first?.result.pathTemplate, '/search')
      assert.deepEqual(first?.result.receipt?.['exchangeIds'], [`query_differential:r${i + 1}`])
    }
  })

  it('clean twin: a chain the kernel rejects adds nothing to the confirmed set (0 FP)', async () => {
    const h = harness('served')
    await runChain(h, 'alice')
    const single = confirmedSet(1)
    assert.equal(settle(h, single, 'universal'), single)
  })

  it('a universal round naming no candidate oracle refuses before the kernel', async () => {
    const h = harness('denied')
    await runChain(h, 'alice')
    const out = settle(h, REJECTED, 'universal')
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /chain_universal_class_unresolved/)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_universal_class_unresolved'))
    assert.equal(h.composites.length, 0)
    // The round's own chain is refused the same way, and the host asks nothing again for it.
    const plain = harness('denied')
    const leak = await dispatchExchange(plain.core, plain.state, 'anonymous', { url: '/leak' })
    await dispatchExchange(plain.core, plain.state, 'alice', {
      url: `/act?token=${handed(leak).value}`,
    })
    const own = await settleRoundChain(plain.core, plain.state, REJECTED, 'universal')
    assert.match(own.hint ?? '', /chain_universal_class_unresolved/)
    assert.equal(plain.state.exchanges.length, 2)
  })
})

describe('P8A anonymous chain-value ablation', () => {
  it('an anon consumer gets an ablation_control decoy recorded under the isolated ledger actor', async () => {
    const h = harness('denied')
    const { act } = await runChain(h, 'anonymous')
    const decoy = h.state.exchanges.find(e => e.roleTag === 'chain_ablation')
    assert.ok(decoy, 'decoy recorded')
    assert.ok(decoy.seq < act.seq)
    assert.equal(decoy.actorPersona, 'chain_ablation:anonymous')
    assert.notEqual(decoy.actorPersona, ANONYMOUS_PERSONA)
    assert.equal(h.factLog.getExchange(decoy.exchangeId)?.replayAttempt, 'ablation_control')
    // The chain reaches the kernel (no `chain_ablation_unsent` refusal) but an anon-produced value never self-settles.
    const out = settle(h, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.equal(h.composites.length, 1)
  })
})

describe('P8A host-attested handshake actors', () => {
  it('an attested auth-handshake actor acts a chain hop and the chain settles', async () => {
    const h = harness('denied')
    await runChain(h, HANDSHAKE)
    const out = settle(h, REJECTED, 'bfla')
    assert.ok(!has(h, 'coding_prove.chain_receipt_refused.chain_actor_privileged'), out.hint ?? '')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    const chain = confirmedChainCompositeOf(out.receipt ?? null)
    assert.equal(chain?.grade.attacker.personaId, HANDSHAKE)
    assert.equal(chain?.grade.attacker.tier, 'low_privilege')
  })

  it('clean twin: a handshake actor whose wire credential the broker never attested is refused (0 FP)', async () => {
    const h = harness('denied', 'none')
    await runChain(h, HANDSHAKE)
    const out = settle(h, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_actor_privileged'))
    assert.equal(h.composites.length, 0)
  })

  it('clean twin: a target serving any token never confirms through a handshake actor (0 FP)', async () => {
    const h = harness('served')
    await runChain(h, HANDSHAKE)
    const out = settle(h, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.equal(h.composites.length, 1)
  })

  it('a privileged persona still refuses the chain', async () => {
    const h = harness('denied')
    await runChain(h, 'boss')
    const out = settle(h, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_actor_privileged'))
  })
})

/** A minimal recorded exchange for the pure derivations (only the fields they read). */
function ex(over: Partial<RecordedProveExchange> & { exchangeId: string }): RecordedProveExchange {
  return {
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/x',
    pathAndQuery: '/x',
    rawRequestUrl: '/x',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    status: 200,
    responseBody: '',
    actorPersona: 'alice',
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  } as unknown as RecordedProveExchange
}

describe('P8A causal edges', () => {
  const edgeOf = (
    from: 'body' | 'location',
    producer: RecordedProveExchange,
  ): readonly [{ hops: WireChain['hops'] }, ChainEdge] => {
    const consumer = ex({ exchangeId: 'p:x2' })
    const source = { kind: 'http_response', from } as const
    const ablation = mintExchangeId('p:d1')
    return [
      { hops: [producer, consumer] },
      { producer, consumer, value: 'obj-7f3a9c', source, ablation },
    ]
  }

  it('value_binding: a body value is digest-only', () => {
    const e = chainValueEdgeOf(...edgeOf('body', ex({ exchangeId: 'p:x1' })))
    assert.equal(e.kind, 'value_binding')
    assert.ok(e.kind === 'value_binding' && e.valueDigest && !('capabilityHandle' in e))
  })

  it('state_transition_binding: a created-object Location a 2xx write answered, ablated by the decoy', () => {
    const write = ex({ exchangeId: 'p:x1', method: 'POST', status: 201 })
    const e = chainValueEdgeOf(...edgeOf('location', write))
    assert.equal(e.kind, 'state_transition_binding')
    assert.ok(e.kind === 'state_transition_binding')
    assert.deepEqual(e.ablationExchangeIds, ['p:d1'])
    // A refused write never binds a state transition.
    const refusedWrite = ex({ exchangeId: 'p:x1', method: 'POST', status: 403 })
    assert.equal(chainValueEdgeOf(...edgeOf('location', refusedWrite)).kind, 'value_binding')
  })

  it('state_transition_binding end to end: the producer gains its entity stamp; an unclean decoy never confirms', async () => {
    for (const act of ['denied', 'served'] as const) {
      const h = harness(act)
      const make = await dispatchExchange(h.core, h.state, 'victim', {
        url: '/items',
        method: 'POST',
        json: { a: 1 },
      })
      const value = make.responseHeaders['location']!.split('/').at(-1)!
      const source = { kind: 'http_response', from: 'location' } as const
      const { consumer, edges } = await consume(
        h,
        'alice',
        [{ producer: make, value, source }],
        id => ({
          url: `/items/${id}`,
        }),
      )
      h.chain = chainOf([make, consumer], edges)
      const out = settle(h, REJECTED, 'bfla')
      const receipt = h.composites[0] as { causalEdges: readonly { kind: string }[] }
      assert.deepEqual(
        receipt.causalEdges.map(e => e.kind),
        ['state_transition_binding'],
      )
      // The host never attests a clean session, so the kernel's clean-ablation gate fails closed (0 FP).
      assert.equal(out.confirmed, false)
      assert.match(out.hint ?? '', /cleanSession=false/)
    }
  })

  it('derived_crypto_binding: only from host-recorded emitted capability + crypto attestation facts', () => {
    const log = new HostFactLog({ runId: 'p8a-crypto' })
    const base = {
      method: 'GET',
      origin: ORIGIN,
      status: 200,
      requestHeaders: {},
      responseHeaders: {},
    }
    log.recordExchange({
      ...base,
      exchangeId: 'p8a:c1',
      url: `${ORIGIN}/issue`,
      pathAndQuery: '/issue',
      emittedCapabilities: ['cap:seed-1'],
      startedAt: 1,
      endedAt: 2,
    })
    log.recordExchange({
      ...base,
      exchangeId: 'p8a:c2',
      url: `${ORIGIN}/use`,
      pathAndQuery: '/use',
      cryptoAttestations: [
        {
          derivedFromCapabilityId: 'cap:seed-1',
          alg: 'HS256',
          artifactDigest: 'a'.repeat(64),
          timestampMs: 3,
        },
      ],
      startedAt: 4,
      endedAt: 5,
    })
    const hops = [ex({ exchangeId: 'p8a:c1' }), ex({ exchangeId: 'p8a:c2' })]
    const edges = chainCryptoEdgesOf(log, hops)
    assert.deepEqual(edges, [
      {
        kind: 'derived_crypto_binding',
        fromHopId: 'hop0',
        toHopId: 'hop1',
        sourceCapabilityId: 'cap:seed-1',
        alg: 'HS256',
      },
    ])
    assert.deepEqual(chainCryptoEdgesOf(log, [hops[1]!, hops[0]!]), [], 'never backwards')
  })

  it('async_pivot_binding: a browser pivot binds its trace correlation', () => {
    const pivot = {
      sourceStep: 0,
      digest: `sha256:${'b'.repeat(64)}`,
      origin: ORIGIN,
      traceIds: ['nav-1'],
    }
    const { hop, edge: e } = pivotHopOf(pivot, 2)
    assert.equal(hop.surface, 'browser')
    assert.equal(e.kind, 'async_pivot_binding')
    assert.ok(e.kind === 'async_pivot_binding' && e.channel === 'browser_trace')
  })
})

describe('P8A terminal data class + Critical archetypes', () => {
  const canary = {
    handle: '__KOVO_MINT_c0ffee00c0ffee00__',
    kind: 'victimCanary' as const,
    plaintext: 'kovo-canary-9d1e2f3a4b5c',
    ownerPersona: 'victim',
  }

  it('terminalDataClass is sensitive only for a foreign-owned canary the terminal request never sent', () => {
    const state = { canaries: [canary] } as never
    const leak = ex({ exchangeId: 't1', responseBody: `{"note":"${canary.plaintext}"}` })
    assert.equal(terminalDataClassOf(state, leak), 'sensitive')
    assert.equal(
      terminalDataClassOf(state, ex({ exchangeId: 't2', responseBody: '{}' })),
      'metadata',
    )
    const echoed = ex({
      exchangeId: 't3',
      rawRequestUrl: `/x?q=${canary.plaintext}`,
      responseBody: canary.plaintext,
    })
    assert.equal(terminalDataClassOf(state, echoed), 'metadata', 'a reflected canary is no leak')
    const own = ex({ exchangeId: 't4', actorPersona: 'victim', responseBody: canary.plaintext })
    assert.equal(terminalDataClassOf(state, own), 'metadata', "the owner's own read is no leak")
    assert.equal(terminalDataClassOf(state, null), 'metadata')
  })

  /** A judged chain over the harness core: `hops` acted as given, confirmed under `cls`. */
  function judged(
    hops: readonly RecordedProveExchange[],
    cls: string,
    extra: Partial<JudgedChain> = {},
  ): JudgedChain {
    return {
      state: { canaries: [canary] } as never,
      hops,
      edges: [],
      pivot: null,
      hopSurfaces: hops.map(() => 'http' as const),
      verification: { confirmed: true, terminalVulnClass: cls },
      ...extra,
    }
  }

  it('direct + host-attested sensitive data class (no hardcoded metadata ceiling)', () => {
    const h = harness('denied')
    const terminal = ex({ exchangeId: 'g1', responseBody: canary.plaintext })
    const input = compositeGradeOf(h.core, h.factLog, judged([terminal], 'bfla'))
    assert.equal(input.archetype.kind, 'direct')
    assert.equal(input.terminalDataClass, 'sensitive')
  })

  it('stored_markup: a browser pivot with a distinct higher-privilege viewer', () => {
    const h = harness('denied')
    const plant = ex({ exchangeId: 'g2', method: 'POST' })
    const pivot = {
      sourceStep: 0,
      digest: `sha256:${'c'.repeat(64)}`,
      origin: ORIGIN,
      traceIds: [],
    }
    const input = compositeGradeOf(
      h.core,
      h.factLog,
      judged([plant], 'xss_stored', { pivot, hopSurfaces: ['http', 'browser'] }),
    )
    assert.equal(input.archetype.kind, 'stored_markup')
    assert.equal(input.terminalMethod, 'GET')
  })

  it('outbound_fetch: an OOB terminal contract; secret readback only with a host-attested leak', () => {
    const h = harness('denied')
    const leak = ex({ exchangeId: 'g3', responseBody: canary.plaintext })
    const read = compositeGradeOf(h.core, h.factLog, judged([leak], 'oob'))
    assert.deepEqual(read.archetype, { kind: 'outbound_fetch', effect: 'secret_readback' })
    const blind = compositeGradeOf(h.core, h.factLog, judged([ex({ exchangeId: 'g4' })], 'oob'))
    assert.deepEqual(blind.archetype, { kind: 'outbound_fetch', effect: 'callback_only' })
    const veto = gradeComposite(blind)
    assert.equal(veto.kind, 'not_critical')
  })

  it('query_to_credential: a chain value in a header that IS a distinct persona credential', () => {
    const h = harness('denied')
    const producer = ex({ exchangeId: 'q1', actorPersona: 'alice' })
    const terminal = ex({
      exchangeId: 'q2',
      actorPersona: 'alice',
      rawRequestHeaders: { authorization: 'Bearer HQ' },
      credentialFingerprint: testCredentialFingerprint('victim'),
    })
    const edges = [{ producer, consumer: terminal, value: 'HQ' }] as never
    const input = compositeGradeOf(
      h.core,
      h.factLog,
      judged([producer, terminal], 'bfla', { edges }),
    )
    assert.equal(input.archetype.kind, 'query_to_credential')
    assert.ok(input.archetype.kind === 'query_to_credential')
    assert.equal(input.archetype.credentialPrincipal?.personaId, 'victim')
    // Clean twin: the terminal's own credential is no foreign principal.
    const own = { ...terminal, credentialFingerprint: testCredentialFingerprint('alice') }
    const plain = compositeGradeOf(h.core, h.factLog, judged([producer, own], 'bfla', { edges }))
    assert.notEqual(plain.archetype.kind, 'query_to_credential')
  })

  it('clean twin: a write then a distinct handshake session never grades as an email-write takeover (0 FP)', () => {
    // Hop order alone (an accepted POST, then any attested handshake hop by another persona) carries no host fact
    // of an email/recovery write, token delivery or redemption: the grade must not claim `email_write`.
    const h = harness('denied')
    const plant = ex({ exchangeId: 'e1', actorPersona: 'alice', method: 'POST', status: 200 })
    const session = ex({ exchangeId: 'e2', actorPersona: HANDSHAKE })
    const input = compositeGradeOf(h.core, h.factLog, judged([plant, session], 'bfla'))
    assert.equal(input.archetype.kind, 'direct')
    assert.equal(
      input.attacker.personaId,
      HANDSHAKE,
      'the terminal hop actor is the acting principal',
    )
    assert.equal(input.terminalOwner, null, 'no causal edge binds the planting hop to the session')
    assert.notEqual(gradeComposite(input).kind, 'critical')
  })
})

describe('P8A unescalated footholds', () => {
  it('summarizes non-critical confirmed primitives no Critical row escalated yet', () => {
    const summary = unescalatedFootholds([
      { severity: 'medium', primitive: 'bfla' },
      { severity: 'high', primitive: 'cross_tenant_read' },
      { severity: 'critical', primitive: 'cross_tenant_read' },
      { severity: null, primitive: 'idor' },
      { severity: 'medium', primitive: 'bfla' },
    ])
    assert.deepEqual(summary, { count: 2, primitives: ['bfla', 'idor'] })
  })
})
