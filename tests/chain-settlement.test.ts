/**
 * Rung-1 (<2s, $0) contract of `settleChainReceipt` (Council c82 W1-C, `prove-chain-settlement.ts`) over a real prove
 * host core + round sandbox and an in-process transport recording every hop into one run `HostFactLog`:
 *   (a) a vulnerable chain (rotating anon-issued token, authenticated read consumer, decoy 403) is kernel-confirmed
 *       under the caller's class (`bfla`) and settles the round as a confirmed composite whose receipt record carries
 *       the host-minted `ConfirmedChainComposite`; a composite of another class (`pmr-2a4ba933eebb`), an unmapped
 *       caller class, or a self-granted terminal value never settles (a rejection stays rejected, hint only);
 *   (b) no declared chain: the single-hop result itself is returned (same reference, byte-identical) and the kernel
 *       is never asked;
 *   (c) a composite failure (kernel reject, or a host refusal) never un-confirms a confirmed single-hop result;
 *   (d) the receipt never carries a capability handle and no scoped fact an injected request digest;
 *   (e) refusals before the kernel: unbound fact log, a declared chain with no carried value; an unauthenticated
 *       consumer is ablated (isolated decoy) and judged, never settling on a value its own anonymous actor produced;
 *   (f) the host never attests `cleanSession: true`: an accepted (2xx) write hop and the decoy are tainted
 *       `cleanSession: false`, so a write-consumer chain is rejected by the kernel's clean-replay gate.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  appendChainHop,
  bindChainValueFromHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import { chainPlaneBindPortsOf } from '../src/server/verify/coding-prove/prove-chain-plane-capture.ts'
import {
  confirmedChainCompositeOf,
  settleChainReceipt,
} from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4317'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])

const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})
const CONFIRMED: RoundExecutionResult = Object.freeze({
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  receipt: Object.freeze({ exchangeIds: ['single-hop:x1'] }),
})

const ORACLE = 'bfla'

/**
 * `act`: `denied` refuses an unissued token (vulnerable), `served` answers 200 for any token (clean twin).
 * `kernelClass`: re-labels the kernel's composite verdict class (a kernel-confirmed composite of ANOTHER class).
 */
function harness(
  act: 'denied' | 'served',
  evidence: 'recorded' | 'unbound' = 'recorded',
  kernelClass: string | null = null,
) {
  // Keyed like the live run log, so the composite projection keeps each arm's verified identity, lineage and custody.
  const factLog = new HostFactLog({ runId: 'c82-chain-settlement', signingKey: 'c82-unit-key' })
  const armIdentityOf = bearerArmIdentityStamp()
  const counters: string[] = []
  const composites: Array<{ readonly receipt: unknown; readonly log: HostFactLog }> = []
  const issued: string[] = []
  let seq = 0
  // Strictly monotone host clock: start stamped before the hop is served, end after (no same-ms tie between hops).
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, _signal, custody) => {
    const url = new URL(req.url)
    const startedAt = tick()
    const authed = PERSONAS.some(p => p.id === persona)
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
    } else if (url.pathname === '/act') {
      const token = url.searchParams.get('token')
      const ok = act === 'served' || (token !== null && issued.includes(token))
      ;[status, body] = ok ? [200, '{"done":true}'] : [403, '{"error":"forbidden"}']
    }
    const exchangeId = `chain-settlement:x${++seq}`
    const method = (req.method ?? 'GET').toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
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
      actorTenant: authed ? 't-a' : null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      armIdentity: armIdentityOf({
        persona: authed ? { id: persona, tenant: 't-a' } : null,
        authorization: authed ? `Bearer unit-${persona}` : undefined,
      }),
      jarLineage: { kind: 'unattested', reason: authed ? 'no_jar' : 'no_persona' },
      timestampMs: startedAt,
      startedAt,
      endedAt: tick(),
    })
    return {
      status,
      headers: { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(
    evidence === 'recorded' ? recording.evidence : { kind: 'unbound', reason: 'test_no_fact_log' },
  )
  const core = buildProveHostCore({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        if (pointer.kind === 'composite') composites.push({ receipt: pointer.receipt, log })
        const res = ports.kernel.evaluateTerminalOracle(log, pointer, policy)
        return kernelClass === null || res.composite === undefined
          ? res
          : { ...res, composite: { ...res.composite, terminalVulnClass: kernelClass } }
      },
    },
    runId: 'c82-chain-settlement',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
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
  return { core, state, counters, composites }
}

type Harness = ReturnType<typeof harness>

/** `producer`'s leak hop, then `consumer`'s action (`method`) carrying the bound token in its query. */
async function runChain(
  h: Harness,
  consumer = 'alice',
  method: 'POST' | 'GET' = 'POST',
  producer = 'anonymous',
  producerMethod: 'POST' | 'GET' = 'GET',
) {
  declareRoundChain(h.state, [], () => {})
  const leak = await dispatchExchange(h.core, h.state, producer, {
    url: '/leak',
    method: producerMethod,
  })
  appendChainHop(h.state, leak)
  const token = bindChainValueFromHop(h.state, leak, '/token', undefined, {
    maskMinted: t => t,
    plane: chainPlaneBindPortsOf(h.core, h.state),
  })
  const act = await dispatchExchange(h.core, h.state, consumer, {
    url: `/act?token=${token}`,
    method,
    ...(method === 'POST' ? { json: { scope: 'keys' } } : {}),
  })
  appendChainHop(h.state, act)
  return { leak, act }
}

const has = (h: Harness, name: string): boolean => h.counters.includes(name)

describe('settleChainReceipt', () => {
  it('M0 (pre-K2): an accepted-write producer is attested end to end and still rejected at replay_mode', async () => {
    const h = harness('denied')
    // nW: the terminal's object refused to the producer's own principal before the write.
    const denied = await dispatchExchange(h.core, h.state, 'anonymous', { url: '/act' })
    assert.equal(denied.status, 403)
    const { leak, act } = await runChain(h, 'alice', 'GET', 'anonymous', 'POST')
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.equal(out.confirmed, false)
    assert.equal(out.receipt, undefined)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.rejected.replay_mode'), out.hint ?? '')
    assert.match(out.hint ?? '', /rejected at replay_mode: .*marked cleanSession=false/)
    const { log } = h.composites[0]!
    const decoy = h.state.exchanges.find(e => e.roleTag === 'chain_ablation')!
    const { exchangeId: w } = leak
    assert.deepEqual(log.sessionCustodyOf(w), {
      kind: 'poisoned',
      cause: 'accepted_write',
      by: [w],
    })
    // The custody is clean, yet the decoy keeps its host taint: attested custody alone admits nothing before K2.
    assert.deepEqual(log.sessionCustodyOf(decoy.exchangeId), { kind: 'clean' })
    assert.equal(log.getExchange(decoy.exchangeId)?.cleanSession, false)
    assert.deepEqual(log.sessionCustodyOf(act.exchangeId), { kind: 'clean' })
    assert.equal(log.getExchange(act.exchangeId)?.cleanSession, undefined)
    for (const id of [w, decoy.exchangeId, act.exchangeId])
      assert.equal(log.getExchange(id)?.armIdentity?.kind, 'attested', id)
  })

  it('(a)+(d) a composite kernel-confirmed under the caller class settles the round; no handle or injected digest', async () => {
    const h = harness('denied')
    const { leak, act } = await runChain(h, 'alice', 'GET')
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.oracle_settled'), h.counters.join(','))
    assert.equal(out.confirmed, true)
    assert.equal(out.reasonCode, 'chain_composite_confirmed')
    assert.equal(out.hint, undefined)
    const record = out.receipt ?? null
    const chain = confirmedChainCompositeOf(record)
    assert.ok(chain)
    assert.equal(record?.['vulnClass'], 'bfla')
    const cited = record?.['exchangeIds'] as readonly string[]
    assert.ok(cited.includes(leak.exchangeId) && cited.includes(act.exchangeId))
    assert.equal(cited.length, 3, 'both hops + the ablation decoy')
    assert.equal(chain.receipt.terminalVulnClass, 'bfla')
    assert.equal(chain.grade.verification.confirmed, true)
    assert.equal(confirmedChainCompositeOf(REJECTED.receipt ?? null), null)
    // A confirmed single-hop result is graded as the composite too (never single-hop scoring of the chain terminal).
    const reconfirmed = settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE)
    assert.ok(confirmedChainCompositeOf(reconfirmed.receipt ?? null))
    assert.equal(h.composites.length, 2)
    const { receipt, log } = h.composites[0]!
    assert.equal(JSON.stringify(receipt).includes('capabilityHandle'), false)
    for (const e of log.toHostSignedTranscript().entries ?? [])
      assert.equal(e.injectedRequestDigests, undefined, e.exchangeId)
  })

  it('(a) a kernel-confirmed composite of ANOTHER class never settles the caller oracle (pmr-2a4ba933eebb)', async () => {
    const h = harness('denied', 'recorded', 'xss_stored')
    await runChain(h, 'alice', 'GET')
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.class_mismatch'), h.counters.join(','))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, REJECTED.reasonCode)
    assert.equal(out.receipt, undefined)
    assert.match(
      out.hint ?? '',
      /kernel-confirmed as a xss_stored composite; it does not settle bfla/,
    )
    assert.equal(settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE), CONFIRMED)
  })

  it('(a) an unmapped caller class is judged as itself: the kernel rejects and the round stays rejected', async () => {
    const h = harness('denied')
    await runChain(h, 'alice', 'GET')
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'cross_surface_pivot')
    assert.equal(out.confirmed, false)
    assert.equal(out.receipt, undefined)
    assert.equal(
      (h.composites[0]?.receipt as { terminalVulnClass?: string }).terminalVulnClass,
      'cross_surface_pivot',
    )
    assert.equal(has(h, 'coding_prove.chain_receipt_settled.oracle_settled'), false)
  })

  it('(a) a terminal value the terminal actor produced itself (self-grant) never settles', async () => {
    const h = harness('denied')
    await runChain(h, 'alice', 'GET', 'alice')
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.confirmed'), h.counters.join(','))
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.self_granted'))
    assert.equal(out.confirmed, false)
    assert.equal(out.receipt, undefined)
    assert.match(out.hint ?? '', /produced by the terminal actor itself/)
  })

  it('(f) the host never attests cleanSession: true; an accepted write hop and the decoy are tainted', async () => {
    const h = harness('denied')
    const { leak, act } = await runChain(h)
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /chain receipt rejected at replay_mode: .*cleanSession=false/)
    assert.ok(
      has(h, 'coding_prove.chain_receipt_settled.rejected.replay_mode'),
      h.counters.join(','),
    )
    const { receipt, log } = h.composites[0]! as {
      receipt: { terminalImpact: { preChainControlExchangeIds: readonly string[] } }
      log: HostFactLog
    }
    const entries = log.toHostSignedTranscript().entries ?? []
    for (const e of entries) assert.notEqual(e.cleanSession, true, e.exchangeId)
    const stampOf = (id: string) => entries.find(e => e.exchangeId === id)?.cleanSession
    assert.equal(stampOf(act.exchangeId), false, 'accepted POST consumer hop')
    assert.equal(stampOf(leak.exchangeId), undefined, 'the anonymous read hop is left unstamped')
    const [decoyId] = receipt.terminalImpact.preChainControlExchangeIds
    assert.equal(stampOf(decoyId!), false, 'decoy shares the round jar')
  })

  it('(b) no declared chain returns the single-hop result itself and never asks the kernel', async () => {
    const h = harness('denied')
    await dispatchExchange(h.core, h.state, 'alice', {
      url: '/act?token=x',
      method: 'POST',
      json: {},
    })
    assert.equal(settleChainReceipt(h.core, h.state, REJECTED, ORACLE), REJECTED)
    assert.equal(settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE), CONFIRMED)
    assert.equal(h.composites.length, 0)
    assert.equal(
      h.counters.some(c => c.startsWith('coding_prove.chain_receipt')),
      false,
    )
  })

  it('(c) a kernel-rejected composite never un-confirms a confirmed single-hop result', async () => {
    const h = harness('served')
    await runChain(h, 'alice', 'GET')
    assert.equal(settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE), CONFIRMED)
    assert.equal(h.composites.length, 1)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.rejected.terminal_impact'))
    const rejected = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.equal(rejected.confirmed, false)
    assert.equal(rejected.reasonCode, REJECTED.reasonCode)
    assert.match(
      rejected.hint ?? '',
      /^single-hop rejection\nchain receipt rejected at terminal_impact: /,
    )
  })

  it('(c) a host refusal never un-confirms either: unbound fact log', async () => {
    const h = harness('denied', 'unbound')
    await runChain(h)
    assert.equal(settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE), CONFIRMED)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_fact_log_unbound'))
    assert.equal(h.composites.length, 0)
  })

  it('(e) an unauthenticated consumer is ablated and judged, never settled on its own anon-produced value', async () => {
    const h = harness('denied')
    await runChain(h, 'anonymous')
    const out = settleChainReceipt(h.core, h.state, REJECTED, ORACLE)
    assert.equal(out.confirmed, false)
    assert.ok(
      !has(h, 'coding_prove.chain_receipt_refused.chain_ablation_unsent'),
      h.counters.join(','),
    )
    assert.equal(h.composites.length, 1)
  })

  it('(e) a declared chain that carried no value is refused (chain_edges_empty)', async () => {
    const h = harness('denied')
    declareRoundChain(h.state, [], () => {})
    appendChainHop(
      h.state,
      await dispatchExchange(h.core, h.state, 'anonymous', { url: '/leak', method: 'GET' }),
    )
    assert.equal(settleChainReceipt(h.core, h.state, CONFIRMED, ORACLE), CONFIRMED)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_edges_empty'))
    assert.equal(h.composites.length, 0)
  })
})
