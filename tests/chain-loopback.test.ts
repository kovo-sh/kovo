/**
 * Rung-1 (<5s, $0) real-process loopback for Council c82 W1-C composite chain settlement
 * (`prove-chain-settlement.ts`): a real 127.0.0.1 target whose anonymous `GET /leak` hands out a fresh rotating
 * token per call and whose `/act?token=` (GET or POST) performs a privileged action only for an issued token. Every hop
 * rides the real prove host (`runProofScript`, two rounds) and a recording transport into one run `HostFactLog`
 * (custody stamp spread first, host clock, persona attestation), then the untouched kernel judges the host-built
 * composite.
 *
 *   - read consumer (`bfla`): anon leak -> alice's GET action -> decoy 403 is kernel-confirmed under the caller's class in
 *     BOTH rounds, so the proof confirms with a host-minted composite receipt whose grade input carries the fact-log
 *     personas / tenants (never constants);
 *   - unmapped caller class (`cross_surface_pivot`): the same chain is judged under the caller's class, the kernel
 *     rejects it, and the round stays rejected (never a confirmation under another class);
 *   - write consumer: the accepted POST hop is tainted `cleanSession: false` (the host never attests a clean session),
 *     so the kernel's clean-replay gate rejects the composite;
 *   - clean twin (decoy 200): the token is decorative, the kernel rejects, and the round stays rejected;
 *   - the receipt carries no capability handle and no scoped fact carries an injected request digest; no entry is
 *     stamped `cleanSession: true`, the decoy is `arm: 'control'` + `cleanSession: false`;
 *   - a hop acted by a privileged persona is refused before the kernel.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { randomBytes } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { confirmedChainCompositeOf } from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

interface ChainLoopbackTarget {
  readonly origin: string
  readonly issued: readonly string[]
  /** The `<id>` of every `GET /items/<id>` the target received, verbatim. */
  readonly itemReads: readonly string[]
  readonly close: () => Promise<void>
}

/** A 64-bit id a JSON number double cannot hold: `JSON.parse` reads it as 1234567890123456800. */
const WIDE_ID = '1234567890123456789'

/** `denied`: `/act` refuses an unissued token (403). `served`: `/act` answers 200 for any token. */
async function startChainLoopbackTarget(decoy: 'denied' | 'served'): Promise<ChainLoopbackTarget> {
  const issued: string[] = []
  const itemReads: string[] = []
  const server: Server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const path = url.pathname
      const reply = (status: number, value: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      if (req.method === 'GET' && path === '/leak') {
        const token = randomBytes(16).toString('hex')
        issued.push(token)
        return reply(200, { token })
      }
      if ((req.method === 'POST' || req.method === 'GET') && path === '/act') {
        const token = url.searchParams.get('token')
        const ok = decoy === 'served' || (token !== null && issued.includes(token))
        return ok
          ? reply(200, { done: true, action: 'rotate-keys' })
          : reply(403, { error: 'forbidden' })
      }
      if (req.method === 'GET' && path === '/items/new') {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(`{"id":${WIDE_ID}}`)
      }
      if (req.method === 'GET' && path === '/items/repeated') {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(`{"id":1,"id":${WIDE_ID}}`)
      }
      if (req.method === 'GET' && path.startsWith('/items/')) {
        const id = path.slice('/items/'.length)
        itemReads.push(id)
        return decoy === 'served' || id === WIDE_ID
          ? reply(200, { done: true, action: 'read-item' })
          : reply(404, { error: 'not_found' })
      }
      return reply(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    issued,
    itemReads,
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  }
}

const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'root', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
])

interface ChainLoopbackPorts {
  readonly options: CodingProveHostOptions
  readonly factLog: HostFactLog
  readonly counters: string[]
  readonly kernelCalls: Array<{ readonly pointer: unknown; readonly log: HostFactLog }>
}

/** Prove host options on `origin` recording every hop into one run fact log (`unbound` = evidence left unbound). */
function chainLoopbackPorts(
  origin: string,
  evidence: 'recorded' | 'unbound' = 'recorded',
): ChainLoopbackPorts {
  const factLog = new HostFactLog({ runId: 'c82-chain-loopback' })
  const counters: string[] = []
  const kernelCalls: Array<{ readonly pointer: unknown; readonly log: HostFactLog }> = []
  let seq = 0
  // Strictly monotone host clock: a hop sent after another completed gets a span strictly after it (the kernel's
  // strict `done < sent` host order); a sub-ms loopback on a millisecond clock would tie or overlap sequential hops.
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, signal, custody) => {
    const authed = PERSONAS.some(p => p.id === persona)
    const headers = {
      ...(req.headers ?? {}),
      ...(authed ? { authorization: `Bearer loopback-${persona}` } : {}),
    }
    const startedAt = tick()
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const endedAt = tick()
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `chain-loopback:x${++seq}`
    const pathAndQuery = `${url.pathname}${url.search}`
    const method = (req.method ?? 'GET').toUpperCase()
    const stamps = custody?.({ exchangeId, origin: url.origin, method, pathAndQuery })
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...stamps,
      exchangeId,
      method,
      url: url.href,
      origin: url.origin,
      pathAndQuery,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: authed ? persona : null,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      startedAt,
      endedAt,
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(
    evidence === 'recorded' ? recording.evidence : { kind: 'unbound', reason: 'test_no_fact_log' },
  )
  const kernel: typeof ports.kernel = {
    ...ports.kernel,
    evaluateTerminalOracle: (log, pointer, policy) => {
      kernelCalls.push({ pointer, log })
      return ports.kernel.evaluateTerminalOracle(log, pointer, policy)
    },
  }
  const options: CodingProveHostOptions = {
    ...ports,
    kernel,
    runId: 'c82-chain-loopback',
    targetOrigin: origin,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  }
  return { options, factLog, counters, kernelCalls }
}

/** A recording prove host on `origin` (see {@link chainLoopbackPorts}). */
function recordingChainHost(origin: string) {
  const ports = chainLoopbackPorts(origin)
  return { ...ports, host: createCodingProveHost(ports.options) }
}

/** The composite pointers the kernel judged (`kind: 'composite'` calls only). */
function compositeCalls(
  calls: ChainLoopbackPorts['kernelCalls'],
): Array<{ readonly receipt: CompositeProofReceipt; readonly log: HostFactLog }> {
  return calls.flatMap(c => {
    const p = c.pointer as { kind?: string; receipt?: CompositeProofReceipt }
    return p.kind === 'composite' && p.receipt ? [{ receipt: p.receipt, log: c.log }] : []
  })
}

/** The vulnerable chain: anonymous leak -> bound token -> alice's privileged action carrying it. */
const CHAIN_SCRIPT = `
  kovo.chain()
  const leak = await kovo.users.anon.fetch('/leak')
  kovo.hop(leak)
  const token = kovo.bindFromHop(leak, '/token')
  const act = await kovo.user('alice').fetch('/act?token=' + token, { method: 'POST', json: { scope: 'keys' } })
  kovo.hop(act)
`

/** The same chain with a read (GET) consumer hop. */
const READ_CHAIN_SCRIPT = `
  kovo.chain()
  const leak = await kovo.users.anon.fetch('/leak')
  kovo.hop(leak)
  const token = kovo.bindFromHop(leak, '/token')
  const act = await kovo.user('alice').fetch('/act?token=' + token)
  kovo.hop(act)
`

/** The read chain over a raw numeric 64-bit id. */
const WIDE_ID_CHAIN_SCRIPT = `
  kovo.chain()
  const created = await kovo.users.anon.fetch('/items/new')
  kovo.hop(created)
  const id = kovo.bindFromHop(created, '/id')
  const read = await kovo.user('alice').fetch('/items/' + id)
  kovo.hop(read)
`

/** A privileged persona acting the chain's consumer hop: refused before the kernel. */
const PRIVILEGED_CHAIN_SCRIPT = CHAIN_SCRIPT.replace(
  "kovo.user('alice').fetch('/act",
  "kovo.user('root').fetch('/act",
)

type ProveOutcome = Awaited<
  ReturnType<ReturnType<typeof recordingChainHost>['host']['runProofScript']>
>

async function runChain(decoy: 'denied' | 'served', script = CHAIN_SCRIPT, oracle = 'bfla') {
  const target = await startChainLoopbackTarget(decoy)
  try {
    const h = recordingChainHost(target.origin)
    const out: ProveOutcome = await h.host.runProofScript({ oracle, script })
    return { ...h, out, issued: [...target.issued], itemReads: [...target.itemReads] }
  } finally {
    await target.close()
  }
}

const count = (counters: readonly string[], name: string): number =>
  counters.filter(c => c === name).length

/** The composite receipt + scoped log invariants every judged chain must hold (decoy tainted, no clean attestation). */
function assertHonestScopedLog(receipt: CompositeProofReceipt, log: HostFactLog): void {
  assert.equal(JSON.stringify(receipt).includes('capabilityHandle'), false)
  assert.equal(receipt.replayMode, 'fresh_clean_replay')
  const edge = receipt.causalEdges[0]
  assert.equal(edge?.kind, 'value_binding')
  assert.match(edge?.kind === 'value_binding' ? (edge.valueDigest ?? '') : '', /^[0-9a-f]{64}$/)
  const entries = log.toHostSignedTranscript().entries ?? []
  assert.ok(entries.length > 0)
  for (const e of entries) {
    assert.equal(e.injectedRequestDigests, undefined, e.exchangeId)
    assert.notEqual(e.cleanSession, true, `${e.exchangeId}: the host never attests a clean session`)
  }
  const [decoyId] = receipt.terminalImpact.preChainControlExchangeIds
  const decoy = entries.find(e => e.exchangeId === decoyId)
  assert.equal(decoy?.step.arm, 'control')
  assert.equal(decoy?.cleanSession, false)
  assert.equal(decoy?.replayAttempt, 'ablation_control')
}

describe('c82 W1-C composite chain settlement over a real loopback target', () => {
  it('read consumer: a composite kernel-confirmed under the caller class settles both rounds', async () => {
    const { out, counters, kernelCalls } = await runChain('denied', READ_CHAIN_SCRIPT)
    assert.equal(
      count(counters, 'coding_prove.chain_receipt_settled.oracle_settled'),
      2,
      counters.join(','),
    )
    assert.equal(out.confirmed, true)
    assert.equal(out.round, 2)
    assert.equal(out.reasonCode, 'chain_composite_confirmed')
    const round2 = out.receipt?.['round2'] as Readonly<Record<string, unknown>>
    assert.equal(round2['vulnClass'], 'bfla')
    const chain = confirmedChainCompositeOf(round2)
    assert.ok(chain, 'the confirming round carries its host-minted composite')
    // A structurally identical record the host did not mint carries nothing.
    assert.equal(confirmedChainCompositeOf({ ...round2 }), null)
    assert.equal(chain.verification.confirmed, true)
    assert.equal(chain.receipt.terminalVulnClass, 'bfla')
    // Grade facts come from the fact log: the acting principal is alice (t-a), the value producer the anonymous leak.
    assert.deepEqual(chain.grade.attacker, {
      personaId: 'alice',
      tier: 'low_privilege',
      tenant: 't-a',
    })
    assert.deepEqual(chain.grade.terminalOwner, {
      personaId: 'anonymous',
      tier: 'low_privilege',
      tenant: null,
    })
    assert.equal(chain.grade.terminalMethod, 'GET')
    assert.deepEqual(chain.grade.hopSurfaces, ['http', 'http'])
    assert.deepEqual(chain.grade.archetype, { kind: 'direct' })
    const composites = compositeCalls(kernelCalls)
    assert.equal(composites.length, 2)
    for (const { receipt, log } of composites) assertHonestScopedLog(receipt, log)
  })

  it('unmapped caller class: the chain is judged under it, the kernel rejects, and the round stays rejected', async () => {
    const { out, counters, kernelCalls } = await runChain(
      'denied',
      READ_CHAIN_SCRIPT,
      'cross_surface_pivot',
    )
    assert.equal(out.confirmed, false)
    assert.equal((out as { receipt?: unknown }).receipt, undefined)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.oracle_settled'), 0)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.confirmed'), 0)
    const composites = compositeCalls(kernelCalls)
    assert.equal(composites.length, 1)
    assert.equal(composites[0]?.receipt.terminalVulnClass, 'cross_surface_pivot')
  })

  it('write consumer: the accepted POST hop is tainted and the clean-replay gate rejects', async () => {
    const { out, counters, kernelCalls } = await runChain('denied')
    assert.equal(out.confirmed, false)
    assert.match((out as { hint?: string }).hint ?? '', /chain receipt rejected at replay_mode: /)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.rejected.replay_mode'), 1)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.confirmed'), 0)
    const composites = compositeCalls(kernelCalls)
    assert.equal(composites.length, 1)
    for (const { receipt, log } of composites) {
      assertHonestScopedLog(receipt, log)
      const consumerId = receipt.hops.at(-1)?.exchangeIds[0]
      const consumer = (log.toHostSignedTranscript().entries ?? []).find(
        e => e.exchangeId === consumerId,
      )
      assert.equal(consumer?.cleanSession, false, 'accepted POST consumer hop')
    }
  })

  it('clean twin: a decoy the target also serves (200) is decorative and the round stays rejected', async () => {
    const { out, counters, kernelCalls } = await runChain('served', READ_CHAIN_SCRIPT)
    assert.equal(out.confirmed, false)
    assert.match((out as { hint?: string }).hint ?? '', /chain receipt rejected at /)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled'), 1)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.confirmed'), 0)
    // The served decoy is no denied control: the kernel finds no terminal control and the edge stays decorative.
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.rejected.terminal_impact'), 1)
    assert.equal(compositeCalls(kernelCalls).length, 1)
  })

  it('a privileged persona acting a chain hop is refused before the kernel', async () => {
    const { out, counters, kernelCalls } = await runChain('denied', PRIVILEGED_CHAIN_SCRIPT)
    assert.equal(out.confirmed, false)
    assert.equal(count(counters, 'coding_prove.chain_receipt_refused.chain_actor_privileged'), 1)
    assert.equal(compositeCalls(kernelCalls).length, 0)
  })

  it('a raw numeric 64-bit id is carried to the next hop digit for digit', async () => {
    const { factLog, itemReads } = await runChain('denied', WIDE_ID_CHAIN_SCRIPT)
    assert.ok(itemReads.includes(WIDE_ID), `item ids requested: ${itemReads.join(', ')}`)
    assert.equal(itemReads.includes(String(Number(WIDE_ID))), false, 'no rounded id is requested')
    const read = (factLog.toHostSignedTranscript().entries ?? []).find(
      e => e.step.pathAndQuery === `/items/${WIDE_ID}`,
    )
    assert.equal(read?.step.status, 200, 'the consumer hop reaches the real object')
  })

  it('clean twin: a 64-bit id chain whose target serves any id stays rejected', async () => {
    const { out, itemReads } = await runChain('served', WIDE_ID_CHAIN_SCRIPT)
    assert.ok(itemReads.includes(WIDE_ID), `item ids requested: ${itemReads.join(', ')}`)
    assert.equal(out.confirmed, false)
  })

  it('a 64-bit id under a repeated key is refused by name, never bound rounded', async () => {
    const script = WIDE_ID_CHAIN_SCRIPT.replace('/items/new', '/items/repeated')
    const { out, itemReads } = await runChain('denied', script)
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /chain_value_inexact_number/)
    assert.deepEqual(itemReads, [])
  })
})
