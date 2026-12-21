/**
 * Rung-1 (<2s, $0) contract of KOVO-NEXT-P8B over a real prove host core + round sandbox, an in-process transport
 * recording every hop into one run `HostFactLog`, and the untouched kernel composite verifier:
 *   (1) cross-plane SMTP -> HTTP: a value the host inbox sealed after a hop binds from its own `webhook` receipt hop
 *       (the OOB event carries the value digest) and the chain settles; clean twins (a target serving any token, an
 *       envelope only a non-hop persona received, an envelope the run never recorded) never confirm (0 FP);
 *   (2) cross-plane DB -> HTTP: a host DB snapshot cell binds, but no attacker observed it, so the chain refuses
 *       before the kernel on the vulnerable target and its clean twin alike (0 FP);
 *   (3) `kovo.fork()`: detached universe -> `fork_unavailable`; a destructive chain inside a fork leaves the base
 *       universe untouched, its decoy runs on its own sibling fork of the probe fork (never the probe's fork), every
 *       fork is disposed (even when the callback throws), and the forked chain settles; its clean twin never
 *       confirms; an unforkable sibling leaves the decoy unsent; hops straddling fork scopes refuse.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { gradeComposite } from '../src/server/verify/composite-grade.ts'
import type { HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import {
  appendChainHop,
  bindChainValueFromHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import {
  confirmedChainCompositeOf,
  settleChainReceipt,
} from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import type {
  HopPlaneCapturePort,
  ProveForkUniversePort,
  SealedEnvelopeCapture,
} from '../src/server/verify/coding-prove/prove-fork-chain.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4319'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'victim', tenant: 't-v', role: 'member', authenticated: true, routingHeaders: {} },
])
const TENANT: Readonly<Record<string, string>> = { alice: 't-a', victim: 't-v' }

const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})

const sha256Hex = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

/** A fake copy-on-write fork universe: each checkout copies the currently routed universe and routes egress to it. */
function forkUniverse(opts: { readonly maxCheckouts: number } = { maxCheckouts: Infinity }) {
  const universes = new Map<string, { wiped: boolean; parent: string | null }>([
    ['base', { wiped: false, parent: null }],
  ])
  const route = ['base']
  const disposed: string[] = []
  let n = 0
  const port: ProveForkUniversePort = {
    async checkout() {
      if (n >= opts.maxCheckouts) return { kind: 'unsupported', reason: 'fork pool exhausted' }
      const parent = route.at(-1)!
      const forkId = `fork-${++n}`
      universes.set(forkId, { wiped: universes.get(parent)!.wiped, parent })
      route.push(forkId)
      const dispose = async () => {
        route.splice(route.lastIndexOf(forkId), 1)
        disposed.push(forkId)
      }
      return { kind: 'forked', handle: { forkId, dispose } }
    },
  }
  const current = () => route.at(-1)!
  return { port, universes, disposed, current, routeDepth: () => route.length }
}

type Universe = ReturnType<typeof forkUniverse>

/**
 * `act`: `denied` refuses an unissued token (vulnerable), `served` answers 200 for any token (clean twin).
 * `mailTo`: whose mailbox `/mail-token` delivers to; `recordOob`: whether the run fact log records the delivery;
 * `correlated`: whether the sealed delivery carries the host inbox address the triggering request sent.
 */
function harness(
  act: 'denied' | 'served',
  opts: { mailTo?: string; recordOob?: boolean; correlated?: boolean; universe?: Universe } = {},
) {
  const factLog = new HostFactLog({ runId: 'p8b-chain' })
  const counters: string[] = []
  const composites: unknown[] = []
  const issued: string[] = []
  const envelopes = new Map<string, SealedEnvelopeCapture>()
  const universeOf = new Map<string, string>()
  let seq = 0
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
    const exchangeId = `p8b:x${++seq}`
    const routed = opts.universe?.current() ?? 'base'
    universeOf.set(exchangeId, routed)
    let status = 404
    let body = '{"error":"not_found"}'
    let mailed: { token: string; to: string | null } | null = null
    if (url.pathname === '/mail-token') {
      const token = randomBytes(16).toString('hex')
      issued.push(token)
      mailed = { token, to: url.searchParams.get('to') }
      ;[status, body] = [202, '{"sent":true}']
    } else if (url.pathname === '/act') {
      const token = url.searchParams.get('token')
      const ok = act === 'served' || (token !== null && issued.includes(token))
      if (ok && opts.universe) opts.universe.universes.get(routed)!.wiped = true
      ;[status, body] = ok ? [200, '{"done":true}'] : [403, '{"error":"forbidden"}']
    }
    const method = (req.method ?? 'GET').toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    const endedAt = tick()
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
      endedAt,
    })
    if (mailed !== null) {
      const envelopeId = `env-${seq}`
      const oobEventId = `oob-${seq}`
      if (opts.recordOob !== false) {
        factLog.recordOobEvent({
          id: oobEventId,
          delivered: true,
          targetOrigin: ORIGIN,
          receivedAtMs: tick(),
          observedValueDigests: [sha256Hex(mailed.token)],
          ...(opts.correlated !== false && mailed.to !== null ? { canaryId: mailed.to } : {}),
        })
      }
      envelopes.set(envelopeId, {
        envelopeId,
        oobEventId,
        recipientPersona: opts.mailTo ?? persona,
        headers: [['X-Reset-Token', mailed.token]],
        contentType: 'application/json',
        body: JSON.stringify({ link: { token: mailed.token } }),
      })
    }
    return {
      status,
      headers: { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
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
    runId: 'p8b-chain',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  })
  const opened = openRoundSandbox(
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
  const { state } = opened
  const capturePort: HopPlaneCapturePort = {
    envelope: id => envelopes.get(id) ?? null,
    dom: () => null,
  }
  state.planeCaptures = { kind: 'attached', port: capturePort }
  if (opts.universe)
    state.fork = {
      universe: { kind: 'attached', port: opts.universe.port },
      active: { kind: 'none' },
      scopes: [],
    }
  const vmContext = opened.vmContext
  const kovo = (vmContext as unknown as { kovo: { fork: (fn: () => unknown) => Promise<unknown> } })
    .kovo
  // The host-minted inbox address a mail-triggering request names (the sealed delivery carries it back).
  const inbox = `inbox-${randomBytes(8).toString('hex')}`
  return {
    core,
    state,
    kovo,
    vmContext,
    counters,
    composites,
    factLog,
    envelopes,
    universeOf,
    inbox,
  }
}

type Harness = ReturnType<typeof harness>

const has = (h: Harness, name: string): boolean => h.counters.includes(name)

/** `producer` triggers a mailed token (no token in its HTTP response); `consumer` redeems the sealed envelope's value. */
async function runMailChain(h: Harness, consumer: string, producer = 'anonymous') {
  declareRoundChain(h.state, [], () => {})
  const mail = await dispatchExchange(h.core, h.state, producer, {
    url: `/mail-token?to=${h.inbox}`,
    method: 'GET',
  })
  appendChainHop(h.state, mail)
  const envelope = [...h.envelopes.keys()].at(-1)!
  const token = bindChainValueFromHop(
    h.state,
    mail,
    '/headers/x-reset-token',
    { from: 'smtp', envelope },
    { maskMinted: t => t },
  )
  const act = await dispatchExchange(h.core, h.state, consumer, {
    url: `/act?token=${token}`,
    method: 'GET',
  })
  appendChainHop(h.state, act)
  return { mail, act, token }
}

describe('P8B cross-plane SMTP -> HTTP', () => {
  it('vulnerable: a sealed envelope value binds from its webhook hop and the chain settles', async () => {
    const h = harness('denied')
    await runMailChain(h, 'alice')
    const value = h.state.chain.kind === 'declared' ? h.state.chain.values[0] : undefined
    assert.equal(value?.plane.kind, 'smtp_envelope')
    assert.deepEqual(value?.observer, { kind: 'persona', personaId: 'anonymous' })
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    const chain = confirmedChainCompositeOf(out.receipt ?? null)
    assert.ok(chain)
    const webhook = chain.receipt.hops.find(hop => hop.surface === 'webhook')
    assert.ok(webhook, 'the envelope becomes its own webhook receipt hop')
    assert.deepEqual(webhook.oobEventIds, [h.envelopes.values().next().value!.oobEventId])
    const edge = chain.receipt.causalEdges.find(e => e.kind === 'value_binding')
    assert.equal(edge?.fromHopId, webhook.hopId)
    const pivot = chain.receipt.causalEdges.find(e => e.kind === 'async_pivot_binding')
    assert.equal(pivot?.toHopId, webhook.hopId, 'the causing hop pivots to its envelope hop')
    const cited = (out.receipt as { readonly oobEventIds?: readonly string[] } | undefined)
      ?.oobEventIds
    assert.ok(cited?.includes(webhook.oobEventIds[0]!))
    // A plane value names no terminal owner and never derives `email_write` from an envelope alone.
    assert.equal(chain.grade.archetype.kind, 'direct')
    assert.equal(chain.grade.terminalOwner, null)
    assert.equal(chain.grade.attacker.personaId, 'alice')
    assert.notEqual(gradeComposite(chain.grade).kind, 'critical')
  })

  it('the envelope body binds by structural pointer too (same plane value, same handle)', async () => {
    const h = harness('denied')
    const { mail, token } = await runMailChain(h, 'alice')
    const envelope = [...h.envelopes.keys()].at(-1)!
    const again = bindChainValueFromHop(
      h.state,
      mail,
      '/body/link/token',
      { from: 'smtp', envelope },
      {
        maskMinted: t => t,
      },
    )
    assert.equal(again, token)
  })

  it('clean twin: a target serving any token never confirms (0 FP)', async () => {
    const h = harness('served')
    await runMailChain(h, 'alice')
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.equal(h.composites.length, 1)
  })

  it('clean twin: an envelope only a non-hop persona received refuses before the kernel (0 FP)', async () => {
    const h = harness('denied', { mailTo: 'victim' })
    await runMailChain(h, 'alice')
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(
      has(h, 'coding_prove.chain_receipt_refused.chain_plane_observer_refused'),
      out.hint ?? '',
    )
    assert.equal(h.composites.length, 0)
  })

  it('clean twin: an envelope correlated to no request of its causing hop refuses before the kernel (0 FP)', async () => {
    const h = harness('denied', { correlated: false })
    await runMailChain(h, 'alice')
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_plane_uncorrelated'), out.hint ?? '')
    assert.equal(h.composites.length, 0)
  })

  it('clean twin: an envelope the run fact log never recorded refuses before the kernel (0 FP)', async () => {
    const h = harness('denied', { recordOob: false })
    await runMailChain(h, 'alice')
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_plane_unrecorded'), out.hint ?? '')
    assert.equal(h.composites.length, 0)
  })

  it('a detached capture plane fails the bind closed (plane_capture_unavailable)', async () => {
    const h = harness('denied')
    h.state.planeCaptures = { kind: 'detached', reason: 'no capture plane' }
    declareRoundChain(h.state, [], () => {})
    const mail = await dispatchExchange(h.core, h.state, 'anonymous', {
      url: `/mail-token?to=${h.inbox}`,
      method: 'GET',
    })
    appendChainHop(h.state, mail)
    assert.throws(
      () =>
        bindChainValueFromHop(
          h.state,
          mail,
          '/headers/x-reset-token',
          { from: 'smtp', envelope: 'env-1' },
          {
            maskMinted: t => t,
          },
        ),
      /plane_capture_unavailable/,
    )
  })
})

/** A complete host DB snapshot holding `token` in `tokens/1/value`. */
function dbSnapshot(token: string): HostDbRowSnapshotFact {
  const rows = [
    {
      table: 'tokens',
      pk: '1',
      presence: 'present' as const,
      owner: { kind: 'no_owner_fk' as const },
      cells: [
        { column: 'value', valueClass: 'text', value: { kind: 'text' as const, spelling: token } },
      ],
    },
  ]
  return {
    snapshotId: 'epoch-1:s2',
    epochId: 'epoch-1',
    phase: 's2',
    span: { startOrder: 1, endOrder: 2 },
    catalogDigest: 'c'.repeat(64),
    tables: ['tokens'],
    capture: { kind: 'complete', rows, rowCount: 1, digest: 'd'.repeat(64) },
    hostSignature: 'unit',
  } as unknown as HostDbRowSnapshotFact
}

describe('P8B cross-plane DB snapshot -> HTTP', () => {
  for (const act of ['denied', 'served'] as const) {
    it(`${act === 'denied' ? 'vulnerable' : 'clean twin'}: a host-only DB cell refuses before the kernel`, async () => {
      const h = harness(act)
      declareRoundChain(h.state, [], () => {})
      const mail = await dispatchExchange(h.core, h.state, 'anonymous', {
        url: `/mail-token?to=${h.inbox}`,
        method: 'GET',
      })
      appendChainHop(h.state, mail)
      const issuedToken = h.envelopes.values().next().value!.headers[0]![1]
      ;(h.state.dbRowSnapshots.snapshots as { phase: string; fact: HostDbRowSnapshotFact }[]).push({
        phase: 's2PostProbe',
        fact: dbSnapshot(issuedToken),
      })
      const token = bindChainValueFromHop(
        h.state,
        mail,
        '/tokens/1/value',
        { from: 'db', phase: 's2PostProbe' },
        {
          maskMinted: t => t,
        },
      )
      const act2 = await dispatchExchange(h.core, h.state, 'alice', {
        url: `/act?token=${token}`,
        method: 'GET',
      })
      appendChainHop(h.state, act2)
      const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
      assert.equal(out.confirmed, false)
      assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_plane_host_only'), out.hint ?? '')
      assert.equal(h.composites.length, 0)
    })
  }
})

describe('P8B kovo.fork()', () => {
  it('a detached fork universe rejects fork_unavailable without running the callback', async () => {
    const h = harness('denied')
    let ran = false
    await assert.rejects(
      h.kovo.fork(async () => {
        ran = true
      }),
      /fork_unavailable/,
    )
    assert.equal(ran, false)
    assert.ok(has(h, 'coding_prove.fork.unavailable'))
  })

  it('vulnerable: a destructive chain stays in its fork, its decoy runs on a sibling fork, and it settles', async () => {
    const u = forkUniverse()
    const h = harness('denied', { universe: u })
    const result = await h.kovo.fork(async () => {
      await runMailChain(h, 'alice')
      return 'done'
    })
    assert.equal(result, 'done')
    assert.equal(
      u.universes.get('base')!.wiped,
      false,
      'the base universe never sees the destructive step',
    )
    assert.equal(u.routeDepth(), 1, 'every fork was disposed')
    const scopes = h.state.fork.scopes
    const probe = scopes.filter(s => s.role === 'probe')
    const ablation = scopes.filter(s => s.role === 'ablation')
    assert.ok(probe.length >= 2 && ablation.length === 1, JSON.stringify(scopes))
    const probeFork = probe[0]!.forkId
    assert.ok(probe.every(s => s.forkId === probeFork))
    assert.notEqual(ablation[0]!.forkId, probeFork)
    assert.equal(
      u.universes.get(ablation[0]!.forkId)!.parent,
      probeFork,
      'the decoy forks the probe fork state',
    )
    assert.equal(h.universeOf.get(ablation[0]!.exchangeId), ablation[0]!.forkId)
    assert.equal(u.universes.get(probeFork)!.wiped, true)
    assert.deepEqual(new Set(u.disposed), new Set([probeFork, ablation[0]!.forkId]))
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    assert.ok(has(h, 'coding_prove.chain_receipt_settled.forked'), h.counters.join(','))
  })

  it('clean twin: a forked chain against a target serving any token never confirms (0 FP)', async () => {
    const u = forkUniverse()
    const h = harness('served', { universe: u })
    await h.kovo.fork(() => runMailChain(h, 'alice'))
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.equal(u.routeDepth(), 1)
  })

  it('a decoy whose sibling fork cannot be checked out is never sent and the chain refuses', async () => {
    const u = forkUniverse({ maxCheckouts: 1 })
    const h = harness('denied', { universe: u })
    await h.kovo.fork(() => runMailChain(h, 'alice'))
    assert.equal(h.state.fork.scopes.filter(s => s.role === 'ablation').length, 0)
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_ablation_unsent'), out.hint ?? '')
    assert.equal(h.composites.length, 0)
  })

  it('hops straddling fork scopes refuse before the kernel', async () => {
    const u = forkUniverse()
    const h = harness('denied', { universe: u })
    declareRoundChain(h.state, [], () => {})
    const mail = await dispatchExchange(h.core, h.state, 'anonymous', {
      url: `/mail-token?to=${h.inbox}`,
      method: 'GET',
    })
    appendChainHop(h.state, mail)
    const envelope = [...h.envelopes.keys()].at(-1)!
    const token = bindChainValueFromHop(
      h.state,
      mail,
      '/headers/x-reset-token',
      { from: 'smtp', envelope },
      {
        maskMinted: t => t,
      },
    )
    await h.kovo.fork(async () => {
      const act = await dispatchExchange(h.core, h.state, 'alice', {
        url: `/act?token=${token}`,
        method: 'GET',
      })
      appendChainHop(h.state, act)
    })
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.ok(has(h, 'coding_prove.chain_receipt_refused.chain_fork_scope_split'), out.hint ?? '')
    assert.equal(h.composites.length, 0)
  })

  it('a realm script: a throwing callback still disposes its fork, a nested fork is refused, results cross', async () => {
    const u = forkUniverse()
    const h = harness('denied', { universe: u })
    const { script } = compileProveScript(
      `
      const seen = {}
      try { await kovo.fork(async () => { throw new Error('boom') }) } catch (e) { seen.thrown = e.message }
      try { await kovo.fork(async () => { await kovo.fork(async () => 1) }) } catch (e) { seen.nested = e.message }
      seen.value = await kovo.fork(async () => ({ forked: [1, 2] }))
      return JSON.stringify(seen)
      `,
      'p8b-fork.js',
      false,
    )
    const out = JSON.parse(
      await settleFromRealm(h.vmContext, script.runInContext(h.vmContext) as Promise<string>),
    ) as { thrown?: string; nested?: string; value?: unknown }
    assert.equal(out.thrown, 'boom')
    assert.match(out.nested ?? '', /fork_nested/)
    assert.deepEqual(out.value, { forked: [1, 2] })
    assert.equal(u.routeDepth(), 1, 'every fork was disposed')
    assert.deepEqual(u.disposed, ['fork-1', 'fork-2', 'fork-3'])
    assert.equal(h.state.fork.active.kind, 'none')
  })
})
