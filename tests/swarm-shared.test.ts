import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type {
  KovoScanRuntime,
  RuntimeProveInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import {
  EXCHANGE_ID_HEADER,
  floorSummaryFact,
  renderNewestWithinBytes,
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
  type SwarmFloorLedger,
  type SwarmFloorPersonas,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'

const TARGET = 'http://127.0.0.1:9/'

function fakeRt(opts: {
  templates: { method: string; pathTemplate: string }[]
  status: (persona: string, url: string) => number
  confirm?: boolean
  receiptId?: string
  /** Return an error to throw it out of `broker.send` for that persona/url. */
  sendThrow?: (persona: string, url: string) => unknown
  /** Return an error to throw it out of `kernel.prove` for that op. */
  proveThrow?: (opId: string) => unknown
}) {
  const proves: RuntimeProveInput[] = []
  const counters = new Map<string, number>()
  let seq = 0
  const rt = {
    broker: {
      async send(persona: string, req: { url: string }) {
        const thrown = opts.sendThrow?.(persona, req.url)
        if (thrown) throw thrown
        seq += 1
        return {
          status: opts.status(persona, req.url),
          headers: { [EXCHANGE_ID_HEADER]: `x${seq}` },
          // Persona-scoped bodies: an anonymous-identical credentialed 2xx never reaches the kernel.
          body: JSON.stringify({ persona }),
        }
      },
      factLogCount: () => seq,
    },
    kernel: {
      async prove(input: RuntimeProveInput) {
        proves.push(input)
        const thrown = opts.proveThrow?.(input.opId ?? '')
        if (thrown) throw thrown
        return {
          confirmed: opts.confirm === true,
          oracle: input.oracle,
          reasonCode: opts.confirm ? 'ok' : 'no_probe_arm',
          ...(opts.receiptId ? { receiptId: opts.receiptId } : {}),
        }
      },
    },
    vault: {
      listTemplates: () => opts.templates,
      listConcreteGets: () => [],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordCounter: (n: string, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
  } as unknown as KovoScanRuntime
  return { rt, proves, counters }
}

const ledger = (): SwarmFloorLedger => ({
  sends: 0,
  sends2xx: 0,
  sends403: 0,
  sendsByPersona: new Map(),
  ok2xxOps: new Set(),
  floorSightings: [],
  confirmedByOracle: {},
})

const PERSONAS: SwarmFloorPersonas = {
  kind: 'roster',
  personas: [
    { id: 'alice', authenticated: true, tenant: null, role: null },
    { id: 'bob', authenticated: true, tenant: null, role: null },
    { id: 'anonymous', authenticated: false, tenant: null, role: null },
  ],
}

describe('runSwarmDeterministicFloor', () => {
  it('sends control vs. variant across personas and proves only ≥2-persona 2xx param-free GETs', async () => {
    const f = fakeRt({
      templates: [
        { method: 'GET', pathTemplate: '/a' },
        { method: 'GET', pathTemplate: '/b/{id}' },
        { method: 'POST', pathTemplate: '/c' },
        { method: 'GET', pathTemplate: '/d' },
      ],
      status: (p, url) => (url.endsWith('/d') && p !== 'alice' ? 403 : 200),
    })
    const l = ledger()
    const r = await runSwarmDeterministicFloor({
      rt: f.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: l,
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.equal(r.opsProbed, 2)
    assert.equal(l.sends, 6)
    assert.deepEqual([...l.ok2xxOps].sort(), ['GET /a', 'GET /d'])
    assert.equal(f.proves.length, 1, 'only /a has a multi-persona differential')
    assert.equal(f.proves[0]!.opId, 'GET /a')
    assert.equal(f.proves[0]!.evidenceRefs.length, 3)
    assert.equal(r.confirmations.length, 0, 'kernel rejection never scores')
    assert.deepEqual(l.confirmedByOracle, {})
  })

  it('scores a kernel confirmation only with a host receipt id (fail closed without one)', async () => {
    const tpl = [{ method: 'GET', pathTemplate: '/a' }]
    const ok = fakeRt({ templates: tpl, status: () => 200, confirm: true, receiptId: 'run:x1+x2' })
    const l1 = ledger()
    const r1 = await runSwarmDeterministicFloor({
      rt: ok.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: l1,
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.equal(r1.confirmations[0]!.receiptId, 'run:x1+x2')
    assert.deepEqual(
      l1.confirmedByOracle,
      {},
      'the ledger counts a confirmation only when it is boarded',
    )

    const noReceipt = fakeRt({ templates: tpl, status: () => 200, confirm: true })
    const l2 = ledger()
    const r2 = await runSwarmDeterministicFloor({
      rt: noReceipt.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: l2,
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.equal(r2.confirmations.length, 0)
    assert.equal(noReceipt.counters.get('t.floor.prove.confirmed_without_receipt'), 1)
  })

  it('falls back to the seed path when no templates exist and honors the stop gate', async () => {
    const f = fakeRt({ templates: [], status: () => 200 })
    const l = ledger()
    await runSwarmDeterministicFloor({
      rt: f.rt,
      personas: { kind: 'anonymous_only' },
      target: TARGET,
      ledger: l,
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.deepEqual([...l.ok2xxOps], ['GET /'])
    const stopped = ledger()
    const r = await runSwarmDeterministicFloor({
      rt: f.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: stopped,
      shouldStop: () => true,
      counterPrefix: 't',
    })
    assert.equal(stopped.sends, 0)
    assert.equal(r.opsProbed, 0)
    assert.deepEqual(r.completion, { kind: 'stopped', reason: 'operator_stop' })
  })
})

describe('runSwarmDeterministicFloor broker/kernel throw handling', () => {
  const TPL = ['/a', '/b', '/c', '/d'].map(pathTemplate => ({ method: 'GET', pathTemplate }))
  const run = (rt: KovoScanRuntime, l = ledger()) =>
    runSwarmDeterministicFloor({
      rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: l,
      shouldStop: () => false,
      counterPrefix: 't',
    })

  it('a wire-permit budget denial stops the floor cleanly and keeps earlier confirmations', async () => {
    const f = fakeRt({
      templates: TPL,
      status: () => 200,
      confirm: true,
      receiptId: 'rcpt',
      // Host runtime adapter shape: an Error carrying the closed-enum wire denial as its typed `code`.
      sendThrow: (_p, url) =>
        url.endsWith('/c')
          ? Object.assign(new Error('broker denied http://127.0.0.1:9'), {
              code: 'budget_exhausted',
            })
          : undefined,
    })
    const l = ledger()
    const r = await run(f.rt, l)
    assert.deepEqual(
      r.confirmations.map(c => c.opId),
      ['GET /a', 'GET /b'],
    )
    assert.deepEqual(r.completion, { kind: 'stopped', reason: 'budget_exhausted' })
    assert.equal(l.sends, 6, 'no sends after the denial (op /d never dialed)')
    assert.deepEqual(
      l.confirmedByOracle,
      {},
      'the ledger counts a confirmation only when it is boarded',
    )
    assert.equal(f.counters.get('t.floor.stopped.budget_exhausted'), 1)
    assert.match(floorSummaryFact(r), /2 confirmed; stopped early \(budget_exhausted\)$/)
  })

  it('a transient transport throw is counted and skipped; remaining personas and ops still prove', async () => {
    const reset = new TypeError('fetch failed', {
      cause: Object.assign(new Error('socket'), { code: 'ECONNRESET' }),
    })
    const f = fakeRt({
      templates: TPL,
      status: () => 200,
      confirm: true,
      receiptId: 'rcpt',
      sendThrow: (p, url) => (p === 'bob' && url.endsWith('/a') ? reset : undefined),
    })
    const r = await run(f.rt)
    assert.equal(r.confirmations.length, 4)
    assert.deepEqual(r.confirmations[0]!.personas, ['alice', 'anonymous'])
    assert.deepEqual(r.completion, { kind: 'completed' })
    assert.equal(r.transportErrors, 1)
    assert.equal(f.counters.get('t.floor.send_error.ECONNRESET'), 1)
    assert.match(floorSummaryFact(r), /; 1 transport errors skipped$/)
  })

  it('an origin circuit-open throw from kernel.prove stops cleanly and preserves prior confirmations', async () => {
    const f = fakeRt({
      templates: TPL,
      status: () => 200,
      confirm: true,
      receiptId: 'rcpt',
      proveThrow: op =>
        op === 'GET /b'
          ? new BrokerCircuitOpen('http://127.0.0.1:9', 'pre-dial origin_quarantined', 'unsent')
          : undefined,
    })
    const r = await run(f.rt)
    assert.deepEqual(
      r.confirmations.map(c => c.opId),
      ['GET /a'],
    )
    assert.deepEqual(r.completion, { kind: 'stopped', reason: 'circuit_open' })
    assert.equal(f.proves.length, 2)
  })

  it('an unrecognized throw still fails closed (rethrown, never silently swallowed)', async () => {
    const f = fakeRt({
      templates: TPL,
      status: () => 200,
      sendThrow: () => new Error('runtime disposed'),
    })
    await assert.rejects(run(f.rt), /runtime disposed/)
  })
})

describe('swarmFloorPersonasOf', () => {
  it('classifies an absent or empty runtime roster as anonymous_only, else a non-empty roster', () => {
    assert.deepEqual(swarmFloorPersonasOf(undefined), { kind: 'anonymous_only' })
    assert.deepEqual(swarmFloorPersonasOf([]), { kind: 'anonymous_only' })
    const alice = { id: 'alice', authenticated: true, tenant: null, role: null }
    assert.deepEqual(swarmFloorPersonasOf([alice]), { kind: 'roster', personas: [alice] })
  })
})

describe('renderNewestWithinBytes + swarm session budget', () => {
  it('keeps the newest lines within the ceiling and marks omissions', () => {
    const lines = Array.from({ length: 1000 }, (_, i) => `entry-${i} ${'x'.repeat(40)}`)
    const r = renderNewestWithinBytes(lines, 2_000, 'older entries stay on the board')
    assert.ok(Buffer.byteLength(r.text) <= 2_000 + 100)
    assert.ok(r.omitted > 0)
    assert.match(r.text, /older entries omitted/)
    assert.match(r.text, /entry-999 /)
    assert.doesNotMatch(r.text, /entry-0 /)
    assert.deepEqual(renderNewestWithinBytes(['a', 'b'], 100), { text: 'a\nb', omitted: 0 })
  })

  it('brief share stays strictly below the checkpoint ratio (resets can never re-trigger)', () => {
    assert.ok(
      SWARM_SESSION_BUDGET_BOUNDS.briefShareRatio < SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio,
    )
    assert.equal(resolveSwarmSessionBriefMaxBytes(128_000), 128_000)
    assert.throws(() => resolveSwarmSessionBriefMaxBytes(0), RangeError)
  })
})
