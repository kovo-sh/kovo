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
import {
  EXCHANGE_ID_HEADER,
  renderNewestWithinBytes,
  runSwarmDeterministicFloor,
} from '../src/server/experiments/swarm-shared.ts'
import type { SwarmFloorLedger } from '../src/server/experiments/swarm-shared.ts'

const TARGET = 'http://127.0.0.1:9/'

function fakeRt(opts: {
  templates: { method: string; pathTemplate: string }[]
  status: (persona: string, url: string) => number
  confirm?: boolean
  receiptId?: string
}) {
  const proves: RuntimeProveInput[] = []
  const counters = new Map<string, number>()
  let seq = 0
  const rt = {
    broker: {
      async send(persona: string, req: { url: string }) {
        seq += 1
        return {
          status: opts.status(persona, req.url),
          headers: { [EXCHANGE_ID_HEADER]: `x${seq}` },
          body: '{}',
        }
      },
      factLogCount: () => seq,
    },
    kernel: {
      async prove(input: RuntimeProveInput) {
        proves.push(input)
        return {
          confirmed: opts.confirm === true,
          oracle: input.oracle,
          reasonCode: opts.confirm ? 'ok' : 'no_probe_arm',
          ...(opts.receiptId ? { receiptId: opts.receiptId } : {}),
        }
      },
    },
    vault: { listTemplates: () => opts.templates, roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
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
  ok2xxOps: new Set(),
  confirmedByOracle: {},
})

const PERSONAS = [
  { id: 'alice', authenticated: true },
  { id: 'bob', authenticated: true },
  { id: 'anonymous', authenticated: false },
]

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
    assert.equal(l1.confirmedByOracle['bola'], 1)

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
      personas: undefined,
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
