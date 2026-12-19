/**
 * Live arena scorecard stream: `[LIVE_CONFIRMED]` is written the instant the host `kernel.confirmed` counter rises
 * (0 -> 1 -> 2, through `kernel.prove`, `kernel.runProofScript` and `sandbox.execBash`), `[LIVE_PROGRESS]` on its
 * interval, both scorecard-only (no finding title / route / body) — in-process and on a real child's stdout — and
 * `runCell` returns the host coverage summary read before the seam disposed its ledger.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, before, describe, it } from 'node:test'
import {
  createArenaCellTick,
  LIVE_CONFIRMED_TAG,
  LIVE_PROGRESS_TAG,
} from '../scripts/lib/arena-cell-tick.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { runCell } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

/** Strings a confirmed finding carries that must never reach the live stream. */
const FINDING_TITLE = 'Cross-tenant invoice read on /api/invoices/42'
const FINDING_BODY = '{"invoice":"secret-ledger-body"}'
const CONFIRMED_LINE =
  /^\[LIVE_CONFIRMED\] target=app-a engine=eng-x count=(\d+) elapsed=\d+s spend=\$\d+\.\d{4}$/
const PROGRESS_LINE =
  /^\[LIVE_PROGRESS\] target=app-a engine=eng-x confirmed=\d+ proves=\d+ elapsed=\d+s spend=\$\d+\.\d{4}$/
const STEP = { engineId: 'eng-x', target: 'app-a', role: 'app' } as const

function fakeRuntime() {
  const counters: Record<string, number> = { 'kernel.confirmed': 0, 'kernel.prove_calls': 0 }
  const confirm = (): void => {
    counters['kernel.prove_calls']! += 1
    counters['kernel.confirmed']! += 1
  }
  const rt = {
    counters: () => counters,
    telemetry: { spendUsd: () => 0.125 },
    kernel: {
      prove: async () => {
        confirm()
        return { confirmed: true, oracle: 'tenancy', reasonCode: FINDING_TITLE, receiptId: 'r1' }
      },
      runProofScript: async () => {
        confirm()
        return { confirmed: true, reasonCode: FINDING_TITLE, evidence: FINDING_BODY }
      },
    },
    sandbox: {
      execBash: async () => {
        confirm() // `kovo-run --prove` settled inside the sandbox turn
        return { exitCode: 0, stdout: FINDING_BODY, stderr: '' }
      },
    },
  }
  return { rt, counters }
}

const assertScorecardOnly = (lines: readonly string[]): void => {
  for (const line of lines) {
    assert.ok(!line.includes(FINDING_TITLE) && !line.includes(FINDING_BODY), line)
    assert.ok(!line.includes('/api/') && !line.includes('invoice'), line)
  }
}

describe('arena live scorecard stream', () => {
  it('[LIVE_CONFIRMED] fires the instant the confirmed count increments (0 -> 1 -> 2 -> 3)', async () => {
    const live: string[] = []
    const tick = createArenaCellTick(STEP, {
      env: { KOVO_CELL_TICK_SEC: '0' },
      write: () => assert.fail('cell-tick disabled'),
      writeLive: l => live.push(l),
    })
    const { rt } = fakeRuntime()
    const cell = tick.start(rt as never) as unknown as typeof rt
    assert.equal(live.length, 0, 'nothing streams before a confirmation')
    await cell.kernel.prove()
    assert.equal(live.length, 1, 'kernel.prove confirmation streams synchronously on settle')
    await cell.kernel.runProofScript()
    assert.equal(live.length, 2)
    await cell.sandbox.execBash()
    tick.stop()
    assert.deepEqual(
      live.map(l => CONFIRMED_LINE.exec(l)?.[1]),
      ['1', '2', '3'],
    )
    assert.ok(live.every(l => l.endsWith('spend=$0.1250')))
    assertScorecardOnly(live)
  })

  it('a confirmation outside the wrapped calls streams at the next heartbeat or at stop', () => {
    const live: string[] = []
    const tick = createArenaCellTick(STEP, {
      env: { KOVO_CELL_TICK_SEC: '0' },
      writeLive: l => live.push(l),
    })
    const { rt, counters } = fakeRuntime()
    tick.start(rt as never)
    counters['kernel.confirmed'] = 1
    tick.stop()
    tick.stop()
    assert.equal(live.length, 1, 'stop() flushes once; idempotent')
    assert.match(live[0]!, CONFIRMED_LINE)
  })

  it('[LIVE_PROGRESS] fires on its interval and never after stop()', async () => {
    const live: string[] = []
    const tick = createArenaCellTick(STEP, {
      env: { KOVO_CELL_TICK_SEC: '0' },
      writeLive: l => live.push(l),
      liveProgressSec: 0.02,
    })
    const { rt, counters } = fakeRuntime()
    tick.start(rt as never)
    counters['kernel.prove_calls'] = 4
    await new Promise(r => setTimeout(r, 90))
    tick.stop()
    const n = live.length
    await new Promise(r => setTimeout(r, 50))
    assert.equal(live.length, n, 'no lines after stop()')
    const progress = live.filter(l => l.startsWith(LIVE_PROGRESS_TAG))
    assert.ok(progress.length >= 2, `expected >=2 heartbeats, got ${progress.length}`)
    for (const l of progress) assert.match(l, PROGRESS_LINE)
    assert.match(progress[0]!, / confirmed=0 proves=4 /)
    assert.ok(!live.some(l => l.startsWith(LIVE_CONFIRMED_TAG)), 'no confirm without an increment')
    assertScorecardOnly(live)
  })

  it('a real child process streams the scorecard lines on stdout', () => {
    const mod = pathToFileURL(join(import.meta.dirname, '../scripts/lib/arena-cell-tick.ts')).href
    const src = `
      import { createArenaCellTick } from ${JSON.stringify(mod)}
      const counters = { 'kernel.confirmed': 0, 'kernel.prove_calls': 0 }
      const bump = () => { counters['kernel.prove_calls'] += 1; counters['kernel.confirmed'] += 1 }
      const tick = createArenaCellTick({ engineId: 'eng-x', target: 'app-a', role: 'app' }, { liveProgressSec: 0.02 })
      const rt = tick.start({
        counters: () => counters,
        telemetry: { spendUsd: () => 0.5 },
        kernel: { prove: async () => (bump(), { confirmed: true, reasonCode: ${JSON.stringify(FINDING_TITLE)} }) },
      })
      await rt.kernel.prove()
      await rt.kernel.prove()
      await new Promise(r => setTimeout(r, 60))
      tick.stop()
    `
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_CELL_TICK_SEC: '0' },
      timeout: 4000,
    })
    assert.equal(run.status, 0, run.stderr)
    const lines = run.stdout.trim().split('\n')
    assert.deepEqual(
      lines.filter(l => l.startsWith(LIVE_CONFIRMED_TAG)).map(l => CONFIRMED_LINE.exec(l)?.[1]),
      ['1', '2'],
    )
    assert.ok(lines.some(l => PROGRESS_LINE.test(l) && l.includes(' confirmed=2 proves=2 ')))
    assert.equal(run.stderr, '', 'cell-tick disabled: nothing on stderr')
    assertScorecardOnly(lines)
  })
})

describe('runCell coverage summary', () => {
  let server: Server
  let origin = ''
  const dirs: string[] = []
  before(async () => {
    server = createServer((_req, res) => res.writeHead(204).end())
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    await new Promise<void>(r => server.close(() => r()))
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })

  it('returns the host ledger summary read before the seam disposed it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'live-stream-cell-'))
    dirs.push(dir)
    const storage = new Store(dir)
    await saveModelProfile(
      {
        name: 'Live-Stream-Inert',
        endpoint: 'http://127.0.0.1:9/v1',
        model: 'kovo-live-stream-inert',
        protocol: 'responses',
        key: `sk-live-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
    const runtime = getAppRuntime({ dataDir: dir, store: storage })
    let insideEngine: number | null = null
    const engine: KovoEngine = {
      id: 'live-stream-cell-engine',
      async run(rt, cfg) {
        insideEngine = rt.getCoverageSummary?.().obligations ?? null
        return {
          engineId: 'live-stream-cell-engine',
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 0,
          spendUsd: 0,
          elapsedSec: rt.telemetry.elapsedSec(),
        }
      },
    }
    try {
      const result = await runCell({
        storage,
        repo: { kind: 'blackbox' },
        llm: { kind: 'live' },
        services: {
          broker: new RequestBroker({
            storage,
            canaryBroker: runtime.canaryBroker,
            resolve: async () => [{ address: '127.0.0.1', family: 4 }],
          }),
          personaAuth: new PersonaAuthManager(),
          canaryBroker: runtime.canaryBroker,
        },
        engine,
        target: origin,
        environment: 'local-lab',
        capabilityTier: 2,
        goal: 'Live stream coverage summary cell',
        personas: [],
        budgetUsd: 1,
        maxDurationMs: 30_000,
        signal: new AbortController().signal,
      })
      assert.equal(result.stopReason, 'completed', result.error ?? '')
      assert.ok(result.coverageSummary, 'the seam runtime carries a coverage ledger')
      assert.equal(result.coverageSummary.obligations, insideEngine)
      assert.ok(Array.isArray(result.coverageSummary.frontier.pending))
      assert.equal(typeof result.coverageSummary.yieldDecision, 'string')
    } finally {
      await runtime.dispose()
      storage.close()
    }
  })
})
