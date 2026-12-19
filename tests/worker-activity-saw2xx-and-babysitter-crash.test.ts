/**
 * Canary-10 v10 #2b / #6 guards (`<5s`, `$0`):
 *   1. `unprovedDiffRoutes` lists only structural wire signals: never a 401/403-only route, a 2xx byte delta or a flip;
 *   2. the floor surfaces `allAuthed401Ops` (every authenticated persona answered 401) in `floorSummaryFact`;
 *   3. a pool child's own `kovo-board lead` feeds its per-turn `leads_posted` / `reads_since_lead` tail facts, and the
 *      `child_audit` doctrine asks for leads on discovery;
 *   4. the babysitter classifies scan-error exits, nonzero `failed=` tallies and fatal V8 aborts as `cell_failed`
 *      (classifier unit + the real `scripts/run-babysitter.mjs` process).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { classifyLine } from '../scripts/lib/run-babysitter-classify.mts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  EXCHANGE_ID_HEADER,
  floorSummaryFact,
  runSwarmDeterministicFloor,
  type SwarmFloorPersonas,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-c10v10-'))
  roots.push(d)
  return d
}

describe('WorkerActivity.unprovedDiffRoutes structural signals only', () => {
  const ex = (path: string, status: number, bytes = 10) => ({ method: 'GET', path, status, bytes })
  const sig = (path: string, owner: string) => ({
    method: 'GET',
    path,
    foreignCanaryHits: [{ source: 'round_mint' as const, persona: owner, offset: 0, snippet: '' }],
  })

  it('a 401/403-only route never enters unprovedDiffs', () => {
    const a = new WorkerActivity()
    a.noteExplore([ex('/a/1', 401), ex('/a/2', 401), ex('/b', 403), ex('/b', 401)], 0)
    assert.deepEqual(a.unprovedDiffRoutes(), [])
  })

  it('a 2xx byte delta or a 2xx/5xx flip is never a signal (noise); a foreign canary lists until proved', () => {
    const a = new WorkerActivity()
    const noisy = [ex('/d', 200, 10), ex('/d', 200, 99), ex('/f', 200), ex('/f', 503)]
    a.noteExplore(noisy, 0)
    a.noteRoundSignals(
      'r1',
      noisy.map(e => ({ ...e, foreignCanaryHits: [] })),
    )
    assert.deepEqual(a.unprovedDiffRoutes(), [])
    assert.doesNotMatch(a.progressFacts(), /unproved_signals/)
    a.noteRoundSignals('r2', [sig('/d/7', 'alice'), sig('/f', 'bob')])
    assert.deepEqual(a.unprovedDiffRoutes(), ['GET /d/:id', 'GET /f'])
    a.noteProveAttempt()
    assert.deepEqual(
      a.unprovedDiffRoutes(),
      ['GET /d/:id', 'GET /f'],
      'an attempt alone retires nothing',
    )
    const settled = {
      confirmed: false,
      oracle: 'tenancy_canary',
      round: 1,
      reasonCode: 'not_applicable',
    } as const
    a.noteProveOutcome({ oracle: 'tenancy_canary', opId: 'GET /d/9' }, settled)
    assert.deepEqual(a.unprovedDiffRoutes(), ['GET /f'])
  })

  it('a 5xx-only route (no 2xx) is never a diff', () => {
    const a = new WorkerActivity()
    a.noteExplore([ex('/e', 500), ex('/e', 502)], 0)
    assert.deepEqual(a.unprovedDiffRoutes(), [])
  })
})

describe('floor allAuthed401Ops raw fact', () => {
  const PERSONAS: SwarmFloorPersonas = {
    kind: 'roster',
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
      { id: 'anonymous', authenticated: false, tenant: null, role: null },
    ],
  }
  const runFloor = (status: (persona: string, url: string) => number) => {
    let seq = 0
    const rt = {
      broker: {
        async send(persona: string, req: { url: string }) {
          seq += 1
          return {
            status: status(persona, req.url),
            headers: { [EXCHANGE_ID_HEADER]: `x${seq}` },
            body: JSON.stringify({ persona }),
          }
        },
        factLogCount: () => seq,
      },
      kernel: {
        prove: async (i: { oracle: string }) => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'no_probe_arm',
        }),
      },
      vault: {
        listTemplates: () => [
          { method: 'GET', pathTemplate: '/a' },
          { method: 'GET', pathTemplate: '/b' },
          { method: 'GET', pathTemplate: '/c' },
        ],
        listConcreteGets: () => [],
        roleDenialCount: () => 0,
      },
      surface: { read: () => null },
      repo: null,
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    } as unknown as KovoScanRuntime
    return runSwarmDeterministicFloor({
      rt,
      personas: PERSONAS,
      target: 'http://127.0.0.1:9/',
      ledger: { ...createSwarmRunLedger() },
      shouldStop: () => false,
      counterPrefix: 't',
    })
  }

  it('counts ops where every authenticated persona was answered 401 and renders the fact', async () => {
    // /a: both authed 401 (counted); /b: alice 200 / bob 401 (mixed, not counted); /c: all 200.
    const r = await runFloor((p, url) => {
      if (url.endsWith('/a')) return p === 'anonymous' ? 200 : 401
      if (url.endsWith('/b')) return p === 'bob' ? 401 : 200
      return 200
    })
    assert.equal(r.allAuthed401Ops, 1)
    assert.deepEqual(r.completion, { kind: 'completed' })
    assert.match(
      floorSummaryFact(r),
      /; 1 op\(s\) answered HTTP 401 to every authenticated persona$/,
    )
  })

  it('omits the 401 note when no op was all-authed-401', async () => {
    const r = await runFloor(() => 200)
    assert.equal(r.allAuthed401Ops, 0)
    assert.doesNotMatch(floorSummaryFact(r), /HTTP 401/)
  })
})

describe('audit lead streaming facts', () => {
  it('noteLead resets reads_since_lead; the pair is elided losslessly before the first lead', () => {
    const a = new WorkerActivity()
    a.noteCommand()
    assert.doesNotMatch(a.progressFacts(), /leads_posted/)
    a.noteLead()
    a.noteCommand()
    a.noteCommand()
    assert.match(a.progressFacts(), / · leads_posted 1 · reads_since_lead 2$/)
  })

  it('an audit child receives immediate lead guidance and sees its post in the next [host progress] tail', async () => {
    const dir = tmp()
    const controller = new AbortController()
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    const seen: SwarmLlmRequest['messages'][] = []
    const turns: SwarmLlmResponse[] = [
      {
        text: '',
        toolCalls: [
          {
            id: 't1',
            type: 'function',
            function: {
              name: 'bash',
              arguments: JSON.stringify({
                command: 'kovo-board lead other "guard missing at a.ts:3"',
              }),
            },
          },
        ],
        finishReason: 'tool_calls',
        usage,
        model: 'mock',
      },
      { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'mock' },
    ]
    const rt = {
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: [],
      repo: null,
      kernel: {
        postSourceLead: () => {},
        listOracles: () => [],
        prove: async () => ({ confirmed: false, oracle: 'none', reasonCode: 'none' }),
        runProofScript: async () => ({ confirmed: false }),
      },
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    } as unknown as MinimalSwarmRuntime
    const board = new SwarmBoard(() => {})
    const pool = new SwarmWorkerPool({
      rt,
      llm: {
        model: 'mock',
        calls: () => seen.length,
        spendUsd: () => 0,
        complete: async req => {
          seen.push([...req.messages])
          return turns.shift() ?? turns.at(-1)!
        },
      },
      board,
      ledger: createSwarmRunLedger(),
      target: 'http://127.0.0.1:9/',
      sessionPrefix: 'c10v10',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      budgetUsd: 1,
      deadlineMs: () => Date.now() + 60_000,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: () => {},
      failRun: err => {
        throw err
      },
      now: Date.now,
    })
    try {
      assert.equal(board.claimArea('w1', 'area'), true)
      board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'area' })
      pool.launch({ workerId: 'w1', mode: 'audit', area: 'area', brief: 'audit' })
      await pool.drain()
      const opening = seen[0]?.find(message => message.role === 'user')
      assert.match(String(opening?.content), /Post each concrete lead the moment you find it/)
      const progress = seen
        .slice(1)
        .map(m =>
          m.findLast(x => x.role === 'user' && String(x.content).startsWith('[host progress]')),
        )
      assert.match(String(progress[0]?.content), / · leads_posted 1 · reads_since_lead 0/)
    } finally {
      controller.abort()
      pool.dispose()
      board.dispose()
    }
  })
})

describe('babysitter crash classification', () => {
  for (const [line, code] of [
    ['[org-bench] app: scan error (exit 134)', 'scan_error_exit'],
    ['TOTAL cells=4 ok=3 failed=1 inert=0', 'failed_nonzero'],
    [
      'FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory',
      'fatal_v8_crash',
    ],
    ['# Fatal error in , line 0', 'fatal_v8_crash'],
  ] as const) {
    it(`${code}: ${line}`, () => {
      assert.deepEqual(classifyLine(line), { kind: 'cell_failed', code, line })
    })
  }

  it('failed=0 and ordinary output stay unclassified', () => {
    assert.equal(classifyLine('TOTAL cells=4 ok=4 failed=0 inert=0'), null)
    assert.equal(classifyLine('scanned 12 routes; no errors'), null)
  })

  it(
    'real run-babysitter process: a crashed scan that exits 0 is never GREEN',
    { timeout: 15_000 },
    () => {
      const dir = tmp()
      const child = join(dir, 'child.cjs')
      writeFileSync(
        child,
        `console.log('[org-bench] app: scan error (exit 134)'); setTimeout(() => process.exit(0), 200)`,
      )
      const stub = join(dir, 'stub.cjs')
      writeFileSync(
        stub,
        `const v = { verdict: 'ABORT_SYSTEMIC', rootCause: 'scan crashed', fileLine: 'x.ts:1', isKernelFile: false,
  recommendedFixLease: [], fixSummary: '' }
require('node:fs').writeFileSync(process.env.KOVO_BABYSIT_OUT, '\`\`\`json\\n' + JSON.stringify(v) + '\\n\`\`\`\\n')`,
      )
      const out = join(dir, 'incident.json')
      const args = [
        join(REPO_ROOT, 'scripts/run-babysitter.mjs'),
        '--out',
        out,
        '--grace-ms',
        '500',
        '--babysit-cmd',
        `node ${stub}`,
        '--',
        process.execPath,
        child,
      ]
      const { status: code } = spawnSync(process.execPath, args, {
        env: { ...process.env, KOVO_TMPDIR: dir },
        stdio: 'ignore',
        timeout: 10_000,
      })
      const report = JSON.parse(readFileSync(out, 'utf8')) as {
        verdict: string
        attempts: { anomalies: { kind: string; code: string }[] }[]
      }
      assert.notEqual(code, 0)
      assert.notEqual(report.verdict, 'GREEN')
      assert.deepEqual(
        report.attempts[0]!.anomalies.map(a => [a.kind, a.code]),
        [['cell_failed', 'scan_error_exit']],
      )
    },
  )
})
