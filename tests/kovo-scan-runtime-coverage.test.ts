/**
 * C39-W1-A: `createKovoScanRuntime` feeds its run-scoped `HostCoverageLedger` / `HostCompletionGate` passively from
 * the real host ports against a loopback target:
 *   - C39-E3 broker hops + attached-page navigations -> replay-proof discovery observations + black-box frontier;
 *   - C39-E4 `kernel.prove` + `kernel.runProofScript` verdicts -> classified, settled on the exact attempt signature;
 *   - C39-E5 `repo.readSlice` + workspace reads through `sandbox.execBash` -> source modules inspected;
 *   - `rt.coverage` / `rt.getCoverageSummary()` (incl. a `coverageResume` round trip), and `experiment-smoke`
 *     keeping the whole kernel port (`runProofScript`) plus the coverage port on its instrumented runtime.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'

import {
  RUNTIME_EXCHANGE_ID_HEADER,
  createKovoScanRuntime,
  type HostedKovoScanRuntime,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import { parseSmokeArgs, runLiveSmoke } from '../scripts/experiment-smoke.ts'

const PAGES: Record<string, { type: string; body: string }> = {
  '/': {
    type: 'text/html',
    body: '<html><a href="/api/items">items</a><a href="/about">about</a><form action="/login" method="post"></form></html>',
  },
  '/about': { type: 'text/html', body: '<html><a href="/api/items">items</a></html>' },
  '/api/items': {
    type: 'application/json',
    body: JSON.stringify({
      items: [{ id: 'a1', name: 'one' }],
      _links: { next: { href: '/api/items/page/2' } },
    }),
  },
  '/api/session': { type: 'application/json', body: JSON.stringify({ ok: true }) },
}

let server: Server
let base = ''
const dirs: string[] = []
const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB

const tmp = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server = createServer((req, res) => {
    const page = PAGES[new URL(req.url ?? '/', 'http://x').pathname]
    res.writeHead(page ? 200 : 404, { 'content-type': page?.type ?? 'text/plain' })
    res.end(page?.body ?? 'not found')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
})

const PERSONAS = {
  alice: { headers: { authorization: 'Bearer alice-fixture-token' }, tenant: 't1', role: 'user' },
}

function runtime(
  extra: Partial<Parameters<typeof createKovoScanRuntime>[0]> = {},
): HostedKovoScanRuntime {
  return createKovoScanRuntime({ target: base, personas: PERSONAS, ...extra })
}

const counter = (rt: HostedKovoScanRuntime, name: string): number => rt.counters()[name] ?? 0

describe('C39-E3 black-box discovery edges from broker hops and page navigations', () => {
  it('mines broker responses replay-proof and seeds the black-box frontier', async () => {
    const rt = runtime()
    try {
      await rt.broker.send('anonymous', { method: 'GET', url: '/' })
      const observed = counter(rt, 'coverage.blackbox.discovery_observations')
      assert.ok(observed > 0, 'coverage.blackbox.discovery_observations > 0')
      await rt.broker.send('anonymous', { method: 'GET', url: '/' })
      assert.equal(
        counter(rt, 'coverage.blackbox.discovery_observations'),
        observed,
        'an identical replay never adds observations',
      )
      const summary = rt.getCoverageSummary()
      assert.ok(
        summary.blackBox !== null && summary.blackBox.singletons > 0,
        'black-box run is unsaturated',
      )
      const pending = summary.frontier.pending.filter(o => o.pathTemplate === '/api/items')
      assert.deepEqual(pending.map(o => `${o.actorRole}:${o.oracleFamily}`).sort(), [
        'alice:cross_tenant_read',
        'anonymous:cross_tenant_read',
      ])
      await rt.broker.send('anonymous', { method: 'GET', url: '/about' })
      assert.ok(
        counter(rt, 'coverage.blackbox.discovery_observations') > observed,
        'a second independent source corroborates the species',
      )
    } finally {
      rt.dispose()
    }
  })

  it('mines attached-page navigations (rendered HTML) into the same frontier', async () => {
    const page = {
      goto: async () => ({ status: () => 200 }),
      title: async () => 'Reports',
      content: async () => '<html><a href="/reports/annual">annual</a></html>',
    }
    const rt = runtime({ browserPages: { alice: page } })
    try {
      const nav = await rt.browser.navigate('alice', '/reports')
      assert.equal(nav.status, 200)
      assert.ok(counter(rt, 'coverage.blackbox.discovery_observations') > 0)
      assert.ok(
        rt.getCoverageSummary().frontier.pending.some(o => o.pathTemplate === '/reports/annual'),
      )
    } finally {
      rt.dispose()
    }
  })
})

describe('C39-E4 prove verdicts are classified onto exact attempt signatures', () => {
  it('kernel.prove settles on the evidence exchange signature', async () => {
    const rt = runtime()
    try {
      const res = await rt.broker.send('alice', { method: 'GET', url: '/api/items?page=1' })
      const exchangeId = res.headers[RUNTIME_EXCHANGE_ID_HEADER]!
      const verdict = await rt.kernel.prove({
        oracle: 'bola',
        hypothesis: 'h',
        evidenceRefs: [exchangeId],
      })
      assert.equal(verdict.confirmed, false)
      assert.equal(counter(rt, 'coverage.prove_outcomes_classified'), 1)
      const attempt = rt.coverage
        .exportSnapshot()
        .obligations.find(o => o.kind === 'attempt' && o.pathTemplate === '/api/items')
      assert.ok(attempt, 'a query-shaped attempt mints its own exact signature')
      assert.equal(attempt.actorRole, 'alice')
      assert.equal(
        attempt.oracleFamily,
        'cross_tenant_read',
        'alias folds onto the canonical family',
      )
      assert.equal(attempt.attempts, 1)
      assert.equal(attempt.lastReasonCode, verdict.reasonCode)
    } finally {
      rt.dispose()
    }
  })

  it('kernel.runProofScript settles on the decisive probe exchange; unkeyed verdicts are counted', async () => {
    const rt = runtime()
    try {
      const outcome = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        script: `await kovo.http('alice', '/api/session')`,
      })
      assert.equal(outcome.confirmed, false)
      assert.equal(counter(rt, 'coverage.prove_outcomes_classified'), 1)
      const settled = rt.coverage
        .exportSnapshot()
        .obligations.find(o => o.pathTemplate === '/api/session')
      assert.ok(settled)
      assert.equal(settled.actorRole, 'alice')
      assert.equal(settled.oracleFamily, 'cross_tenant_read')
      assert.equal(settled.attempts, 1)

      await rt.kernel.runProofScript({ oracle: 'not_an_oracle', script: '1' })
      assert.equal(counter(rt, 'coverage.prove_outcomes_classified'), 1)
      assert.equal(counter(rt, 'coverage.prove_outcomes_unkeyed'), 1, 'no probe exchange => no key')
    } finally {
      rt.dispose()
    }
  })
})

function writeRepo(files: Record<string, string>): string {
  const repo = tmp('kovo-c39w1a-repo-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  return repo
}

describe('C39-E5 passive source-inspection attribution (white-box)', () => {
  it('seeds from the projection; readSlice and shell reads mark modules inspected', async () => {
    const repo = writeRepo({
      'server/routes/admin.js':
        "const router = require('express').Router()\nrouter.get('/admin/users', (req, res) => res.json([]))\nmodule.exports = router\n",
      'server/lib/util.js': "module.exports.fetchPath = p => fetch('/api/items' + p)\n",
    })
    const commands: string[] = []
    const rt = runtime({
      repoDir: repo,
      shellSession: {
        shellExec: async (req: { command: string }) => {
          commands.push(req.command)
          return {
            exitCode: 0,
            signal: null,
            timedOut: false,
            durationMs: 1,
            stdout: '',
            stderr: '',
            totalBytes: 0,
            truncated: false,
          }
        },
      },
    })
    try {
      await rt.projectSurface({
        outDir: tmp('kovo-c39w1a-surface-'),
        mode: 'accelerated',
        replay: false,
      })
      assert.ok(
        counter(rt, 'coverage.seeded.source_modules') >= 2,
        'source-modules.json seeds the frontier',
      )
      const before = rt.getCoverageSummary().sourceModules
      assert.equal(before.inspected, 0)

      await rt.repo!.readSlice('server/routes/admin.js', 1, 2)
      assert.equal(counter(rt, 'coverage.source_modules_inspected'), 1)

      await rt.sandbox!.execBash({
        command: 'LC_ALL=C sed -n 1,20p server/lib/util.js | head -5',
        cwd: '/workspace/repo',
      })
      assert.equal(commands.length, 1)
      assert.equal(counter(rt, 'coverage.source_modules_inspected'), 2)
      const inspected = rt.coverage
        .exportSnapshot()
        .sourceModules.filter(m => m.inspected)
        .map(m => m.rel)
      assert.deepEqual(inspected.sort(), ['server/lib/util.js', 'server/routes/admin.js'])
    } finally {
      rt.dispose()
    }
  })
})

describe('rt.coverage port, summary, and resume', () => {
  it('exposes the completion gate and resumes the exported frontier', async () => {
    const rt = runtime()
    let snapshot: unknown
    try {
      await rt.broker.send('anonymous', { method: 'GET', url: '/' })
      const summary = rt.getCoverageSummary()
      assert.ok(summary.obligations > 0)
      const work = rt.coverage.claimNextObligation('w1')
      assert.ok(work !== null && work.kind === 'obligation', 'claims the best open obligation')
      const directive = rt.coverage.requestYieldOrComplete('w1')
      assert.equal(directive.decision, 'continue')
      snapshot = JSON.parse(JSON.stringify(rt.coverage.exportSnapshot()))
    } finally {
      rt.dispose()
    }
    const resumed = runtime({ coverageResume: snapshot })
    try {
      assert.equal(counter(resumed, 'coverage.resumed'), 1)
      assert.deepEqual(resumed.coverage.exportSnapshot(), snapshot)
    } finally {
      resumed.dispose()
    }
    assert.throws(
      () => runtime({ coverageResume: { version: 99 } }),
      'a malformed snapshot fails closed',
    )
  })
})

describe('experiment-smoke keeps the full kernel + coverage ports on its instrumented runtime', () => {
  const seen: {
    runProofScript: string
    listOracles: string
    coverage: boolean
    summary: boolean
  }[] = []
  const engine: KovoEngine = {
    id: 'coverage-port-probe-smoke',
    experimental: true,
    async run(rt: KovoScanRuntime, cfg) {
      await rt.broker.send('anonymous', { method: 'GET', url: '/' })
      seen.push({
        runProofScript: typeof rt.kernel.runProofScript,
        listOracles: typeof rt.kernel.listOracles,
        coverage: rt.coverage !== undefined,
        summary: (rt.getCoverageSummary?.().obligations ?? 0) > 0,
      })
      return {
        engineId: engine.id,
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
  registerExperimentEngine(
    {
      id: engine.id,
      owner: 'arena-team',
      createdAt: '2026-12-08T00:00:00Z',
      hypothesis: 'h',
      winMetric: 'coverage port reachable',
      killCriterion: 'port dropped',
      status: 'active',
    },
    engine,
  )

  it('spreads ...rt.kernel and persists the per-cell coverage snapshot', async () => {
    const coverageDir = tmp('kovo-c39w1a-coverage-')
    await runLiveSmoke(
      parseSmokeArgs(['--engine', engine.id, '--target', base, '--coverage-dir', coverageDir]),
    )
    assert.deepEqual(seen, [
      { runProofScript: 'function', listOracles: 'function', coverage: true, summary: true },
    ])
    const file = join(coverageDir, `${engine.id}@target.coverage.json`)
    assert.ok(existsSync(file), 'non-aborted cell writes its resumable snapshot')
    const snap = JSON.parse(readFileSync(file, 'utf8')) as {
      version: number
      obligations: unknown[]
    }
    assert.equal(snap.version, 1)
    assert.ok(snap.obligations.length > 0)
  })
})
