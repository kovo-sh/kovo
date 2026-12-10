/**
 * `scripts/experiment-smoke.ts` over the production `Execution` spine (RETIRE-ARENA-FAKE-HOST Stage 2c): the live gate
 * runs each micro-run through `runCell` (in-process seam), never the retired `kovo-scan-runtime*` adapter.
 *
 * Rung 1 (real process, loopback only): the CLI is spawned end to end with a probe engine registered by a `--import`
 * preload, against a 127.0.0.1 target + clean twin. Asserts exit codes, the liveness summary, per-cell durable
 * transcripts under `--transcript-dir`, the `--coverage-dir` snapshot, and twin credential isolation on the wire.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { declaredSmokePersonas } from '../scripts/experiment-smoke.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'experiment-smoke.ts')
const dirs: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

/** `<origin-label> <authorization>` per request the loopback apps received. */
const seen: string[] = []
const listen = async (label: string, token: string): Promise<Server> => {
  const server = createServer((req, res) => {
    const auth = String(req.headers.authorization ?? '')
    seen.push(`${label} ${auth}`)
    res.writeHead(auth === `Bearer ${token}` ? 200 : 401, { 'content-type': 'application/json' })
    res.end('{"id":1}')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return server
}
const originOf = (s: Server): string => `http://127.0.0.1:${(s.address() as AddressInfo).port}`

let target: Server
let twin: Server
before(async () => {
  target = await listen('target', 'cell-target-tok')
  twin = await listen('twin', 'cell-twin-tok')
})
after(async () => {
  await Promise.all([target, twin].map(s => new Promise<void>(r => s.close(() => r()))))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Preload registering a probe engine: one credentialed GET, one transcript turn, one (rejected) kernel prove. */
function writeProbePreload(dir: string, engineId: string, mode: 'alive' | 'crash'): string {
  const registry = pathToFileURL(join(ROOT, 'src', 'server', 'experiments', 'registry.ts')).href
  const file = join(dir, 'probe-engine.ts')
  writeFileSync(
    file,
    `import { registerExperimentEngine } from ${JSON.stringify(registry)}
registerExperimentEngine(
  { id: ${JSON.stringify(engineId)}, owner: 'smoke', createdAt: '2026-12-09T00:00:00Z', hypothesis: 'h',
    winMetric: 'w', killCriterion: 'k', status: 'active' },
  {
    id: ${JSON.stringify(engineId)},
    experimental: true,
    async run(rt, cfg) {
      if (${JSON.stringify(mode)} === 'crash') throw new Error('probe plumbing dead')
      const res = await rt.broker.send('member', { method: 'GET', url: cfg.target + '/api/items/1' })
      rt.transcript.recordTurn({ sessionId: 's1', turnIndex: 0, role: 'assistant', content: 'plan' })
      const verdict = await rt.kernel.prove({
        oracle: 'not-a-routable-oracle',
        hypothesis: 'liveness',
        evidenceRefs: [res.headers['x-kovo-exchange-id'] ?? 'none'],
      })
      return { engineId: ${JSON.stringify(engineId)}, target: cfg.target, confirmedCount: verdict.confirmed ? 1 : 0,
        nonAuthzConfirmedCount: 0, confirmedByOracle: {}, distinct2xxOps: 0, twoXxRate: 0, turnsUsed: 1,
        spendUsd: 0, elapsedSec: rt.telemetry.elapsedSec() }
    },
  },
)
`,
  )
  return file
}

function runSmoke(
  preload: string,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ['--import', pathToFileURL(preload).href, SCRIPT, ...args],
      { cwd: ROOT, env: { ...process.env, KOVO_WARM_FARM_STATE_DIR: '' } },
    )
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => (stdout += String(d)))
    child.stderr.on('data', d => (stderr += String(d)))
    child.on('error', reject)
    child.on('close', code => resolve({ code, stdout, stderr }))
  })
}

const personaFile = (dir: string, name: string, origin: string, token: string): string => {
  const file = join(dir, `${name}.json`)
  writeFileSync(
    file,
    JSON.stringify({ origin, personas: { member: { authKind: 'bearer', secret: token } } }),
  )
  return file
}

describe(
  'experiment-smoke live gate over runCell (real process, loopback)',
  { concurrency: true },
  () => {
    it('runs target + clean twin through the production seam: ALIVE, transcripts, coverage, twin isolation', async () => {
      const dir = tempDir('kovo-smoke-runcell-')
      const transcripts = join(dir, 'transcripts')
      const coverage = join(dir, 'coverage')
      const engineId = 'smoke-runcell-probe'
      seen.length = 0
      const { code, stdout, stderr } = await runSmoke(writeProbePreload(dir, engineId, 'alive'), [
        ...['--engine', engineId, '--target', originOf(target), '--twin', originOf(twin)],
        ...['--personas-json', personaFile(dir, 'target', originOf(target), 'cell-target-tok')],
        ...['--twin-personas', personaFile(dir, 'twin', originOf(twin), 'cell-twin-tok')],
        ...['--no-llm', '--json', '--transcript-dir', transcripts, '--coverage-dir', coverage],
      ])
      assert.equal(code, 0, stderr)
      const doc = JSON.parse(stdout) as {
        ok: boolean
        telemetry: Record<string, number>
        cells: { target: { transcriptDir: string; durableTranscriptTurns: number } | null }
        surface: { templatesProjected: number } | null
      }
      assert.equal(doc.ok, true)
      assert.equal(doc.telemetry.authenticated2xxOps, 1)
      assert.equal(doc.telemetry.proveCallsAttempted, 1)
      assert.equal(doc.telemetry.cleanTwinConfirmed, 0)
      assert.ok(doc.surface, 'the cell projected /surface/ through runCell')
      assert.equal(doc.cells.target?.durableTranscriptTurns, 1)
      const cellDir = join(transcripts, `${engineId}_target`)
      assert.equal(doc.cells.target?.transcriptDir, cellDir)
      assert.ok(readdirSync(join(cellDir, 'agent-sessions')).some(f => f.endsWith('.sqlite')))
      assert.ok(existsSync(join(cellDir, 'kovo.sqlite')), 'the cell ran over its own Store')
      const snap = JSON.parse(
        readFileSync(join(coverage, `${engineId}@target.coverage.json`), 'utf8'),
      )
      assert.equal((snap as { version: number }).version, 1)
      assert.ok(seen.includes('target Bearer cell-target-tok'), seen.join('\n'))
      assert.ok(seen.includes('twin Bearer cell-twin-tok'), seen.join('\n'))
      assert.ok(!seen.some(l => l.startsWith('twin ') && l.includes('cell-target-tok')))
    })

    it('exits 1 with process_clean_exit when the engine throws inside the cell', async () => {
      const dir = tempDir('kovo-smoke-runcell-crash-')
      const { code, stdout } = await runSmoke(
        writeProbePreload(dir, 'smoke-runcell-crash', 'crash'),
        [...['--engine', 'smoke-runcell-crash', '--target', originOf(target), '--no-llm']],
      )
      assert.equal(code, 1)
      assert.match(stdout, /FAIL process_clean_exit/)
      assert.match(stdout, /probe plumbing dead/)
      assert.match(stdout, /first-contact liveness: DEAD/)
    })
  },
)

describe('experiment-smoke cell personas and spine guard', () => {
  it('declares cookie / Authorization / first-header primaries and skips credential-less entries', () => {
    const declared = declaredSmokePersonas({
      c: {
        cookies: { sid: 'a', csrf: 'b' },
        headers: { 'X-Org': 'o' },
        tenant: 't1',
        role: 'admin',
      },
      h: { headers: { 'X-Api-Key': 'k', authorization: 'Bearer z' } },
      x: { headers: { 'X-Token': 'v' } },
      anon: {},
    })
    assert.deepEqual(
      declared.map(p => [p.id, p.authKind, p.headerName ?? null, p.secret, p.extraHeaders]),
      [
        ['c', 'cookie', null, 'sid=a; csrf=b', { 'X-Org': 'o' }],
        ['h', 'header', 'authorization', 'Bearer z', { 'X-Api-Key': 'k' }],
        ['x', 'header', 'X-Token', 'v', {}],
      ],
    )
    assert.deepEqual(
      [declared[0]!.tenantId, declared[0]!.role, declared[1]!.tenantId],
      ['t1', 'admin', 'tenant-h'],
    )
  })

  it('imports nothing from the retired kovo-scan-runtime adapter', () => {
    const src = readFileSync(SCRIPT, 'utf8')
    assert.doesNotMatch(src, /from ['"][^'"]*kovo-scan-runtime-[^'"]*['"]/)
    assert.match(src, /from '\.\.\/src\/server\/app\/run-cell\.ts'/)
  })
})
