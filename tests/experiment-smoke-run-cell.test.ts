/**
 * `scripts/experiment-smoke.ts` over the production `Execution` spine (RETIRE-ARENA-FAKE-HOST Stage 2c): the live gate
 * runs each micro-run through `runCell` (in-process seam), never the retired `kovo-scan-runtime*` adapter.
 *
 * Rung 1 (real process, loopback only): the CLI is spawned end to end. A `--import` preload inside the child starts the
 * 127.0.0.1 target + clean-twin apps (each logging the credential it received) and registers a probe engine. Asserts
 * the exit code, the liveness summary, per-cell durable transcripts under `--transcript-dir`, the `--coverage-dir`
 * snapshot, and twin credential isolation on the wire.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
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
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** A free loopback port (bound, read, released) for the child's app to listen on. */
async function freePort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>(r => probe.listen(0, '127.0.0.1', r))
  const { port } = probe.address() as AddressInfo
  probe.closeAllConnections()
  await new Promise<void>(r => probe.close(() => r()))
  return port
}

/**
 * Child preload: two loopback apps (200 only for their own bearer token; every request's credential appended to
 * `seenLog`) and a probe engine doing one credentialed GET, one transcript turn and one (rejected) kernel prove.
 */
function writePreload(
  dir: string,
  engineId: string,
  apps: Readonly<Record<'target' | 'twin', { port: number; token: string }>>,
  seenLog: string,
): string {
  const registry = pathToFileURL(join(ROOT, 'src', 'server', 'experiments', 'registry.ts')).href
  const file = join(dir, 'probe-preload.ts')
  writeFileSync(
    file,
    `import { appendFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { registerExperimentEngine } from ${JSON.stringify(registry)}
for (const [label, app] of Object.entries(${JSON.stringify(apps)})) {
  const server = createServer((req, res) => {
    const auth = String(req.headers.authorization ?? '')
    appendFileSync(${JSON.stringify(seenLog)}, label + ' ' + auth + '\\n')
    res.writeHead(auth === 'Bearer ' + app.token ? 200 : 401, { 'content-type': 'application/json' })
    res.end('{"id":1}')
  })
  await new Promise(r => server.listen(app.port, '127.0.0.1', r))
}
registerExperimentEngine(
  { id: ${JSON.stringify(engineId)}, owner: 'smoke', createdAt: '2026-12-09T00:00:00Z', hypothesis: 'h',
    winMetric: 'w', killCriterion: 'k', status: 'active' },
  {
    id: ${JSON.stringify(engineId)},
    experimental: true,
    async run(rt, cfg) {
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

const personaFile = (dir: string, name: string, origin: string, token: string): string => {
  const file = join(dir, `${name}.json`)
  writeFileSync(
    file,
    JSON.stringify({ origin, personas: { member: { authKind: 'bearer', secret: token } } }),
  )
  return file
}

describe('experiment-smoke live gate over runCell (real process, loopback)', () => {
  it('runs target + clean twin through the production seam: ALIVE, transcripts, coverage, twin isolation', async () => {
    const dir = tempDir('kovo-smoke-runcell-')
    const transcripts = join(dir, 'transcripts')
    const coverage = join(dir, 'coverage')
    const seenLog = join(dir, 'seen.log')
    writeFileSync(seenLog, '')
    const engineId = 'smoke-runcell-probe'
    const apps = {
      target: { port: await freePort(), token: 'cell-target-tok' },
      twin: { port: await freePort(), token: 'cell-twin-tok' },
    }
    const origin = (p: { port: number }): string => `http://127.0.0.1:${p.port}`
    const childEnv: NodeJS.ProcessEnv = { ...process.env, KOVO_WARM_FARM_STATE_DIR: '' }
    delete childEnv.NODE_TEST_CONTEXT
    const preload = pathToFileURL(writePreload(dir, engineId, apps, seenLog)).href
    const run = spawnSync(
      process.execPath,
      [
        ...['--import', preload, SCRIPT, '--engine', engineId],
        ...['--target', origin(apps.target), '--twin', origin(apps.twin)],
        ...['--personas-json', personaFile(dir, 'target', origin(apps.target), apps.target.token)],
        ...['--twin-personas', personaFile(dir, 'twin', origin(apps.twin), apps.twin.token)],
        ...['--no-llm', '--json', '--transcript-dir', transcripts, '--coverage-dir', coverage],
      ],
      { cwd: ROOT, env: childEnv, encoding: 'utf8', timeout: 30_000 },
    )
    assert.equal(run.status, 0, run.stderr)
    const doc = JSON.parse(run.stdout) as {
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
    const seen = readFileSync(seenLog, 'utf8').split('\n')
    assert.ok(seen.includes('target Bearer cell-target-tok'), seen.join('\n'))
    assert.ok(seen.includes('twin Bearer cell-twin-tok'), seen.join('\n'))
    assert.ok(!seen.some(l => l.startsWith('twin ') && l.includes('cell-target-tok')))
  })
})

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
