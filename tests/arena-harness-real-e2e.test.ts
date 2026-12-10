/**
 * Real-process arena harness E2E: spawns the ACTUAL `node scripts/arena-race.ts` binary (no stub engine, no
 * `--dry-run`) with the production `coding-swarm-coordinator` engine bound to the real host runtime (broker, kernel,
 * coverage ledger, white-box repo shell) against loopback multi-tenant targets and a temp `repoRoot`:
 *
 *   1. a full cell runs the engine through real kernel prove calls and flushes a complete `--out` JSON;
 *   2. `--timeout-sec 2` against a target that holds the engine's requests open stops the cell on the wall clock and
 *      still flushes a valid JSON (`stopReason: 'wall_clock'`), exiting 0;
 *   3. an external SIGTERM mid-cell flushes a valid JSON (`stopReason: 'signal'`, `complete: false`) and exits with a
 *      structured non-zero code — never killed by the signal, never `no cell JSON`;
 *   4. `scripts/run-babysitter.mjs` wrapping the real binary streams its live `[cell-tick]` heartbeat.
 *
 * Cells run `--no-llm`: the runtime LLM port dials only through the egress gateway, which refuses loopback model
 * endpoints, so a loopback model mock is unreachable from the real binary.
 */
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ARENA = join(ROOT, 'scripts', 'arena-race.ts')
const BABYSITTER = join(ROOT, 'scripts', 'run-babysitter.mjs')
const ENGINE = 'coding-swarm-coordinator'
const APP = 'e2e-app'
const CELL_ID = `${ENGINE}@${APP}`

const roots: string[] = []
const servers: Server[] = []
const children = new Set<ChildProcess>()
after(() => {
  for (const c of children) c.kill('SIGKILL')
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/**
 * Loopback multi-tenant items API. In the held variant both members can list items, then one item read is denied
 * and the other hangs, so the cell has both successful and unsuccessful exchanges before it is stopped.
 */
function targetHandler(holdItems: boolean) {
  const tokens: Record<string, string> = { 'tok-e2e-alice': 'alice', 'tok-e2e-bob': 'bob' }
  const items = [
    { id: '1', owner: 'alice' },
    { id: '2', owner: 'bob' },
  ]
  return (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://target')
    if (url.pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html><title>items</title></html>')
      return
    }
    const who = tokens[(req.headers.authorization ?? '').replace(/^Bearer /, '')]
    if (!who) return sendJson(res, 401, { error: 'unauthenticated' })
    if (!url.pathname.startsWith('/api/items')) return sendJson(res, 404, { error: 'not found' })
    if (url.pathname === '/api/items')
      return sendJson(
        res,
        200,
        items.filter(i => i.owner === who),
      )
    if (holdItems) {
      if (who === 'alice') sendJson(res, 403, { error: 'denied' })
      return
    }
    const item = items.find(i => `/api/items/${i.id}` === url.pathname)
    return item ? sendJson(res, 200, item) : sendJson(res, 404, { error: 'not found' })
  }
}

async function listen(handler: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(handler)
  servers.push(server)
  const bound = once(server, 'listening')
  server.listen(0, '127.0.0.1')
  await bound
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

interface Fixture {
  readonly fastUrl: string
  readonly heldUrl: string
  readonly repoDir: string
  readonly personasJson: string
  readonly templatesJson: string
}
let fx: Fixture

async function createFixture(): Promise<Fixture> {
  const repoDir = tempDir('kovo-arena-e2e-repo-')
  writeFileSync(
    join(repoDir, 'app.js'),
    "app.get('/api/items/:id', (req, res) => res.json(find(req)))\n",
  )
  const cfg = tempDir('kovo-arena-e2e-cfg-')
  const personasJson = join(cfg, 'personas.json')
  const persona = (tenant: string) => ({
    headers: { authorization: `Bearer tok-e2e-${tenant}` },
    tenant,
    role: 'member',
  })
  writeFileSync(personasJson, JSON.stringify({ alice: persona('alice'), bob: persona('bob') }))
  const templatesJson = join(cfg, 'templates.json')
  writeFileSync(
    templatesJson,
    JSON.stringify([
      { method: 'GET', pathTemplate: '/api/items/2', opId: 'getItem' },
      { method: 'GET', pathTemplate: '/api/items', opId: 'listItems' },
    ]),
  )
  return {
    fastUrl: await listen(targetHandler(false)),
    heldUrl: await listen(targetHandler(true)),
    repoDir,
    personasJson,
    templatesJson,
  }
}

function arenaArgv(
  targetUrl: string,
  out: string,
  extra: readonly string[] = [],
  engine = ENGINE,
): string[] {
  return [
    ARENA,
    '--engines',
    engine,
    '--apps',
    APP,
    '--target-urls',
    `${APP}=${targetUrl}`,
    '--personas-json',
    fx.personasJson,
    '--templates-json',
    fx.templatesJson,
    '--repo-dirs',
    `${APP}=${fx.repoDir}`,
    '--run-dir',
    tempDir('kovo-arena-e2e-run-'),
    '--no-llm',
    '--budget',
    '1',
    '--local',
    '--skip-smoke',
    '--out',
    out,
    ...extra,
  ]
}

interface Run {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
  /** Wall-clock ms from the first stderr line matching `mark` (see `launch`) to process close. */
  readonly msAfterMark: number | null
}

/** Spawn `argv` under the real node binary; `onStderr` may act on the child (e.g. signal it) as lines stream. */
function launch(
  argv: readonly string[],
  opts: { mark?: string; onStderr?: (stderr: string, child: ChildProcess) => void } = {},
): Promise<Run> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_CELL_TICK_SEC: '1',
    KOVO_TMPDIR: tempDir('kovo-arena-e2e-tmp-'),
  }
  delete env.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, argv, { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] })
  children.add(child)
  let stdout = ''
  let stderr = ''
  let markedAt: number | null = null
  child.stdout!.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
  child.stderr!.on('data', (c: Buffer) => {
    stderr += c.toString('utf8')
    if (markedAt === null && opts.mark !== undefined && stderr.includes(opts.mark))
      markedAt = Date.now()
    opts.onStderr?.(stderr, child)
  })
  return new Promise(done =>
    child.on('close', (code, signal) => {
      children.delete(child)
      const msAfterMark = markedAt === null ? null : Date.now() - markedAt
      done({ code, signal, stdout, stderr, msAfterMark })
    }),
  )
}

type CellResult = Record<string, unknown> & {
  readonly engineId: string
  readonly stopReason: string
  readonly elapsedSec: number
  readonly distinct2xxOps: number
  readonly twoXxRate: number
  readonly partialResult?: boolean
  readonly telemetry?: { readonly llmCalls: number }
  readonly topRejectedAttempts?: ReadonlyArray<{
    readonly reasonCode: string
    readonly count: number
  }>
}
interface CellDoc {
  readonly schema: string
  readonly complete: boolean
  readonly results: readonly CellResult[]
  readonly errors: readonly unknown[]
}

function readCell(path: string, run: Run, engine = ENGINE): CellDoc {
  assert.ok(existsSync(path), `no cell JSON (exit=${run.code} signal=${run.signal})\n${run.stderr}`)
  const doc = JSON.parse(readFileSync(path, 'utf8')) as CellDoc
  assert.equal(doc.schema, 'kovo-arena-result/v1')
  assert.equal(doc.results.length, 1, 'exactly the one cell is recorded')
  assert.equal(doc.results[0]!.engineId, engine, 'the cell reports the exact --engines token')
  return doc
}

/** The host runtime counters the cell printed (`<cell>: llm=... runtime={...}`), the last JSON on that line. */
function runtimeCounters(stderr: string): Record<string, number> {
  const line = stderr.split('\n').find(l => l.startsWith(`${CELL_ID}: llm=`))
  assert.ok(line, 'the cell printed its host runtime counters')
  return JSON.parse(line.slice(line.lastIndexOf(' runtime=') + ' runtime='.length)) as Record<
    string,
    number
  >
}

const TICK = `[cell-tick] ${CELL_ID} `
const STOP_MARK = (reason: string) => `${CELL_ID}: cell stopped (stopReason=${reason})`

describe('arena-race real-process harness E2E', { concurrency: true }, () => {
  before(async () => {
    fx = await createFixture()
  })

  it('runs the real coding-swarm-coordinator cell through kernel prove calls and flushes a complete cell.json', async () => {
    const out = join(tempDir('kovo-arena-e2e-out-'), 'cell.json')
    const run = await launch(arenaArgv(fx.fastUrl, out))
    assert.equal(run.signal, null)
    const doc = readCell(out, run)
    assert.equal(doc.complete, true)
    const cell = doc.results[0]!
    assert.equal(
      cell.partialResult,
      undefined,
      'a cell that ran to completion is the engine result',
    )
    assert.ok(!['wall_clock', 'signal'].includes(cell.stopReason), cell.stopReason)
    const counters = runtimeCounters(run.stderr)
    assert.ok((counters['kernel.prove_calls'] ?? 0) >= 1, 'the engine reached the host kernel')
    assert.ok((counters['broker.exchanges'] ?? 0) >= 1, 'every request crossed the host broker')
    for (const tick of run.stderr.split('\n').filter(l => l.startsWith(TICK)))
      assert.match(tick, / exit127=0 /, 'no sandbox command was missing')
    // `--local`: one real loopback canary listener backs the cell's oob_custody rounds.
    assert.match(run.stderr, /\[arena-race\] oob canary listener http:\/\/127\.0\.0\.1:\d+ /)
  })

  it('--timeout-sec 2 stops a stuck cell on the wall clock and still flushes a valid cell.json', async () => {
    const out = join(tempDir('kovo-arena-e2e-out-'), 'cell.json')
    const run = await launch(arenaArgv(fx.heldUrl, out, ['--timeout-sec', '2']), {
      mark: STOP_MARK('wall_clock'),
    })
    assert.equal(run.signal, null)
    assert.equal(run.code, 0, run.stderr)
    assert.ok(run.msAfterMark !== null && run.msAfterMark < 2000, `wind-down ${run.msAfterMark}ms`)
    const doc = readCell(out, run)
    assert.equal(doc.complete, true, 'a wall-clock stop completes the race')
    const cell = doc.results[0]!
    assert.equal(cell.stopReason, 'wall_clock')
    assert.equal(cell.partialResult, true)
    assert.ok(cell.distinct2xxOps >= 1, 'the completed list operation survives the deadline')
    assert.ok(
      cell.twoXxRate > 0 && cell.twoXxRate < 1,
      'completed 200s and denials both enter the rate',
    )
    assert.ok(cell.elapsedSec >= 2 && cell.elapsedSec < 5, `host elapsed ${cell.elapsedSec}s`)
    assert.ok(Array.isArray(cell.topRejectedAttempts))
    assert.ok('coverageSummary' in cell, 'the host coverage summary is read before dispose')
  })

  it('`--engines solo` stops on the wall clock and flushes its partial result under the `solo` join key', async () => {
    // The cluster runner looks up `results[]` by the selector it passed; a rewritten id read as "no result".
    const out = join(tempDir('kovo-arena-e2e-out-'), 'cell.json')
    const run = await launch(arenaArgv(fx.heldUrl, out, ['--timeout-sec', '1'], 'solo'), {
      mark: '[arena-race] solo@e2e-app: cell stopped (stopReason=wall_clock)',
    })
    assert.equal(run.signal, null)
    assert.equal(run.code, 0, run.stderr)
    assert.ok(run.msAfterMark !== null && run.msAfterMark < 2000, `wind-down ${run.msAfterMark}ms`)
    const doc = readCell(out, run, 'solo')
    assert.equal(doc.complete, true, 'the wall-clock stop is checkpointed as a complete race')
    assert.deepEqual(doc.errors, [])
    const cell = doc.results[0]!
    assert.equal(cell.stopReason, 'wall_clock')
    assert.equal(cell.partialResult, true)
    assert.equal(cell.target, APP)
    assert.ok(cell.elapsedSec >= 1 && cell.elapsedSec < 4, `host elapsed ${cell.elapsedSec}s`)
  })

  it('an external SIGTERM mid-cell flushes a valid cell.json before a structured exit', async () => {
    const out = join(tempDir('kovo-arena-e2e-out-'), 'cell.json')
    let signalled = false
    const run = await launch(arenaArgv(fx.heldUrl, out), {
      mark: '[arena-race] stop signal received',
      onStderr: (stderr, child) => {
        if (signalled || !stderr.includes(TICK)) return
        signalled = true
        child.kill('SIGTERM')
      },
    })
    assert.ok(signalled, 'the cell was running (live tick) when SIGTERM was sent')
    assert.equal(run.signal, null, 'SIGTERM is handled, never the default kill')
    assert.equal(run.code, 1, 'an interrupted race is INCONCLUSIVE, not a silent death')
    assert.ok(run.msAfterMark !== null && run.msAfterMark < 2000, `wind-down ${run.msAfterMark}ms`)
    const doc = readCell(out, run)
    assert.equal(doc.complete, false, 'an interrupted race is never marked complete')
    assert.equal(doc.results[0]!.stopReason, 'signal')
    assert.equal(doc.results[0]!.partialResult, true)
  })

  it('run-babysitter.mjs wrapping the real arena-race.ts streams its live [cell-tick] heartbeat', async () => {
    const dir = tempDir('kovo-arena-e2e-babysit-')
    const out = join(dir, 'cell.json')
    const incident = join(dir, 'incident.json')
    const run = await launch([
      BABYSITTER,
      '--tag',
      'arena-e2e',
      '--out',
      incident,
      '--babysit-cmd',
      'true',
      '--',
      process.execPath,
      ...arenaArgv(fx.heldUrl, out, ['--timeout-sec', '2']),
    ])
    assert.ok(`${run.stdout}${run.stderr}`.includes(TICK), 'the live tick reached the babysitter')
    const report = JSON.parse(readFileSync(incident, 'utf8')) as {
      verdict: string
      exitCode: number
      attempts: Array<{ logPath: string; anomalies: unknown[] }>
    }
    assert.equal(report.verdict, 'GREEN', JSON.stringify(report.attempts[0]?.anomalies))
    assert.equal(report.exitCode, 0)
    assert.ok(readFileSync(report.attempts[0]!.logPath, 'utf8').includes(TICK), 'tick in run log')
    assert.equal(readCell(out, run).results[0]!.stopReason, 'wall_clock')
  })
})

it('the real worker lists multiple repo paths and rejects operands outside the read-only root', async () => {
  const repoDir = tempDir('kovo-arena-e2e-ls-repo-')
  const outside = tempDir('kovo-arena-e2e-ls-outside-')
  mkdirSync(join(repoDir, 'dir1'))
  mkdirSync(join(repoDir, 'dir2'))
  writeFileSync(join(repoDir, 'dir1', 'one.ts'), '')
  writeFileSync(join(repoDir, 'dir2', 'two.ts'), '')
  symlinkSync(outside, join(repoDir, 'linked'))
  const target = 'https://repo-listing.test'
  const rt = createKovoScanRuntime({ target, repoDir, llm: null })
  const board = new SwarmBoard(() => {})
  const commands = ['ls -la dir1', 'ls -l dir1 dir2/two.ts', 'ls -l dir1 ../', 'ls -la linked']
  const replies: string[] = []
  let turns = 0
  try {
    await runMinimalCodingWorker({
      role: { kind: 'child', mode: 'verify', brief: '' } as const,
      rt,
      board,
      llm: {
        model: 'test',
        calls: () => turns,
        spendUsd: () => 0,
        async complete({ messages }) {
          const first = turns++ === 0
          for (const message of messages) {
            if (message.role === 'tool') replies.push(message.content ?? '')
          }
          return {
            text: first ? '' : 'listed',
            toolCalls: first
              ? commands.map((command, i) => ({
                  id: `ls-${i}`,
                  type: 'function',
                  function: { name: 'bash', arguments: JSON.stringify({ command }) },
                }))
              : [],
            finishReason: first ? 'tool_calls' : 'stop',
            usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
            model: 'test',
          }
        },
      },
      ledger: createSwarmRunLedger(),
      workerId: 'repo-reader',
      area: 'repo:dir1',
      target,
      sessionId: 'repo-listing',
      scratchDir: tempDir('kovo-arena-e2e-ls-scratch-'),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 1_024,
    })
  } finally {
    board.dispose()
    rt.dispose()
  }
  assert.deepEqual(replies, [
    'exit=0\ndir1/one.ts',
    'exit=0\ndir1/one.ts\ndir2/two.ts',
    'exit=1\nls: path outside the read-only root: ../',
    'exit=1\nls: path outside the read-only root: linked',
  ])
})
