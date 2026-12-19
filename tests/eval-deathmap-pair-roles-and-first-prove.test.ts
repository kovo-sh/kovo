/**
 * Fail-closed recall evaluation: `sqlite-funnel-reader.mjs` never reads a missing / unknown `findings` table as 0,
 * `recall-death-map.mjs` ranks recall bottlenecks over pair TARGETS only (clean twins feed `fp_safety`), coding-swarm
 * tool counters are tool CALLS (never turns), per-worker first-prove turns yield exact min / max, and the grouped
 * tool-replay peek reports whether it rewrote the request. In-process death-map `main()` over real temp SQLite, plus
 * one real-process markdown CLI run (< 5s).
 */
import { describe, it, after, before } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { classifyPairMember } from '../scripts/lib/arena-pair-eligibility.mts'
import { createTurnProgress } from '../src/server/core/budgets/turn-gate.ts'
import { peekGroupedToolReplay } from '../src/server/runtime/llm/responses-grouped-tool-replay.ts'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

type Rec = Record<string, any>

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const { main: recallDeathMapMain } = (await import(pathToFileURL(SCRIPT).href)) as {
  main: (argv: string[], write: (s: string) => void) => Promise<number>
}
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'eval-deathmap-'))
const MANIFEST = writeRecallCorpusManifest(ROOT, {
  app: 'train',
  'app-twin': 'clean_twin',
  graphapp: 'train',
  'graphapp-clean': 'clean_twin',
  shop: 'train',
  'shop-twin': 'clean_twin',
})
after(() => rmSync(ROOT, { recursive: true, force: true }))

interface CellSpec {
  findings: 'ok' | 'missing' | 'unknown_schema'
  confirmed?: number
  ok?: number
  total?: number
  events?: Array<{ kind: string; detail: Rec; runId?: string }>
}

function makeDb(cohortDir: string, name: string, spec: CellSpec): string {
  const path = join(ROOT, cohortDir, name, 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, method TEXT NOT NULL, path_and_query TEXT NOT NULL,
      status INTEGER NOT NULL);`)
  // One transaction: autocommit would fsync every fixture row on a disk-backed tmp dir.
  db.exec('BEGIN')
  if (spec.findings === 'ok') {
    db.exec('CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL)')
    for (let i = 0; i < (spec.confirmed ?? 0); i++)
      db.prepare('INSERT INTO findings VALUES (?, ?)').run(`f${i}`, 'confirmed')
  } else if (spec.findings === 'unknown_schema') {
    db.exec('CREATE TABLE findings (id TEXT PRIMARY KEY, blob TEXT)')
    db.prepare('INSERT INTO findings VALUES (?, ?)').run('f0', 'confirmed')
  }
  const insX = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?)')
  for (let i = 0; i < (spec.total ?? 0); i++)
    insX.run(`x${i}`, 'GET', `/r/${i}`, i < (spec.ok ?? 0) ? 200 : 403)
  const insE = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, 0)',
  )
  for (const e of spec.events ?? [])
    insE.run(e.runId ?? 'r1', e.kind, 'x', JSON.stringify(e.detail))
  db.exec('COMMIT')
  db.close()
  return path
}

async function deathMap(args: string[]): Promise<{ code: number; report: Rec; stdout: string }> {
  let stdout = ''
  const code = await recallDeathMapMain(['--corpus-manifest', MANIFEST, ...args], (s: string) => {
    stdout += s
  })
  assert.equal(code, 0, stdout)
  return { code, report: JSON.parse(stdout) as Rec, stdout }
}

describe('sqlite-funnel-reader: findings provenance fails closed', () => {
  makeDb('broken', 'graphapp-clean', { findings: 'missing', ok: 1, total: 100 })
  makeDb('broken', 'app-twin', { findings: 'unknown_schema', ok: 1, total: 100 })
  makeDb('broken', 'app', { findings: 'missing', ok: 1, total: 100 })
  let report: Rec = {}
  before(async () => {
    report = (await deathMap(['--runs-dir', join(ROOT, 'broken'), '--json'])).report
  })
  const by = (n: string) => report.targets.find((t: Rec) => t.target === n)

  it('a missing / unknown-schema findings table is unavailable, never 0', () => {
    assert.equal(by('graphapp-clean').confirmed, null)
    assert.equal(by('graphapp-clean').findingsStatus, 'unavailable')
    assert.equal(by('graphapp-clean').findingsUnavailableReason, 'findings_table_missing')
    assert.equal(by('app-twin').confirmed, null)
    assert.equal(by('app-twin').findingsUnavailableReason, 'findings_schema_unknown')
    assert.equal(report.findings_unavailable, 3)
  })

  it('an unreadable twin makes fp_safety unavailable; an unreadable target never triggers', () => {
    assert.equal(report.fp_safety.status, 'unavailable')
    assert.deepEqual(report.fp_safety.unavailable_cells.sort(), ['app-twin', 'graphapp-clean'])
    assert.deepEqual(by('app').triggers, [], 'unknown confirmed count is not a 0-confirmed cliff')
    assert.equal(report.rankedBottleneck, null)
  })
})

describe('recall-death-map: pair-role eligibility', () => {
  it('a clean-twin-only cohort reports controls and ranks 0 recall bottlenecks', async () => {
    makeDb('twins', 'graphapp-clean', { findings: 'ok', confirmed: 0, ok: 1, total: 200 })
    makeDb('twins', 'shop-twin', { findings: 'ok', confirmed: 0, ok: 2, total: 300 })
    const { report, stdout } = await deathMap(['--runs-dir', join(ROOT, 'twins'), '--json'])
    assert.equal(report.control_cells, 2)
    assert.equal(report.fp_safety.status, 'pass')
    assert.equal(report.rankedBottleneck, null, 'a clean twin is never RANKED_BOTTLENECK')
    for (const t of report.targets) {
      assert.equal(t.pairRole, 'clean_twin')
      assert.deepEqual(t.triggers, [])
    }
    assert.ok(!stdout.includes('FUNNEL_CLIFF'))
  })

  it('targets still rank beside twins; a confirming twin fails fp_safety', async () => {
    makeDb('mixed', 'graphapp', { findings: 'ok', confirmed: 0, ok: 5, total: 100 })
    makeDb('mixed', 'graphapp-clean', { findings: 'ok', confirmed: 1, ok: 1, total: 400 })
    const { report } = await deathMap(['--runs-dir', join(ROOT, 'mixed'), '--json'])
    assert.equal(report.rankedBottleneck.target, 'graphapp')
    assert.equal(report.fp_safety.status, 'fail')
    assert.deepEqual(report.fp_safety.fp_cells, ['graphapp-clean'])
    // Real-process CLI wiring (markdown mode): the one subprocess run in this file.
    const md = spawnSync(
      process.execPath,
      [SCRIPT, '--corpus-manifest', MANIFEST, '--runs-dir', join(ROOT, 'mixed')],
      { encoding: 'utf8' },
    )
    assert.match(md.stdout, /RANKED_BOTTLENECK #1: graphapp —/)
    assert.match(md.stdout, /FP_SAFETY: fail/)
  })

  it('classifyPairMember: metadata, suffix convention, contradictions', () => {
    assert.equal(classifyPairMember({ target: 'graphapp' }), 'target')
    assert.equal(classifyPairMember({ target: 'graphapp-clean' }), 'clean_twin')
    assert.equal(classifyPairMember({ target: 'graphapp-twin' }), 'clean_twin')
    assert.equal(classifyPairMember({ target: 'graphapp', cohort: 'clean_twin' }), 'clean_twin')
    assert.equal(classifyPairMember({ target: 'graphapp', role: 'twin' }), 'clean_twin')
    assert.equal(classifyPairMember({ target: 'graphapp', cohort: 'train' }), 'target')
    assert.equal(classifyPairMember({ target: 'graphapp-clean', cohort: 'train' }), 'unknown')
    assert.equal(
      classifyPairMember({ target: 'graphapp', cohort: 'clean_twin', cleanTwin: false }),
      'unknown',
    )
    assert.equal(classifyPairMember({ target: '' }), 'unknown')
  })
})

describe('turn-gate per-worker first-prove -> exact min / max through the reader', () => {
  it('multi-worker counters carry _sum/_workers + histogram; the reader derives exact min and max', async () => {
    const counters = new Map<string, number>()
    const bump = (n: string, d = 1) => {
      const key = `coding_swarm_minimal.${n}`
      counters.set(key, (counters.get(key) ?? 0) + d)
    }
    const progress = () =>
      createTurnProgress({ spendUsd: () => 0, elapsedSec: () => 0, now: () => 0, counter: bump })
    const firstProveTurns = [4, 9, 2]
    for (const turn of firstProveTurns) {
      const p = progress()
      p.noteProve(turn)
      p.noteProve(turn + 5) // later proves never re-emit
    }
    assert.equal(counters.get('coding_swarm_minimal.turns_to_first_prove_sum'), 15)
    assert.equal(counters.get('coding_swarm_minimal.turns_to_first_prove_workers'), 3)
    assert.equal(counters.has('coding_swarm_minimal.turns_to_first_prove'), false)

    const engineCounters = {
      ...Object.fromEntries(counters),
      'coding_swarm_minimal.tool.sandbox_exec': 7,
      'coding_swarm_minimal.tool.read_only': 3,
      'coding_swarm_minimal.turn': 12,
    }
    makeDb('swarm', 'shop', {
      findings: 'ok',
      confirmed: 1,
      ok: 50,
      total: 60,
      events: [
        {
          kind: 'v9.option7.counters_checkpoint',
          detail: { engineCounters: { 'coding_swarm_minimal.tool.sandbox_exec': 5 } },
        },
        {
          kind: 'v9.option7.completed',
          detail: { turnsExecuted: 12, confirmedCount: 1, engineCounters },
        },
      ],
    })
    const { report } = await deathMap(['--runs-dir', join(ROOT, 'swarm'), '--json'])
    const t = report.targets[0]
    assert.deepEqual(t.firstProve, { workers: 3, sum: 15, min: 2, max: 9 })
    assert.deepEqual(t.toolCallsByTool, [
      { tool: 'sandbox_exec', count: 7 },
      { tool: 'read_only', count: 3 },
    ])
    assert.equal(t.toolCallsTotal, 10, 'cumulative snapshots: latest value, never summed')
    assert.equal(t.turnsTotal, 12, 'turns come from turn sources only')
  })

  it('without any turn source, turnsTotal is null (tool calls never substitute)', async () => {
    makeDb('noturns', 'app', {
      findings: 'ok',
      confirmed: 1,
      events: [{ kind: 'agent.tool_call', detail: { tool: 'repo_bash' } }],
    })
    const t = (await deathMap(['--runs-dir', join(ROOT, 'noturns'), '--json'])).report.targets[0]
    assert.equal(t.turnsTotal, null)
    assert.equal(t.toolCallsTotal, 1)
  })
})

describe('grouped tool replay: interleaving indicator', () => {
  const settings = {
    endpoint: 'http://127.0.0.1:1/eval-deathmap-replay',
    model: 'replay-model',
    protocol: 'responses' as const,
  }
  const rawBody = JSON.stringify({
    input: [
      { type: 'function_call', call_id: 'a', name: 't', arguments: '{}' },
      { type: 'function_call', call_id: 'b', name: 't', arguments: '{}' },
      { type: 'function_call_output', call_id: 'a', output: '1' },
      { type: 'function_call_output', call_id: 'b', output: '2' },
    ],
  })
  const sse = (frames: Rec[]) =>
    new Response(frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join(''), {
      headers: { 'content-type': 'text/event-stream' },
    })

  it('accepted stream: interleaved=false and the peeked response is replayed unchanged', async () => {
    const frames = [{ type: 'response.created' }, { type: 'response.output_text.delta' }]
    const peek = await peekGroupedToolReplay(settings, rawBody, sse(frames), 1 << 20)
    assert.equal(peek.interleaved, false)
    assert.equal(peek.retryBody, null)
    if (peek.retryBody === null) assert.match(await peek.response.text(), /output_text\.delta/)
  })

  it('in-stream request rejection: interleaved=true with the rewritten retry body', async () => {
    const frames = [
      { type: 'response.created' },
      { type: 'error', error: { type: 'invalid_request_error' } },
    ]
    const peek = await peekGroupedToolReplay(settings, rawBody, sse(frames), 1 << 20)
    assert.equal(peek.interleaved, true)
    assert.ok(peek.retryBody !== null)
    const order = (JSON.parse(peek.retryBody) as Rec).input.map(
      (i: Rec) => `${i.type}:${i.call_id}`,
    )
    assert.deepEqual(order, [
      'function_call:a',
      'function_call_output:a',
      'function_call:b',
      'function_call_output:b',
    ])
  })
})
