/**
 * recall-death-map.mjs: read-only kovo.sqlite -> secret-free recall-funnel death-map + objective
 * Recall-Council triggers (FUNNEL_CLIFF / LOW_CONVERSION / RANKED_BOTTLENECK). Uses real temp SQLite DBs.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'rdm-'))
const MANIFEST = writeRecallCorpusManifest(ROOT, {
  formapp: 'train',
  docapp: 'train',
  'healthy-app': 'train',
  legacy: 'train',
})
const SECRET = 'Bearer sk-live-canary-9f8e7d6c5b4a'
const BODY_MARKER = 'RAW_BODY_CANARY_do_not_print'

after(() => rmSync(ROOT, { recursive: true, force: true }))

interface TargetSpec {
  confirmed: number
  ok: number
  total: number
  /** Retired Turn-0 Server Action pairing counters an older DB may still carry (must be ignored). */
  legacyPaired?: number
  legacySourceOnly?: number
  rejections?: Record<string, number>
  tools?: Record<string, number>
  turns?: number
}

function makeDb(name: string, spec: TargetSpec): string {
  const dir = join(ROOT, 'runs', name)
  mkdirSync(dir, { recursive: true })
  const path = join(dir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, finding TEXT NOT NULL);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, method TEXT NOT NULL, path_and_query TEXT NOT NULL,
      status INTEGER NOT NULL, req_headers TEXT NOT NULL, resp_body TEXT NOT NULL);
    CREATE TABLE assignments (id TEXT PRIMARY KEY, turns_used INTEGER NOT NULL DEFAULT 0);
  `)
  const insF = db.prepare('INSERT INTO findings VALUES (?, ?, ?)')
  for (let i = 0; i < spec.confirmed; i++)
    insF.run(`f${i}`, 'confirmed', JSON.stringify({ title: BODY_MARKER }))
  insF.run('fp', 'pending', '{}')
  const insX = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?)')
  for (let i = 0; i < spec.total; i++) {
    const status = i < spec.ok ? 200 : 403
    insX.run(
      `x${i}`,
      'GET',
      `/api/item/${i}?token=${SECRET}`,
      status,
      JSON.stringify({ cookie: SECRET }),
      BODY_MARKER,
    )
  }
  const insE = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, 0)',
  )
  if (spec.legacyPaired !== undefined) {
    insE.run(
      'r1',
      'session.static_surface.built',
      BODY_MARKER,
      JSON.stringify({
        serverActionsPaired: spec.legacyPaired,
        serverActionsSourceOnly: spec.legacySourceOnly,
        tenantHeaders: 2,
      }),
    )
  }
  for (const [code, n] of Object.entries(spec.rejections ?? {})) {
    for (let i = 0; i < n; i++) {
      insE.run(
        'r1',
        'v9.option7.verify_result',
        SECRET,
        JSON.stringify({
          tool: 'verify_finding',
          confirmed: false,
          reason: `${code}: ${SECRET} ${BODY_MARKER}`,
        }),
      )
    }
  }
  for (const [tool, n] of Object.entries(spec.tools ?? {})) {
    for (let i = 0; i < n; i++)
      insE.run('r1', 'agent.tool_call', SECRET, JSON.stringify({ tool, args: SECRET }))
  }
  insE.run('r1', 'agent.tool_call', 'x', JSON.stringify({ tool: SECRET }))
  insE.run('r1', 'noise', 'x', 'not-json')
  db.prepare('INSERT INTO assignments VALUES (?, ?)').run('a1', spec.turns ?? 0)
  db.close()
  return path
}

makeDb('formapp', {
  confirmed: 0,
  ok: 120,
  total: 200,
  legacyPaired: 9,
  legacySourceOnly: 162,
  tools: { run_sandbox_script: 40, repo_bash: 25, verify_finding: 5 },
  turns: 80,
})
makeDb('docapp', {
  confirmed: 0,
  ok: 1,
  total: 239,
  legacyPaired: 3,
  legacySourceOnly: 1,
  rejections: { missing_role_restriction_premise: 14, status_mismatch: 2 },
  turns: 60,
})
makeDb('healthy-app', {
  confirmed: 4,
  ok: 85,
  total: 100,
  legacyPaired: 10,
  legacySourceOnly: 2,
  turns: 40,
})

const UB_JSON = join(ROOT, 'ub.json')
writeFileSync(
  UB_JSON,
  JSON.stringify({
    aggregate: { verifierCeilingPct: 100 },
    cases: [
      { app: 'healthy-app', expectedConfirmed: true, confirmed: true, outcome: 'ran' },
      { app: 'healthy-app', expectedConfirmed: true, confirmed: true, outcome: 'ran' },
      { app: 'docapp', expectedConfirmed: true, confirmed: true, outcome: 'ran' },
      { app: 'docapp', expectedConfirmed: false, confirmed: false, outcome: 'ran' },
    ],
  }),
)

function run(args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, '--corpus-manifest', MANIFEST, ...args], {
    encoding: 'utf8',
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

interface Target {
  target: string
  confirmed: number
  agentic2xxRate: number | null
  tenantHeadersObserved: number | null
  turnsTotal: number
  toolCallsByTool: Array<{ tool: string; count: number }>
  top3Rejections: Array<{ reasonCode: string; count: number }>
  ubCeiling: number | null
  triggers: string[]
  cliffReasons: string[]
}

describe('recall-death-map funnel extraction', () => {
  const r = run(['--runs-dir', join(ROOT, 'runs'), '--ub-json', UB_JSON, '--json'])
  const report = JSON.parse(r.stdout) as {
    targets: Target[]
    rankedBottleneck: { target: string; cliff: string }
  }
  const by = (name: string) => report.targets.find(t => t.target === name)!

  it('exits 0 and discovers all three targets', () => {
    assert.equal(r.code, 0, r.stderr)
    assert.deepEqual(report.targets.map(t => t.target).sort(), ['docapp', 'formapp', 'healthy-app'])
  })

  it('ignores retired Turn-0 Server Action pairing counters (no paired-action cliff)', () => {
    const t = by('formapp')
    assert.equal(t.confirmed, 0)
    for (const retired of ['pairedActions', 'sourceOnlyActions', 'pairedActionRatio'])
      assert.ok(!(retired in t), `${retired} must not be projected`)
    assert.equal(t.tenantHeadersObserved, 2)
    assert.deepEqual(t.triggers, [])
    assert.deepEqual(t.cliffReasons, [])
    assert.deepEqual(t.toolCallsByTool[0], { tool: 'run_sandbox_script', count: 40 })
    assert.equal(t.toolCallsByTool.length, 3)
    assert.equal(t.turnsTotal, 80)
  })

  it('flags the Docapp-like 2xx cliff + rejection wall and LOW_CONVERSION', () => {
    const t = by('docapp')
    assert.equal(t.agentic2xxRate, Math.round((1 / 239) * 1000) / 1000)
    assert.ok(t.cliffReasons.includes('low_2xx_rate'))
    assert.ok(t.cliffReasons.includes('rejection_wall:missing_role_restriction_premise'))
    assert.deepEqual(t.top3Rejections[0], {
      reasonCode: 'missing_role_restriction_premise',
      count: 14,
    })
    assert.equal(t.ubCeiling, 1)
    assert.deepEqual(t.triggers, ['FUNNEL_CLIFF', 'LOW_CONVERSION'])
  })

  it('leaves the healthy target trigger-free', () => {
    const t = by('healthy-app')
    assert.equal(t.confirmed, 4)
    assert.equal(t.agentic2xxRate, 0.85)
    assert.equal(t.ubCeiling, 2)
    assert.deepEqual(t.triggers, [])
  })

  it('RANKED_BOTTLENECK picks the steepest cliff (Docapp)', () => {
    assert.equal(report.rankedBottleneck.target, 'docapp')
    assert.equal(report.rankedBottleneck.cliff, 'low_2xx_rate')
  })

  it('never leaks secrets, bodies, or paths in JSON or Markdown', () => {
    const md = run(['--runs-dir', join(ROOT, 'runs'), '--ub-json', UB_JSON])
    assert.equal(md.code, 0, md.stderr)
    for (const out of [r.stdout, md.stdout]) {
      assert.ok(!out.includes('sk-live-canary'), 'secret leaked')
      assert.ok(!out.includes(BODY_MARKER), 'body leaked')
      assert.ok(!out.includes('/api/item'), 'path leaked')
      assert.ok(!out.includes(ROOT), 'host path leaked')
    }
    assert.ok(md.stdout.split('\n').length <= 45)
    assert.match(md.stdout, /RANKED_BOTTLENECK #1: docapp/)
    assert.match(md.stdout, /\| formapp \| 0 \|/)
  })
})

describe('recall-death-map CLI contract', () => {
  it('supports explicit --sqlite name=path and older schemas without events', () => {
    const p = join(ROOT, 'old', 'kovo.sqlite')
    mkdirSync(dirname(p), { recursive: true })
    const db = new DatabaseSync(p)
    db.exec(
      `CREATE TABLE findings (id TEXT, status TEXT); INSERT INTO findings VALUES ('a', 'confirmed');`,
    )
    db.close()
    const r = run(['--sqlite', `legacy=${p}`, '--json'])
    assert.equal(r.code, 0, r.stderr)
    const t = JSON.parse(r.stdout).targets[0] as Target
    assert.equal(t.target, 'legacy')
    assert.equal(t.confirmed, 1)
    assert.equal(t.agentic2xxRate, null)
    assert.deepEqual(t.triggers, [])
  })

  it('fails fast with exit 2 on missing input', () => {
    assert.equal(run([]).code, 2)
    assert.equal(run(['--runs-dir', join(ROOT, 'nope')]).code, 2)
    assert.equal(
      run(['--markdown', '--runs-dir', ROOT]).code,
      2,
      'retired --markdown is an unknown option',
    )
  })
})
