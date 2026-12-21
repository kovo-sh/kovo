/**
 * KOVO-NEXT-P7A contrastive trajectory miner: real-process E2E over synthetic `kovo.sqlite` run databases.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'

const CLI = join(import.meta.dirname, '..', 'scripts', 'mine-contrastive-trajectories.mts')
const root = mkdtempSync(join(tmpdir(), 'p7a-miner-'))
after(() => rmSync(root, { recursive: true, force: true }))

const BEARER = 'Bearer p7aSynthTOKEN0123456789abcdef'
const COOKIE = 'session=p7aSynthCOOKIE0123456789abcdef'

interface Verdict {
  run: string
  oracle: string
  method: string
  path: string
  outcome: 'confirmed' | 'rejected'
  failedStage?: string
  reason?: string
  findingId?: string
}
interface Exchange {
  run: string
  method: string
  path: string
  status: number
  persona: string
}

function makeRunDb(
  name: string,
  v: {
    verdicts: Verdict[]
    exchanges?: Exchange[]
    findings?: [string, string][]
    kis?: unknown[][]
  },
): string {
  const dir = join(root, name)
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, run_id TEXT,
      kind TEXT NOT NULL, message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, severity TEXT NOT NULL, finding TEXT NOT NULL);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, method TEXT NOT NULL,
      path_and_query TEXT NOT NULL, persona_handle TEXT, status INTEGER NOT NULL, req_headers TEXT NOT NULL);
    CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL, attempt_index INTEGER NOT NULL,
      oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT, snapshot_json TEXT NOT NULL,
      created_at TEXT NOT NULL);`)
  const ev =
    db.prepare(`INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
    VALUES ('w', ?, 'v9.option7.verify_result', ?, ?, 0)`)
  for (const x of v.verdicts)
    ev.run(
      x.run,
      `${x.oracle} ${x.outcome} ${BEARER}`,
      JSON.stringify({
        verified: x.outcome === 'confirmed',
        outcome: x.outcome,
        oracleId: x.oracle,
        failedStage: x.failedStage,
        reason: x.reason,
        findingId: x.findingId ?? null,
        targetMethod: x.method,
        targetPath: x.path,
      }),
    )
  for (const [id, sev] of v.findings ?? [])
    db.prepare(`INSERT INTO findings VALUES (?, 'r', ?, '{}')`).run(id, sev)
  let n = 0
  for (const e of v.exchanges ?? [])
    db.prepare(`INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?, ?)`).run(
      `x${n++}`,
      e.run,
      e.method,
      e.path,
      e.persona,
      e.status,
      JSON.stringify({ authorization: BEARER, cookie: COOKIE }),
    )
  for (const row of v.kis ?? [])
    db.prepare(`INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, '{}', '0')`).run(
      ...(row as never[]),
    )
  db.close()
  return dir
}

function run(args: string[]): { code: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

// Run A: setup_gap on the IDOR op; Run B: the same op CONFIRMED (high) + a cross-principal near-miss op.
const runA = makeRunDb('app-a-20261201T000000Z', {
  verdicts: [
    {
      run: 'ra',
      oracle: 'cross_tenant_read',
      method: 'GET',
      path: '/api/orders/1234?token=p7aSynthQS0123456789',
      outcome: 'rejected',
      failedStage: 'setup_gap',
      reason: 'persona_missing',
    },
    {
      run: 'ra',
      oracle: 'cross_tenant_read',
      method: 'GET',
      path: '/api/orders/98',
      outcome: 'rejected',
      failedStage: 'prove',
      reason: 'sandbox_api_misuse',
    },
    {
      run: 'ra',
      oracle: 'cross_tenant_write',
      method: 'PUT',
      path: '/api/notes/7',
      outcome: 'rejected',
      failedStage: 'kernel',
      reason: 'no_differential',
    },
    {
      run: 'ra',
      oracle: 'cross_tenant_write',
      method: 'PUT',
      path: '/api/notes/8',
      outcome: 'rejected',
      failedStage: 'kernel',
      reason: 'no_differential',
    },
    {
      run: 'ra',
      oracle: 'low_oracle',
      method: 'GET',
      path: '/api/tags/5',
      outcome: 'rejected',
      failedStage: 'kernel',
      reason: 'no_differential',
    },
    {
      run: 'ra',
      oracle: 'low_oracle',
      method: 'GET',
      path: '/api/tags/6',
      outcome: 'rejected',
      failedStage: 'kernel',
      reason: 'no_differential',
    },
    {
      run: 'ra',
      oracle: 'low_oracle',
      method: 'GET',
      path: '/api/tags/9',
      outcome: 'rejected',
      failedStage: 'kernel',
      reason: 'no_differential',
    },
  ],
  exchanges: [
    { run: 'ra', method: 'PUT', path: '/api/notes/7', status: 200, persona: 'alice' },
    { run: 'ra', method: 'PUT', path: '/api/notes/7', status: 204, persona: 'bob' },
    { run: 'ra', method: 'GET', path: '/api/tags/5', status: 200, persona: 'alice' },
    { run: 'ra', method: 'GET', path: '/api/tags/5', status: 200, persona: 'bob' },
  ],
})
const runB = makeRunDb('app-a-20261202T000000Z', {
  verdicts: [
    {
      run: 'rb',
      oracle: 'cross_tenant_read',
      method: 'GET',
      path: '/api/orders/5678',
      outcome: 'confirmed',
      findingId: 'f1',
    },
    {
      run: 'rb',
      oracle: 'cross_tenant_write',
      method: 'POST',
      path: '/api/other',
      outcome: 'confirmed',
      findingId: 'f2',
    },
    {
      run: 'rb',
      oracle: 'low_oracle',
      method: 'GET',
      path: '/api/misc',
      outcome: 'confirmed',
      findingId: 'f3',
    },
  ],
  findings: [
    ['f1', 'high'],
    ['f2', 'critical'],
    ['f3', 'low'],
  ],
})

describe('KOVO-NEXT-P7A contrastive trajectory miner (real CLI)', () => {
  it('pairs setup_gap -> CONFIRMED across 2 run DBs on the same (op, oracle)', () => {
    const r = run(['--runs', `${runA},${runB}`, '--json'])
    assert.equal(r.code, 0, r.stderr)
    const rep = JSON.parse(r.stdout)
    assert.equal(rep.sources.length, 2)
    assert.equal(rep.contrastivePairs.length, 1)
    const p = rep.contrastivePairs[0]
    assert.deepEqual(p.key, {
      appSlug: 'app-a',
      method: 'GET',
      route: '/api/orders/{id}',
      oracle: 'cross_tenant_read',
    })
    assert.equal(p.severity, 'high')
    assert.equal(p.confirmed, 1)
    assert.equal(p.failed, 2)
    assert.deepEqual(p.delta, ['setup_gap', 'sandbox_api_misuse'])
    assert.deepEqual(p.failures.map((f: { failureClass: string }) => f.failureClass).sort(), [
      'sandbox_api_misuse',
      'setup_gap',
    ])
  })

  it('ranks near-miss clusters by severity, then unmet count', () => {
    const rep = JSON.parse(run(['--runs', `${runA},${runB}`, '--json']).stdout)
    const ranked = rep.nearMissClusters.map(
      (c: { key: { oracle: string }; severity: string; rejected: number }) => [
        c.key.oracle,
        c.severity,
        c.rejected,
      ],
    )
    // critical x2 outranks low x3; the unconfirmed op without cross-principal 2xx never forms a cluster.
    assert.deepEqual(ranked, [
      ['cross_tenant_write', 'critical', 2],
      ['low_oracle', 'low', 3],
    ])
    assert.equal(rep.nearMissClusters[0].crossPrincipalPersonas, 2)
    assert.equal(rep.nearMissClusters[0].buckets[0].code, 'no_differential')
  })

  it('unions persona sets across DBs: alice in one DB + bob in another is a 2-persona near miss', () => {
    const one = (stamp: string, run: string, persona: string): string =>
      makeRunDb(`app-d-${stamp}`, {
        verdicts: [
          {
            run,
            oracle: 'cross_tenant_write',
            method: 'PUT',
            path: '/api/docs/3',
            outcome: 'rejected',
            failedStage: 'kernel',
            reason: 'no_differential',
          },
        ],
        exchanges: [{ run, method: 'PUT', path: '/api/docs/3', status: 200, persona }],
      })
    const r = run([
      '--runs',
      `${one('20261203T000000Z', 'rd1', 'alice')},${one('20261204T000000Z', 'rd2', 'bob')}`,
      '--json',
    ])
    assert.equal(r.code, 0, r.stderr)
    const clusters = JSON.parse(r.stdout).nearMissClusters
    assert.equal(clusters.length, 1)
    assert.equal(clusters[0].crossPrincipalPersonas, 2)
    assert.equal(clusters[0].crossPrincipal2xx, 2)
  })

  it('reads legacy KIS rows for runs without verify_result events', () => {
    const dir = makeRunDb('app-b', {
      verdicts: [],
      kis: [
        ['k1', 'rk', 0, 'cross_tenant_read', 'GET /api/items/42', 'rejected', 'setup_gap'],
        ['k2', 'rk', 1, 'cross_tenant_read', 'GET /api/items/43', 'confirmed', null],
      ],
    })
    const rep = JSON.parse(run(['--runs', dir, '--json']).stdout)
    assert.equal(rep.sources[0].verdictSource, 'kernel_input_snapshots')
    assert.equal(rep.contrastivePairs[0].key.route, '/api/items/{id}')
    assert.deepEqual(rep.contrastivePairs[0].delta, ['setup_gap'])
  })

  it('strips bearer / cookie / query secrets from JSON and Markdown (stdout and --out)', () => {
    const leaky = makeRunDb('app-c', {
      verdicts: [
        {
          run: 'rc',
          oracle: 'o',
          method: 'GET',
          path: `/x/${BEARER}`,
          outcome: 'rejected',
          reason: COOKIE,
        },
        { run: 'rc', oracle: 'o', method: 'GET', path: `/x/${BEARER}`, outcome: 'confirmed' },
      ],
      exchanges: [
        { run: 'rc', method: 'GET', path: `/x?sid=${COOKIE}`, status: 200, persona: BEARER },
      ],
    })
    const out = join(root, 'report.md')
    const json = run(['--runs', `${leaky},${runA}`, '--json'])
    const md = run(['--runs', `${leaky},${runA}`, '--out', out])
    assert.equal(json.code, 0, json.stderr)
    assert.equal(md.code, 0, md.stderr)
    for (const text of [json.stdout, md.stdout, readFileSync(out, 'utf8')]) {
      for (const secret of ['p7aSynthTOKEN', 'p7aSynthCOOKIE', 'p7aSynthQS', 'Bearer ', 'session='])
        assert.ok(!text.includes(secret), `leaked ${secret}`)
    }
    assert.match(md.stdout, /## Contrastive pairs/)
    assert.match(md.stdout, /## Near-miss clusters/)
  })

  it('fails closed with typed diagnostics on missing, empty and corrupt DBs', () => {
    const missing = run(['--runs', join(root, 'nope'), '--json'])
    assert.equal(missing.code, 2)
    assert.deepEqual(JSON.parse(missing.stdout).diagnostics, [{ kind: 'missing', source: 'nope' }])

    const empty = makeRunDb('app-empty', { verdicts: [] })
    const e = run(['--runs', empty, '--json'])
    assert.equal(e.code, 2)
    assert.equal(JSON.parse(e.stdout).diagnostics[0].kind, 'empty')

    const corruptDir = join(root, 'app-corrupt')
    mkdirSync(corruptDir)
    writeFileSync(
      join(corruptDir, 'kovo.sqlite'),
      'this is not a sqlite database, just garbage bytes'.repeat(20),
    )
    const c = run(['--runs', corruptDir, '--json'])
    assert.equal(c.code, 2)
    const d = JSON.parse(c.stdout).diagnostics[0]
    assert.equal(d.kind, 'corrupt')
    assert.match(c.stderr, /corrupt app-corrupt/)

    // One bad input poisons the whole report: no partial output beside a diagnostic.
    const mixed = run(['--runs', `${runA},${corruptDir}`])
    assert.equal(mixed.code, 2)
    assert.equal(mixed.stdout, '')
  })

  it('prints usage on --help and rejects a missing --runs', () => {
    assert.match(run(['--help']).stdout, /--runs <dir1,dir2,...>/)
    assert.equal(run([]).code, 1)
  })
})
