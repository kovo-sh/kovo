import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, renameSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { Worker } from 'node:worker_threads'
import { LEAK_DETECTOR_PRELOAD_PATH } from '../scripts/runtime-profile.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { buildCodeGraph } from '../src/server/discovery/code-graph/index.ts'
import type { ShardItem, ShardMessage } from '../src/server/discovery/code-graph/types.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { CODE_GRAPH_CORPUS, writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'

describe('code-graph builder (Tree-sitter -> SQLite)', () => {
  let root = ''
  let dbPath = ''
  let db: DatabaseSync
  let buildMs = 0

  before(async () => {
    root = writeCodeGraphCorpus()
    dbPath = join(root, '..', `${root.split('/').pop()}.sqlite`)
    const t0 = performance.now()
    const stats = await buildCodeGraph(root, dbPath, null, UNRECORDED_TURN0)
    buildMs = performance.now() - t0
    assert.equal(stats.files, Object.keys(CODE_GRAPH_CORPUS).length)
    assert.equal(stats.walkTruncated, false)
    db = new DatabaseSync(dbPath, { readOnly: true })
  })
  after(() => {
    db.close()
    rmSync(root, { recursive: true, force: true })
    rmSync(dbPath, { force: true })
  })

  const all = (q: string, ...args: (string | number)[]) =>
    (db.prepare(q).all(...args) as Record<string, unknown>[]).map(r => ({ ...r }))
  const edge = (path: string, line: number, callee: string) =>
    all(
      `SELECT e.tier, t.qualname FROM calls c JOIN files f ON f.id = c.file_id
       JOIN call_edges e ON e.call_id = c.id JOIN defs t ON t.id = e.target_id
       WHERE f.path = ? AND c.line = ? AND c.callee = ?`,
      path,
      line,
      callee,
    )

  it('builds the corpus fast (calibrated perf budget)', () => {
    checkPerfBudget({
      file: import.meta.filename,
      name: 'build-corpus',
      ms: buildMs,
      budgetMs: 3000,
    })
  })

  it('extracts defs across Python, Java, PHP, TypeScript and Go', () => {
    const grammars = all('SELECT DISTINCT grammar FROM files ORDER BY grammar').map(r => r.grammar)
    assert.deepEqual(grammars, ['go', 'java', 'php', 'python', 'typescript'])
    const q = (path: string) =>
      all('SELECT qualname FROM defs WHERE path = ? ORDER BY line', path).map(r => r.qualname)
    assert.deepEqual(q('go/server.go'), ['Handler', 'Handler.Export', 'Handler.write', 'register'])
    assert.deepEqual(q('php/Ctrl.php'), ['Ctrl', 'Ctrl.show', 'Ctrl.load'])
    assert.deepEqual(q('java/Svc.java').slice(0, 4), ['Svc', 'Svc.run', 'Svc.save', 'Svc.helper'])
    const goType = all("SELECT kind, callable FROM defs WHERE qualname = 'Handler'")[0]
    assert.deepEqual(goType, { kind: 'type_spec', callable: 0 })
    const inner = all("SELECT is_local FROM defs WHERE qualname = 'helper.inner'")[0]
    assert.deepEqual(inner, { is_local: 1 })
  })

  it('records decorators, annotations, attributes, heritage and PHP trait use', () => {
    const refs = all(
      `SELECT d.qualname, h.role, h.head FROM header_refs h JOIN defs d ON d.id = h.def_id
       ORDER BY d.qualname, h.role, h.head`,
    ).map(r => `${r.qualname} ${r.role} ${r.head}`)
    for (const want of [
      'AdminView heritage BaseView',
      'AdminView.delete decoration audit',
      'AdminView.delete decoration login_required',
      'Svc heritage BaseSvc',
      'Svc heritage Runnable',
      'Svc.save decoration Transactional',
      'Ctrl heritage BaseCtrl',
      'Ctrl heritage Loggable',
      'Ctrl.show decoration Route',
      'AdminService heritage UserService',
    ]) {
      assert.ok(refs.includes(want), `missing header ref: ${want}`)
    }
  })

  it('resolves calls through lexical, self, typed, import and arg_ref tiers', () => {
    assert.deepEqual(edge('app/views.py', 29, 'inner'), [
      { tier: 'lexical', qualname: 'helper.inner' },
    ])
    assert.deepEqual(edge('app/views.py', 15, 'render'), [
      { tier: 'self-super', qualname: 'BaseView.render' },
    ])
    assert.deepEqual(edge('php/Ctrl.php', 6, 'load'), [{ tier: 'self', qualname: 'Ctrl.load' }])
    assert.deepEqual(edge('go/server.go', 8, 'write'), [
      { tier: 'self', qualname: 'Handler.write' },
    ])
    assert.deepEqual(edge('java/Svc.java', 8, 'store'), [{ tier: 'typed', qualname: 'Repo.store' }])
    assert.deepEqual(edge('web/api.ts', 16, 'find'), [
      { tier: 'typed', qualname: 'UserService.find' },
    ])
    assert.deepEqual(edge('web/api.ts', 5, 'formatUser'), [
      { tier: 'import', qualname: 'formatUser' },
    ])
    const argRef = all("SELECT node_type FROM calls WHERE callee = 'Export'")
    assert.deepEqual(argRef, [{ node_type: 'arg_ref' }])
    assert.deepEqual(edge('go/server.go', 14, 'Export'), [
      { tier: 'typed', qualname: 'Handler.Export' },
    ])
    // External calls on untyped expressions stay unresolved (no name-unique guess).
    assert.deepEqual(edge('go/server.go', 14, 'Handle'), [])
  })

  it('publishes a DELETE-journal file readable from a 0444 file inside a 0555 directory', () => {
    const roDir = mkdtempSync(join(root, '..', 'kovo-cg-ro-'))
    const roDb = join(roDir, 'graph.sqlite')
    mkdirSync(roDir, { recursive: true })
    renameSync(dbPath, roDb)
    chmodSync(roDb, 0o444)
    chmodSync(roDir, 0o555)
    try {
      const ro = new DatabaseSync(roDb, { readOnly: true })
      try {
        assert.equal(
          (ro.prepare('PRAGMA journal_mode').get() as { journal_mode: string }).journal_mode,
          'delete',
        )
        const n = ro.prepare('SELECT count(*) AS n FROM defs').get() as { n: number }
        assert.ok(n.n > 0)
      } finally {
        ro.close()
      }
    } finally {
      chmodSync(roDir, 0o755)
      chmodSync(roDb, 0o644)
      renameSync(roDb, dbPath)
      rmSync(roDir, { recursive: true, force: true })
    }
  })

  it('the parser worker exits cleanly under the test-runner flags it inherits in a gate', async () => {
    // A `node:test` root started in the worker (by the preload) spins at exit until ERR_WORKER_OUT_OF_MEMORY.
    const shard: ShardItem[] = [
      { rel: 'a.ts', grammar: 'typescript', text: 'export const a = 1\n' },
    ]
    const worker = new Worker(
      new URL('../src/server/discovery/code-graph/worker-entry.ts', import.meta.url),
      {
        workerData: { shard },
        execArgv: ['--import', LEAK_DETECTOR_PRELOAD_PATH, '--test', '--test-force-exit'],
      },
    )
    const kinds: string[] = []
    const errors: string[] = []
    worker.on('message', (msg: ShardMessage) => kinds.push(msg.kind))
    worker.on('error', err => errors.push(String(err)))
    const code = await new Promise<number>(res => worker.once('exit', res))
    assert.deepEqual({ kinds, errors, code }, { kinds: ['ready', 'file'], errors: [], code: 0 })
  })
})
