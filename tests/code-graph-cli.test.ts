import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'

const CLI = fileURLToPath(new URL('../scripts/kovo-graph.mts', import.meta.url))

describe('kovo-graph CLI (real process)', () => {
  let root = ''
  let dbPath = ''

  const run = (args: readonly string[], input = '') => {
    const r = spawnSync(process.execPath, [CLI, '--db', dbPath, ...args], {
      encoding: 'utf8',
      input,
    })
    return { code: r.status, out: r.stdout, err: r.stderr }
  }
  const lines = (s: string) => s.split('\n').filter(Boolean)

  before(() => {
    root = writeCodeGraphCorpus()
    dbPath = join(root, '..', `${root.split('/').pop()}.sqlite`)
    const r = spawnSync(process.execPath, [CLI, 'build', root, dbPath], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    const stats = JSON.parse(r.stdout) as { files: number; callEdges: number }
    assert.equal(stats.files, 7)
    assert.ok(stats.callEdges > 0)
  })
  after(() => {
    rmSync(root, { recursive: true, force: true })
    rmSync(dbPath, { force: true })
  })

  it('overview summarizes languages, decorators, bases and an auto --without example', () => {
    const r = run(['overview'])
    assert.equal(r.code, 0, r.err)
    assert.match(r.out, /^# code graph · 7 files/)
    assert.match(r.out, /decorators {2}login_required 2/)
    assert.match(r.out, /bases {7}BaseView 2/)
    assert.match(r.out, /examples {4}kovo-graph decorated login_required --without \S+/)
  })

  it('symbols resolves names, Owner.name, dir prefixes, path:line and header_refs fallback', () => {
    assert.deepEqual(lines(run(['symbols', 'UserService.find']).out), [
      'web/api.ts:4: find(id: string) {  # UserService.find',
    ])
    const dir = lines(run(['symbols', 'web/']).out)
    assert.equal(dir.length, 6)
    assert.ok(dir.every(l => l.startsWith('web/')))
    assert.deepEqual(lines(run(['symbols', 'go/server.go:8']).out), [
      'go/server.go:7: func (h *Handler) Export(w int) {  # Handler.Export',
    ])
    assert.match(
      run(['symbols', 'Loggable']).out,
      /php\/Ctrl\.php:2: .*# Ctrl \(via heritage Loggable\)/,
    )
  })

  it('symbols - maps piped rg -n lines to their enclosing defs', () => {
    const r = run(
      ['symbols', '-'],
      'web/api.ts:16:  return svc.find(1)\napp/views.py:29:    return inner(x)\n',
    )
    assert.equal(r.code, 0, r.err)
    assert.deepEqual(lines(r.out), [
      'web/api.ts:15: export function route(svc: UserService) {  # route (from web/api.ts:16)',
      'app/views.py:26: def helper(x):  # helper (from app/views.py:29)',
    ])
  })

  it('file outlines defs with decorators and bases', () => {
    const r = run(['file', 'java/Svc.java'])
    assert.equal(r.code, 0, r.err)
    assert.ok(
      lines(r.out).includes('java/Svc.java:3-11 Svc (class_declaration)  extends BaseSvc,Runnable'),
    )
    assert.ok(
      lines(r.out).includes('java/Svc.java:8-8 Svc.save (method_declaration)  @Transactional'),
    )
  })

  it('callers / callees walk the closure, with --depth all and external fallback', () => {
    const callers = run(['callers', 'BaseView.render', '--depth', 'all'])
    assert.equal(callers.code, 0, callers.err)
    assert.equal(lines(callers.out).length, 3)
    assert.ok(lines(callers.out).every(l => l.includes('tier=self-super')))
    const ext = run(['callers', 'id.trim'])
    assert.equal(ext.code, 0, ext.err)
    assert.match(ext.out, /web\/util\.ts:1: .*tier=external-site def=formatUser/)
    const callees = run(['callees', 'register'])
    assert.equal(callees.code, 0, callees.err)
    assert.match(callees.out, /go\/server\.go:7: .*tier=typed def=Handler\.Export/)
    assert.match(callees.out, /go\/server\.go:14: mux\.Handle {2}# external/)
  })

  it('subclasses sorts by method count and --up walks supertypes', () => {
    const down = lines(run(['subclasses', 'BaseView']).out)
    assert.deepEqual(down, [
      'app/views.py:12  d=1 AdminView  methods=[delete,get,post]',
      'app/base.py:6  d=1 ExportView  methods=[get]',
    ])
    const up = run(['subclasses', 'Svc', '--up'])
    assert.equal(up.code, 0, up.err)
    assert.deepEqual(lines(up.out), ['java/Svc.java:17  d=1 BaseSvc', '(external)  d=1 Runnable'])
  })

  it('decorated shows verbatim decorator lines and honours --without', () => {
    const both = lines(run(['decorated', 'login_required']).out)
    assert.equal(both.length, 2)
    assert.ok(
      both.includes(
        'app/views.py:19: def delete(self, request):  # AdminView.delete [@login_required @audit]',
      ),
    )
    const only = run(['decorated', 'login_required', '--without', 'audit'])
    assert.deepEqual(lines(only.out), [
      'app/views.py:14: def get(self, request):  # AdminView.get [@login_required]',
    ])
    assert.equal(run(['decorated', 'audit', '--without', 'login_required']).code, 1)
  })

  it('path prints the shortest call chain', () => {
    const r = run(['path', 'route', 'formatUser'])
    assert.equal(r.code, 0, r.err)
    assert.deepEqual(
      lines(r.out).map(l => l.slice(0, l.indexOf(':', 4))),
      ['[0] web/api.ts', '[1] web/api.ts', '[2] web/util.ts'],
    )
  })

  it('--json emits one JSON object per line', () => {
    const r = run(['--json', 'symbols', 'Handler.Export'])
    assert.equal(r.code, 0, r.err)
    const rows = lines(r.out).map(
      l => JSON.parse(l) as { path: string; name_line: number; qualname: string },
    )
    assert.deepEqual(
      rows.map(x => [x.path, x.name_line, x.qualname]),
      [['go/server.go', 7, 'Handler.Export']],
    )
  })

  it('sql is read-only and prints a schema hint on error', () => {
    assert.equal(run(['sql', "SELECT count(*) FROM defs WHERE kind = 'type_spec'"]).out.trim(), '1')
    const bad = run(['sql', 'SELEC 1'])
    assert.equal(bad.code, 1)
    assert.match(bad.err, /^schema: files\(/m)
    const write = run(['sql', 'DELETE FROM defs'])
    assert.equal(write.code, 1)
  })

  it('exit codes: 1 for no results / missing db, 2 for usage errors', () => {
    assert.equal(run(['symbols', 'NoSuchSymbol']).code, 1)
    assert.equal(run(['callers']).code, 2)
    assert.equal(run(['bogus']).code, 2)
    assert.equal(run(['--depth', 'zero', 'callers', 'x']).code, 2)
    const missing = spawnSync(
      process.execPath,
      [CLI, '--db', join(root, 'none.sqlite'), 'overview'],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(missing.status, 1)
    assert.match(missing.stderr, /db not found/)
  })
})
