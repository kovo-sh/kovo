import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'

const CLI = fileURLToPath(new URL('../scripts/kovo-graph.mts', import.meta.url))

describe('kovo-graph `\\` / `::` namespace separator fallback (real process)', () => {
  let root = ''
  let dbPath = ''

  const symbols = (target: string) => {
    const r = spawnSync(process.execPath, [CLI, '--db', dbPath, 'symbols', target], {
      encoding: 'utf8',
    })
    assert.ok(r.status === 0 || r.status === 1, r.stderr)
    return r.stdout.split('\n').filter(Boolean)
  }

  before(() => {
    root = writeCodeGraphCorpus()
    dbPath = join(root, '..', `${root.split('/').pop()}.sqlite`)
    const r = spawnSync(process.execPath, [CLI, 'build', root, dbPath], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  })
  after(() => {
    rmSync(root, { recursive: true, force: true })
    rmSync(dbPath, { force: true })
  })

  const SHOW_TRIMMED =
    'php/Ctrl.php:6: public function show() { return $this->load(); }  # Ctrl.show'

  it('exact: `Owner::name` normalizes to `Owner.name`', () => {
    assert.deepEqual(symbols('Ctrl::show'), [SHOW_TRIMMED])
    assert.deepEqual(symbols('Ctrl\\show'), [SHOW_TRIMMED])
  })

  it('tail2: namespace-qualified `App\\Http\\Ctrl::show` resolves via its last two segments', () => {
    assert.deepEqual(symbols('App\\Http\\Ctrl::show'), [SHOW_TRIMMED])
    assert.deepEqual(symbols('\\App\\Http\\Ctrl::show'), [SHOW_TRIMMED])
    assert.deepEqual(symbols('crate::http::Ctrl::show'), [SHOW_TRIMMED])
  })

  it('leaf: a fully qualified class name resolves to its final segment', () => {
    const rows = symbols('\\App\\Http\\Ctrl')
    assert.equal(rows.length, 1)
    assert.match(rows[0] ?? '', /^php\/Ctrl\.php:2: class Ctrl extends BaseCtrl \{ {2}# Ctrl$/)
    assert.deepEqual(symbols('app::web::UserService'), symbols('UserService'))
  })

  it('unknown namespace-qualified symbols stay empty', () => {
    assert.deepEqual(symbols('App\\Http\\Missing::nothing'), [])
    assert.deepEqual(symbols('Nope::alsoNope'), [])
    assert.deepEqual(symbols('\\'), [])
    assert.deepEqual(symbols('::'), [])
  })
})
