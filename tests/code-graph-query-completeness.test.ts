/**
 * `kovo-graph` answers cover every def the walk expanded, not only its seeds: transitive external calls, unresolved
 * calls behind a hop, a missed `path`, and `symbols -` hits outside any def are all named.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { buildCodeGraph, runCodeGraphQuery } from '../src/server/discovery/code-graph/index.ts'
import type { QueryOptions } from '../src/server/discovery/code-graph/types.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const OPTS: QueryOptions = {
  json: false,
  tier: 'any',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
}
const ALL = { depth: { kind: 'all' } } as const

const APP = {
  'src/invoices.ts': `import { saveInvoice } from './repo'

export function updateInvoice(id: string) {
  saveInvoice(id)
}

export function noop() {}

router.post('/invoices/:id', guard, handler)
`,
  'src/repo.ts': `export function saveInvoice(id: string) {
  db.executeRaw(id)
}
`,
  'src/handler.ts': `import { persist } from './persist'

export function handler(x: string) {
  persist(x)
}
`,
  'src/persist.ts': `export function persist(x: string) {
  x.store.save(x)
  unit.save(x)
}
`,
  'src/stores.ts': `export function rawSql(x: string) {
  return x
}

export class StoreA {
  save(x: string) {
    rawSql(x)
  }
}

export class StoreB {
  save(x: string) {
    return x
  }
}
`,
}

const NOT_FOLLOWED = /not followed: \d+ unresolved ambiguous call\(s\) to 'save' \(2 defs\)/

describe('kovo-graph query completeness', () => {
  let base = ''
  let db = ''
  before(async () => {
    base = mkdtempSync(join(tmpdir(), 'kovo-graph-r4c-'))
    const root = join(base, 'app')
    for (const [rel, text] of Object.entries(APP)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    db = join(base, 'app.sqlite')
    await buildCodeGraph(root, db, null, UNRECORDED_TURN0)
  })
  after(() => rmSync(base, { recursive: true, force: true }))

  const q = async (argv: readonly string[], opts: Partial<QueryOptions> = {}) => {
    const r = await runCodeGraphQuery(db, argv, { ...OPTS, ...opts })
    return { code: r.code, out: r.stdout.join('\n'), err: r.stderr.join('\n') }
  }

  describe('NEON-R4C-02: callees external calls', () => {
    it('surfaces an external call made by a transitive callee, with its hop depth', async () => {
      const r = await q(['callees', 'updateInvoice'], ALL)
      assert.equal(r.code, 0, r.err)
      assert.match(r.out, /def=saveInvoice$/m)
      assert.match(r.out, /^src\/repo\.ts:2: db\.executeRaw {2}# external d=2$/m)
      const json = await q(['callees', 'updateInvoice'], { ...ALL, json: true })
      const last: unknown = JSON.parse(json.out.split('\n').at(-1) ?? '')
      assert.deepEqual(last, {
        path: 'src/repo.ts',
        line: 2,
        callee: 'db.executeRaw',
        depth: 2,
        external: true,
      })
    })

    it('honours the hop limit: unexpanded defs contribute no external calls', async () => {
      const one = await q(['callees', 'updateInvoice'])
      assert.equal(one.code, 0, one.err)
      assert.doesNotMatch(one.out, /executeRaw/)
      const two = await q(['callees', 'updateInvoice'], { depth: { kind: 'hops', n: 2 } })
      assert.match(two.out, /executeRaw/)
    })

    it('exits 0 when the only callees are external, 1 when there are none', async () => {
      assert.deepEqual(await q(['callees', 'saveInvoice']), {
        code: 0,
        out: 'src/repo.ts:2: db.executeRaw  # external',
        err: '',
      })
      assert.deepEqual(await q(['callees', 'noop'], ALL), { code: 1, out: '', err: '' })
    })
  })

  describe('R4C-08: unresolved calls behind a hop', () => {
    it('callees names them once their caller is expanded, and not before', async () => {
      assert.match((await q(['callees', 'handler'], ALL)).err, NOT_FOLLOWED)
      assert.equal((await q(['callees', 'handler'])).err, '')
    })

    it('callers names unresolved call sites of a transitive caller', async () => {
      const all = await q(['callers', 'rawSql'], ALL)
      assert.equal(all.code, 0, all.err)
      assert.match(all.err, NOT_FOLLOWED)
      assert.equal((await q(['callers', 'rawSql'])).err, '')
    })

    it('a path miss names the unresolved calls that may hide the path', async () => {
      const r = await q(['path', 'handler', 'rawSql'])
      assert.equal(r.code, 1)
      assert.match(r.err, /no call path from handler to rawSql/)
      assert.match(r.err, NOT_FOLLOWED)
      assert.doesNotMatch(r.err, /stopped the walk/)
    })

    it('a path miss cut short by --depth says so', async () => {
      const r = await q(['path', 'handler', 'rawSql'], { depth: { kind: 'hops', n: 1 } })
      assert.equal(r.code, 1)
      assert.match(r.err, /--depth 1 stopped the walk with 1 def\(s\) not expanded/)
      assert.doesNotMatch(r.err, /not followed/)
    })

    it('clean twin: a fully resolved miss and a hit add nothing', async () => {
      assert.deepEqual(await q(['path', 'updateInvoice', 'noop']), {
        code: 1,
        out: '',
        err: 'kovo-graph: no call path from updateInvoice to noop at tier any',
      })
      const hit = await q(['path', 'updateInvoice', 'saveInvoice'])
      assert.equal(hit.code, 0)
      assert.equal(hit.err, '')
    })
  })

  describe('R4C-09: symbols - unmapped hits', () => {
    const MODULE_HIT = "src/invoices.ts:9:router.post('/invoices/:id', guard, handler)"

    it('names module-scope and unindexed hits beside mapped ones', async () => {
      const stdin = `src/repo.ts:2:  db.executeRaw(id)\n${MODULE_HIT}\n${MODULE_HIT}\nviews/x.tpl:3:id\n`
      const r = await q(['symbols', '-'], { stdin })
      assert.equal(r.code, 0)
      assert.equal(r.out.split('\n').length, 1)
      assert.match(r.out, /# saveInvoice \(from src\/repo\.ts:2\)$/)
      assert.match(r.err, /for 2 stdin hit\(s\): src\/invoices\.ts:9, views\/x\.tpl:3$/)
    })

    it('clean twin: two hits inside one def are deduplicated, not unmapped', async () => {
      const r = await q(['symbols', '-'], { stdin: 'src/repo.ts:1:x\nsrc/repo.ts:2:y\n' })
      assert.equal(r.code, 0)
      assert.equal(r.out.split('\n').length, 1)
      assert.equal(r.err, '')
    })

    it('exits 1 when nothing maps, naming the hits or the empty input', async () => {
      const none = await q(['symbols', '-'], { stdin: `${MODULE_HIT}\n` })
      assert.equal(none.code, 1)
      assert.match(none.err, /for 1 stdin hit\(s\): src\/invoices\.ts:9$/)
      assert.deepEqual(await q(['symbols', '-']), {
        code: 1,
        out: '',
        err: 'kovo-graph: no path:line lines on stdin',
      })
    })
  })
})
