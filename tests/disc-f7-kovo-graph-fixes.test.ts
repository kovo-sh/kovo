/**
 * `kovo-graph` must not answer "nothing" for code it indexed: container `/repos/...` paths, callbacks passed by bare
 * name, and call sites of a uniquely named def whose receiver did not resolve.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { buildCodeGraph, runCodeGraphQuery } from '../src/server/discovery/code-graph/index.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const OPTS = {
  json: false,
  tier: 'any',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

const APP = {
  'src/payouts.ts': `export function approve(req: Req, res: Res) {
  res.json(req)
}

export function archive(id: string) {
  return id
}
`,
  'src/routes.ts': `import { approve } from './payouts'

router.post('/payouts/:id', auth, approve)
`,
  'src/jobs.ts': `import * as payouts from '@/payouts'

export function nightly(id: string) {
  payouts.archive(id)
}
`,
  'app/urls.py': `from .views import detail


def register(app, id):
    app.route("/detail", detail)
    app.log(id)
`,
  'app/views.py': `def detail(request):
    return request
`,
}

describe('kovo-graph path, callback and frontier blind spots', () => {
  let base = ''
  const build = async (name: string, files: Record<string, string>): Promise<string> => {
    const root = join(base, name)
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const db = join(base, `${name}.sqlite`)
    await buildCodeGraph(root, db, null, UNRECORDED_TURN0)
    return db
  }
  let app = ''
  before(async () => {
    base = mkdtempSync(join(tmpdir(), 'kovo-graph-f7-'))
    app = await build('app', APP)
  })
  after(() => rmSync(base, { recursive: true, force: true }))

  const q = (argv: readonly string[], stdin = '') =>
    runCodeGraphQuery(app, argv, { ...OPTS, stdin })

  it('answers container, mount-relative, dotted and rooted paths like the repo-relative one', async () => {
    for (const [cmd, rel] of [
      ['file', 'src/payouts.ts'],
      ['symbols', 'src/payouts.ts'],
      ['symbols', 'src/'],
      ['symbols', 'src/payouts.ts:2'],
      ['callers', 'src/payouts.ts:2'],
    ] as const) {
      const want = await q([cmd, rel])
      assert.equal(want.code, 0, `${cmd} ${rel}: ${want.stderr.join('\n')}`)
      for (const prefix of ['/repos/', 'repos/', './', '/', './repos/', '/repos/./'])
        assert.deepEqual(
          (await q([cmd, prefix + rel])).stdout,
          want.stdout,
          `${cmd} ${prefix}${rel}`,
        )
    }
  })

  it('lists the whole repository for the mount root', async () => {
    const all = await q(['symbols', '/repos/'])
    assert.equal(all.code, 0, all.stderr.join('\n'))
    assert.equal(all.stdout.length, 5)
    assert.deepEqual((await q(['symbols', '/repos'])).stdout, all.stdout)
  })

  it('symbols - maps `rg -n` lines over the container mount', async () => {
    const r = await q(['symbols', '-'], '/repos/src/payouts.ts:2:  res.json(req)\n')
    assert.equal(r.code, 0, r.stderr.join('\n'))
    assert.match(r.stdout.join('\n'), /^src\/payouts\.ts:1: .*# approve /)
  })

  it('keeps a repository-owned repos/ directory reachable', async () => {
    const db = await build('owns', {
      'repos/a.ts': 'export function inner() {}\n',
      'a.ts': 'export function outer() {}\n',
    })
    const outline = async (path: string) =>
      (await runCodeGraphQuery(db, ['file', path], OPTS)).stdout.join('\n')
    assert.match(await outline('repos/a.ts'), / inner /)
    assert.match(await outline('/repos/repos/a.ts'), / inner /)
    assert.match(await outline('/repos/a.ts'), / outer /)
  })

  it('reports a bare-name callback registration as a caller', async () => {
    const route = await q(['callers', 'approve'])
    assert.equal(route.code, 0, route.stderr.join('\n'))
    assert.match(
      route.stdout.join('\n'),
      /^src\/routes\.ts:3: .*tier=import def=<module> call=approve$/m,
    )
    assert.match(
      (await q(['callers', 'detail'])).stdout.join('\n'),
      /^app\/urls\.py:4: .*def=register$/m,
    )
  })

  it('stores no call site for a bare argument that names no indexed callable', async () => {
    const db = new DatabaseSync(app, { readOnly: true })
    try {
      const refs = db
        .prepare("SELECT DISTINCT callee FROM calls WHERE node_type = 'arg_ref' ORDER BY callee")
        .all()
      assert.deepEqual(
        refs.map(r => r.callee),
        ['approve', 'detail'],
      )
    } finally {
      db.close()
    }
  })

  it('names unresolved call sites of a uniquely named def instead of a silent exit 1', async () => {
    const r = await q(['callers', 'archive'])
    assert.deepEqual(r, {
      code: 1,
      stdout: [],
      stderr: [
        "kovo-graph: not followed: 1 unresolved unique-name call(s) to 'archive' (1 def; e.g. src/jobs.ts:4)",
      ],
    })
    assert.deepEqual((await q(['callers', 'approve'])).stderr, [])
  })
})
