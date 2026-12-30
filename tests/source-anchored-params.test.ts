/**
 * `kovo-board route ... --params` / `--params-at` (Rung 1, no internal mock): a worker names the parameters a handler
 * reads, the host admits only names the anchored files spell as whole tokens, and `kovo-board open` then lists the ones
 * no request sent. Refused rows write nothing.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  KOVO_BOARD_USAGE,
  runKovoBoardCommand,
} from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  renderSharedPlaneReadme,
  SOURCE_ROUTES_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { verifySourceParams } from '../src/server/engine/coding-swarm/source-param-verifier.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { AREA_WORKER_LINE } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
const HANDLER = 'src/items.ts'
const SCHEMA = 'src/item-schema.ts'
const HUGE = 'src/generated.ts'
const FILES = {
  [HANDLER]: `app.post('/items', (req, res) => {
  const { title, visibility } = req.body
  if (req.query.notify) notifyAll(subtitle)
})
`,
  [SCHEMA]: `export const Item = z.object({
  ownerTeam: z.string(),
  meta: z.object({ source: z.string(), 'due-date': z.string() }),
})
const ids = { '4211': 1 }
`,
  [HUGE]: `const title = 1\n${'x'.repeat(256 * 1024)}`,
}

function adapterOver(ledger: RunSurfaceLedger, counters = new Map<string, number>()) {
  return new RunSurfaceAdapter({
    ...{ ledger, target: TARGET, personas: [], onAnomaly: () => {} },
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj31-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'repo/src'), { recursive: true })
  for (const [path, text] of Object.entries(FILES)) writeFileSync(join(dir, 'repo', path), text)
  const ledger = new RunSurfaceLedger()
  const counters = new Map<string, number>()
  const sink = new SourceRouteSink()
  sink.bind({
    repoRoot: join(dir, 'repo'),
    plane: { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' },
    routeLedger: adapterOver(ledger, counters),
    spillRouteCoverage: () => {},
  })
  const { board } = factBoundBoard()
  const run = (line: string, stdin?: string) =>
    runKovoBoardCommand(board, 'w1', line.split(' '), stdin, sink, boardLeadHost())
  const file = join(dir, 'shared', SOURCE_ROUTES_FILE)
  return {
    ...{ ledger, counters, run },
    written: (): unknown[] =>
      existsSync(file)
        ? readFileSync(file, 'utf8')
            .trimEnd()
            .split('\n')
            .map(l => JSON.parse(l))
        : [],
    declared: () =>
      ledger.snapshot().operations.flatMap(o => o.declaredParams.map(p => `${p.plane}:${p.name}`)),
  }
}

const ROW = `route POST /items --at ${HANDLER}:1`
const ALL = ['body:title', 'body:visibility', 'body:ownerTeam', 'query:notify']

describe('--params on a source route', () => {
  for (const [form, list] of [
    ['sticky', 'body:title,visibility,ownerTeam,query:notify'],
    ['explicit', 'body:title,body:visibility,body:ownerTeam,query:notify'],
    ['spaced', 'body:title, visibility ,ownerTeam, query:notify'],
  ] as const)
    it(`${form} planes declare the same names, and open lists them unsent`, t => {
      const h = harness(t)
      const out = h.run(`${ROW} --params ${list} --params-at ${SCHEMA}:2 session check`)
      assert.equal(out.exitCode, 0, out.text)
      assert.match(out.text, /declared 4 parameter\(s\)/)
      assert.deepEqual(h.declared(), ALL)
      assert.equal(h.counters.get('route_ledger.source_params_declared'), 4)
      assert.match(h.run('open').text, new RegExp(`unsentParams=${ALL.join(',')}`))
      const [row] = h.written() as { note: string; params: unknown[] }[]
      assert.equal(row!.note, 'session check')
      assert.deepEqual(row!.params[3], { plane: 'query', name: 'notify' })
    })

  it('reads stdin rows, blank- or tab-separated, and refuses only the bad one', t => {
    const h = harness(t)
    const out = h.run(
      'route -',
      [
        `POST /items ${HANDLER}:1 --params body:title owner check`,
        `PUT\t/items\t${HANDLER}:1\t--params query:notify\tsession`,
        `PATCH /items ${HANDLER}:1 --params body:absent`,
      ].join('\n'),
    )
    assert.equal(out.exitCode, 0, out.text)
    assert.match(out.text, /1 row\(s\) refused[^]*row 3: .*'absent'/)
    assert.deepEqual(h.declared(), ['body:title', 'query:notify'])
    assert.equal(h.written().length, 2)
  })

  it('a route registered without parameters takes them later', t => {
    const h = harness(t)
    assert.equal(h.run(ROW).exitCode, 0)
    assert.deepEqual(h.declared(), [])
    assert.match(h.run(`${ROW} --params body:title`).text, /^registered 1 /)
    assert.deepEqual(h.declared(), ['body:title'])
    assert.match(h.run(`${ROW} --params body:title`).text, /^registered 0 .*1 already registered/)
  })

  it('each step of a dotted name may sit in another anchored file', t => {
    const h = harness(t)
    const nested = `${ROW} --params body:meta.source,title,meta.due-date`
    assert.equal(h.run(nested).exitCode, 2, 'the handler alone spells no meta')
    assert.equal(h.run(`${nested} --params-at ${SCHEMA}:3`).exitCode, 0)
    assert.deepEqual(h.declared(), ['body:meta.source', 'body:title', 'body:meta.due-date'])
  })

  const refusals: readonly (readonly [string, string, RegExp])[] = [
    ['a substring of an identifier', '--params body:owner', /'owner'/],
    ['a name no file spells', '--params body:title,isAdmin', /'isAdmin'/],
    ['an unspelled step', '--params body:meta.absent', /'absent'/],
    ['a name that is an id', '--params body:4211', /reads as an id/],
    ['a leading name without a plane', '--params title,body:visibility', /names no plane/],
    ['an unknown plane', '--params header:title', /unknown plane/],
    ['an empty name', '--params body:title,,visibility', /empty name/],
    ['an empty step', '--params body:meta..source', /not a dotted name/],
    ['two lists', '--params body:title --params query:notify', /duplicate --params/],
    ['--params after the guard', 'session check --params body:title', /in the guard note/],
    ['--params-at after the guard', `--params body:title auth --params-at ${SCHEMA}:1`, /guard/],
    ['--params=', '--params=body:title', /in the guard note/],
    ['a line past the end', `--params body:title --params-at ${SCHEMA}:99`, /out of range/],
    ['a file over 256 KiB', `--params body:title --params-at ${HUGE}:1`, /FILE_TOO_LARGE/],
  ]
  for (const [what, flags, reason] of refusals)
    it(`refuses ${what} and writes nothing`, t => {
      const h = harness(t)
      const anchors = flags.includes('--params-at') ? '' : ` --params-at ${SCHEMA}:1`
      const isLate = flags.startsWith('session') || flags.startsWith('--params=')
      const out = h.run(`${ROW} ${flags}${isLate ? '' : anchors}`)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
      assert.deepEqual(h.written(), [])
      assert.equal(h.ledger.snapshot().operations.length, 0)
    })

  it('refuses --params on several methods and --params-at alone', t => {
    const h = harness(t)
    const many = h.run(`route POST,PUT /items --at ${HANDLER}:1 --params body:title`)
    assert.equal(many.exitCode, 2)
    assert.match(many.text, /its own row/)
    assert.match(h.run(`${ROW} --params-at ${SCHEMA}:1`).text, /--params-at needs --params/)
    assert.deepEqual(h.written(), [])
  })
})

describe('whole tokens', () => {
  const spells = (line: string, name: string): boolean =>
    verifySourceParams(`body:${name}`, [{ path: 'a', lines: [line] }]).kind === 'verified'

  it('reads the ways languages spell a key', () => {
    for (const line of [
      'title: str',
      'params[:title]',
      '$title = 1',
      '$item->title',
      'Title string `json:"title,omitempty"`',
      '"title"',
      'title?: string',
    ])
      assert.ok(spells(line, 'title'), line)
    assert.ok(spells("form.get('owner-team')", 'owner-team'))
    assert.ok(spells("form.getlist('ids[]')", 'ids[]'))
    assert.ok(spells('{ $where: x }', '$where'))
  })

  it('CLEAN: a longer word, a kebab or $ compound, and an unquoted kebab', () => {
    for (const line of [
      'subtitle',
      'title_id',
      'titles',
      'éxtitle',
      "'page-title'",
      'title-bar',
      'title$',
    ])
      assert.equal(spells(line, 'title'), false, line)
    assert.equal(spells('x = owner-team', 'owner-team'), false)
  })
})

describe('what the run keeps and teaches', () => {
  it('round-trips the declared names through the checkpoint', t => {
    const h = harness(t)
    h.run(`${ROW} --params body:title,meta.source,query:notify --params-at ${SCHEMA}:3`)
    const saved = JSON.stringify(surfaceCheckpointOf(h.ledger.snapshot()))
    const read = parseSurfaceCheckpoint(JSON.parse(saved))
    assert.ok(read.kind === 'loaded')
    const ledger = new RunSurfaceLedger()
    ledger.restore(read.surface)
    const [item] = adapterOver(ledger).frontier()
    assert.ok(item?.kind === 'operation')
    assert.deepEqual(
      item.row.unsentParams.names.map(p => `${p.plane}:${p.name}`),
      ['body:title', 'body:meta.source', 'query:notify'],
    )
  })

  it('usage, brief and README name both flags and the cell open prints', () => {
    const readme = renderSharedPlaneReadme()
    for (const text of [KOVO_BOARD_USAGE, AREA_WORKER_LINE, readme])
      for (const flag of ['--params ', '--params-at ']) assert.ok(text.includes(flag), flag)
    for (const text of [AREA_WORKER_LINE, readme]) assert.ok(text.includes('unsentParams='))
    assert.ok(!readme.includes('registers nothing'), 'a batch keeps its valid rows')
  })
})
