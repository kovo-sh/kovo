/**
 * A route often hands its request to a helper in another file, which reads the inputs. `--param plane:name@file:line` names
 * that line, and the host checks that file instead of the route's. Rung 1: the real `kovo-board route` command, source
 * sink, surface adapter and ledger over a real checkout.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const APP = 'http://app-a.test'
const FILES = {
  'routes.ts': `router.post('/items', req => saveItem(req, req.query.local))\n`,
  'lib/helper.ts': `export function saveItem(req) {
  const { title, item } = req.body
  log(req.get('Authorization'))
  return save(title, item['@type'], req.query.source_id, req.get('X-Team'))
}
`,
  'lib/@scope/read.ts': `export const kind = req => req.body['@kind']\n`,
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 's1-anchored-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'lib/@scope'), { recursive: true })
  for (const [file, text] of Object.entries(FILES)) writeFileSync(join(repoRoot, file), text)
  const ledger = new RunSurfaceLedger()
  const routeLedger = new RunSurfaceAdapter({
    ...{ target: APP, ledger, onAnomaly: () => {}, counter: () => {} },
    personas: [{ id: 'ada', authenticated: true }],
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
  const { board } = factBoundBoard()
  const run = (argv: string[], stdin?: string) =>
    runKovoBoardCommand(board, 'w1', argv, stdin, sources, boardLeadHost())
  return {
    row: (tail: string) => run(['route', '-'], `POST /items${tail}`),
    argv: (...argv: string[]) => run(['route', 'POST', '/items', '--at', 'routes.ts:1', ...argv]),
    ops: () => routeLedger.coverage().operations.map(o => o.op),
    declared: () => {
      const named = ledger.identityOf({ origin: APP, method: 'POST', path: '/items' })
      assert.ok(named.kind === 'identified')
      return ledger
        .paramsAt(named.identity.key)
        .declaredParams.map(({ plane, name }) => `${plane}:${name}`)
    },
  }
}

describe('an input anchored in another file', () => {
  it('registers on its operation when that file spells it', t => {
    const h = harness(t)
    const out = h.row(
      ' routes.ts:1 --param query:source_id@lib/helper.ts:4 --param body:title@/repos/lib/helper.ts:2 ' +
        '--param header:X-Team@lib/helper.ts:4 --param query:local session',
    )
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.ops(), ['POST /items'])
    const all = ['query:source_id', 'body:title', 'header:x-team', 'query:local']
    assert.deepEqual(h.declared().toSorted(), all.toSorted())
  })

  it('registers from the one-row form, and anchors a bare query name of the path', t => {
    const h = harness(t)
    assert.equal(h.argv('--param', 'body:title@lib/helper.ts:2', 'auth').exitCode, 0)
    assert.equal(h.row('?source_id routes.ts:1').exitCode, 2, 'the route file never spells it')
    const out = h.row('?source_id routes.ts:1 --param query:source_id@lib/helper.ts:4')
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.declared().toSorted(), ['body:title', 'query:source_id'])
  })

  it("tells the anchor's @ from one in the name or in the path", t => {
    const h = harness(t)
    const out = h.row(
      ' routes.ts:1 --param body:item[@type]@lib/helper.ts:4 --param body:@kind@lib/@scope/read.ts:1',
    )
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.declared().toSorted(), ['body:@kind', 'body:item[@type]'])
  })
})

describe('clean twin: an anchor that attests nothing refuses its row by name', () => {
  for (const [name, flag, reason] of [
    ['no anchor of its own', 'body:title', /routes\.ts never spells the body parameter 'title'/],
    ['a missing file', 'body:title@lib/gone.ts:2', /--param 'body:title@.*lib\/gone\.ts:2: \w+/],
    ['a line past the end', 'body:title@lib/helper.ts:99', /line out of range/],
    ['a path outside', 'body:title@../helper.ts:2', /PATH_TRAVERSAL/],
    [
      'a file that never spells it',
      'query:invented@lib/helper.ts:4',
      /lib\/helper\.ts never spells the query parameter 'invented'/,
    ],
    [
      'only the route file spells it',
      'query:local@lib/helper.ts:4',
      /lib\/helper\.ts never spells the query parameter 'local'/,
    ],
    [
      'a credential header',
      'header:authorization@lib/helper.ts:3',
      /carries a credential or only shapes the request/,
    ],
    ['a line that is no number', 'body:title@lib/helper.ts:badline', /is not file:line/],
    ['an empty line', 'body:title@lib/helper.ts:', /is not file:line/],
    ['no line', 'body:title@lib/helper.ts', /its own anchor is @file:line/],
    ['no name', 'body:@lib/helper.ts:2', /routes\.ts never spells|reads as an id/],
  ] as const)
    it(name, t => {
      const h = harness(t)
      const out = h.row(` routes.ts:1 --param ${flag}`)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
      assert.deepEqual(h.ops(), [])
    })
})
