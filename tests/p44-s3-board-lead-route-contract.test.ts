/**
 * `kovo-board lead` names one exact `--route 'METHOD /path'` or anchors with `--at` (`t23-unrouted-anchored-leads`): a
 * lead with neither, or a wildcard route, exits 2 with its recovery and posts nothing, a template route is stored in the one spelling `source-routes.jsonl` uses, and the Tier 3 intake
 * excludes a stored lead without one instead of reviewing a `method: '*'` subject.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { boardLeadHost } from './helpers/swarm-board-test-factory.ts'
import {
  KOVO_BOARD_USAGE,
  runKovoBoardCommand,
} from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SOURCE_ROUTES_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { leadWitnessesOf } from './helpers/lead-witness.ts'

const AUDITOR_LINE = workerDutyLine('auditor', 'mounted')
const BLACK_BOX_LINE = workerDutyLine('prover', 'black_box')

const ORIGIN = 'https://app-a.example'

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'p44-s3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  writeFileSync(join(repoRoot, 'src/a.ts'), 'handler()\n'.repeat(12))
  const hostDir = join(dir, 'shared')
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: `${ORIGIN}/`,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot,
    plane: { hostDir, mountedAt: '/kovo-shared' },
    routeLedger,
    spillRouteCoverage: () => {},
  })
  const board = new SwarmBoard(() => undefined)
  return {
    board,
    run: (...argv: string[]) =>
      runKovoBoardCommand(board, 'w1', argv, undefined, sources, boardLeadHost()),
    leadRoutes: () =>
      board
        .readDeltaSince(0)
        .events.flatMap(e => (e.kind === 'note' && e.audience === 'lead' ? [e.route] : [])),
    sourceRows: () =>
      readFileSync(join(hostDir, SOURCE_ROUTES_FILE), 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line) as { method: string; pathTemplate: string }),
  }
}

describe('kovo-board lead --route is one exact endpoint', () => {
  it('an unanchored missing route, a late or a wildcard one exits 2, names the recovery and posts nothing', t => {
    const h = harness(t)
    const refused: readonly (readonly string[])[] = [
      ['lead', 'src', 'no owner check'],
      // A flag after the text is text: the hint says where --route goes.
      ['lead', '--at', 'src/a.ts:10', 'no owner check', '--route', 'GET /api/items'],
      ['lead', 'src', 'no owner check', '--route', 'GET /api/items'],
      ...['* /api/items', 'ANY /api/items', 'GET /*', 'GET /api/*', 'GET /api/*rest'].map(route => [
        'lead',
        'src',
        '--route',
        route,
        'no owner check',
      ]),
    ]
    for (const argv of refused) {
      const out = h.run(...argv)
      assert.equal(out.exitCode, 2, argv.join(' '))
      assert.match(
        out.text,
        /name the exact HTTP verb and path of the request that carries the input or causes the change/,
      )
      assert.match(out.text, /--route 'DELETE \/api\/items\/:id'.*; nothing was posted$/)
    }
    for (const route of ['*', 'GET', 'GET *', '/api/items'])
      assert.equal(h.run('lead', 'src', '--route', route, 'x').exitCode, 2, route)
    assert.equal(h.board.head, 0)
  })

  it('a catch-all below a literal is one declared route once anchored: posted and registered', t => {
    const h = harness(t)
    for (const route of ['GET /*', 'GET /*rest', 'GET /api/*/x', 'GET /api/*/x/*', 'ANY /api/*']) {
      const out = h.run('lead', '--route', route, '--at', 'src/a.ts:10', 'flaw')
      assert.equal(out.exitCode, 2, route)
    }
    assert.equal(h.board.head, 0)
    for (const route of ['GET /api/*', 'GET /api/*rest']) {
      const out = h.run('lead', '--route', route, '--at', 'src/a.ts:10', `flaw on ${route}`)
      assert.equal(out.exitCode, 0, out.text)
    }
    assert.deepEqual(h.leadRoutes(), ['GET /api/*', 'GET /api/*rest'])
    assert.deepEqual(
      h.sourceRows().map(r => `${r.method} ${r.pathTemplate}`),
      ['GET /api/*', 'GET /api/*rest'],
    )
  })

  it('every template spelling posts the route source-routes.jsonl registers', t => {
    const h = harness(t)
    const spellings = ['<int:id>', '{id}', '[id]', ':id', '<int:id>?full=1']
    for (const [i, id] of spellings.entries()) {
      const out = h.run(
        'lead',
        '--route',
        `GET /api/items/${id}`,
        '--at',
        'src/a.ts:10',
        `flaw ${i}`,
      )
      assert.equal(out.exitCode, 0, out.text)
      assert.doesNotMatch(out.text, /not registered/)
    }
    assert.deepEqual(new Set(h.leadRoutes()), new Set(['GET /api/items/:id']))
    assert.deepEqual(
      h.sourceRows().map(r => `${r.method} ${r.pathTemplate}`),
      ['GET /api/items/:id'],
    )
  })

  it('the usage and the brief of each duty that posts leads from its area ask for it', () => {
    assert.ok(KOVO_BOARD_USAGE.includes("kovo-board lead <area> [--route 'METHOD /path'] [--at"))
    assert.match(
      BLACK_BOX_LINE,
      /--route names the request that carries the input or causes the change/,
    )
    assert.match(
      AUDITOR_LINE,
      /a stored write and the read that serves it, the request that carries the input first/,
    )
    for (const brief of [AUDITOR_LINE, BLACK_BOX_LINE]) {
      assert.ok(brief.includes("--route 'METHOD /path'"))
      assert.doesNotMatch(brief, /disclosure|unauthorized/)
    }
  })
})

describe('review intake', () => {
  const intakeOf = (route: string | null) =>
    selectUnifiedReviewCandidates(
      {
        leads: [],
        witnessesOf: () => leadWitnessesOf([]),
        settledChoices: new Map(),
        observedDenialsOf: () => [],
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        secrets: [],
        source: {
          ...NO_SOURCE_FACTS,
          boardLeads: [
            {
              ...{ id: 'post-1', area: 'src', route, origin: null, routePath: null },
              ...{ oracle: 'bola', text: 'No check.' },
            },
          ],
        },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )

  it('decides nothing on a board lead, routed or not', () => {
    for (const route of [null, '', '*', '* /api/items', 'GET api/items', 'GET /api/items/:id'])
      assert.deepEqual(intakeOf(route), [], String(route))
  })
})
