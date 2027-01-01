/**
 * Query-routed scripts keep one operation per handler: a directory index by any path its query names, any other script by
 * the pairs source declared. Drives the real codecs, source-route sink, hop tap, verdict recorder and surface ledger.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { OperationTemplateIndex } from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { dispatchQueryOf } from '../src/server/core/http/request-dispatch-identity.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  parseCanonicalOperationKey,
  parseSourceOperationKey,
  sentSpellingOf,
  surfaceOperationOf,
} from '../src/server/core/url/lead-operation-key.ts'
import { frontierItemNamed } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { leadNamesOperation } from '../src/server/engine/coding-swarm/board-claim-names.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { confirmedSubjectOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { operationMatchesLeadRoute } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { variantIdentityOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { realSwarmRuntime } from './helpers/real-swarm-runtime.ts'
import { tapExchanges, tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const A = 'http://app-a.test'
const BILLING = 'GET /Modules.php?modname=Billing/View.php'
const STAFF = 'GET /Modules.php?modname=Staff/List.php'
const BARE = 'GET /Modules.php'

const read = (method: string, path: string) => dispatchQueryOf(method, new URL(path, A))
const split = (op: string) => op.split(' ') as [string, string]

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'rfef-s2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(repoRoot)
  writeFileSync(join(repoRoot, 'Modules.php'), "<?php\ninclude 'modules/' . $_GET['modname'];\n")
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  const sink = new SourceRouteSink()
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sink.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  let seq = 0
  return {
    ledger,
    adapter,
    register: (...ops: string[]) => {
      const out = sink.registerRoutes('w1', ops.map(op => `${op} Modules.php:2`).join('\n'))
      assert.equal(out.kind, 'registered', JSON.stringify(out))
    },
    declareSpec: (...ops: string[]) =>
      adapter.seedDeclaredRoutes(
        ops.map(op => ({ method: split(op)[0], pathTemplate: split(op)[1] })),
      ),
    send: (op: string) => {
      const [method, path] = split(op)
      const exchangeId = `x${++seq}`
      adapter.recordHop(
        tappedHop({ url: `${A}${path}`, persona: 'mia', exchangeId, method, status: 200 }),
      )
    },
    /** One verdict, spelled as `recordProveVerdict` spells it. */
    judge: (op: string) => {
      const operation = parseCanonicalOperationKey(op)
      assert.ok(operation)
      const recorded = ledger.recordProve({
        ...sentSpellingOf(operation, split(op)[1]),
        origin: A,
        oracle: 'intra_tenant_rbac',
        persona: 'mia',
        attestedOwners: [],
        wireObservedServedIdParams: [],
        verdict: { kind: 'confirmed', receiptId: `r${++seq}` },
        reasonCode: null,
        nonceReflection: 'unattested',
      })
      assert.equal(recorded.kind, 'recorded')
    },
    /** `operation key -> [answers, proofs]` of every row. */
    rows: () =>
      Object.fromEntries(
        ledger
          .snapshot()
          .operations.map(o => [
            o.identity.operation.key,
            [o.answers.length, o.proofs.length] as const,
          ]),
      ),
  }
}

describe('a directory index dispatches on the path its query names', () => {
  it('keeps one leading slash and spells spaces %20, and the key reads back unchanged', () => {
    const billing = 'GET /index.php?q=/modules/Billing/view.php'
    const edit = 'GET /index.php?q=/modules/User%20Admin/edit.php'
    for (const key of [billing, edit]) {
      assert.equal(parseCanonicalOperationKey(key), key)
      assert.equal(parseSourceOperationKey(key), key)
    }
    assert.equal(
      parseCanonicalOperationKey('GET /index.php?q=/modules/User+Admin/edit.php&id=7'),
      edit,
    )
    assert.equal(
      parseCanonicalOperationKey('GET /?r=modules/User%20Admin/edit.php'),
      'GET /?r=modules/User%20Admin/edit.php',
    )
  })

  it('traffic lands on one row per handler', t => {
    const h = harness(t)
    h.send('GET /index.php?q=/modules/Billing/view.php&id=7')
    h.send('GET /index.php?q=/modules/User+Admin/edit.php')
    h.judge('GET /index.php?q=/modules/User%20Admin/edit.php')
    assert.deepEqual(h.rows(), {
      'GET /index.php?q=/modules/Billing/view.php': [1, 0],
      'GET /index.php?q=/modules/User%20Admin/edit.php': [1, 1],
    })
  })

  it('free text, malformed paths, ids and page filters stay on the bare path', () => {
    for (const path of [
      '/index.php?search=hello+world',
      '/index.php?error=Access+denied',
      '/index.php?name=Alice+Smith',
      '/index.php?q=//evil/x',
      '/index.php?q=/modules/',
      '/index.php?q=/',
      '/index.php?q=/modules//view.php',
      '/index.php?q=/modules/User++Admin/edit.php',
      '/index.php?q=/modules/+User/edit.php',
      '/index.php?q=/modules/User+/edit.php',
      '/index.php?q=/modules/42/edit.php',
      '/index.php?q=/modules/Plan+42/edit.php',
      '/list.php?sort=name',
      '/assets/app.js?v=latest',
      BILLING.slice(4),
    ])
      assert.equal(read('GET', path), '', path)
  })
})

describe('any other script is keyed by the pairs source or a spec declared', () => {
  it('traffic and verdicts settle the same declared row, undeclared pairs left out', t => {
    for (const from of ['register', 'declareSpec'] as const) {
      const h = harness(t)
      h[from](BILLING, STAFF)
      assert.deepEqual(h.rows(), { [BILLING]: [0, 0], [STAFF]: [0, 0] })
      h.send(`${BILLING}&sort=name&id=7`)
      h.judge(`${BILLING}&tab=open`)
      assert.deepEqual(h.rows(), { [BILLING]: [1, 1], [STAFF]: [0, 0] }, from)
      h.send(STAFF)
      assert.deepEqual(h.rows(), { [BILLING]: [1, 1], [STAFF]: [1, 0] }, from)
    }
  })

  it('a declared path may be rooted and hold spaces', t => {
    const h = harness(t)
    const op = 'GET /Modules.php?modname=/User%20Admin/Edit.php'
    h.register(op)
    h.send('GET /Modules.php?modname=/User+Admin/Edit.php')
    h.judge(op)
    assert.deepEqual(h.rows(), { [op]: [1, 1] })
  })

  it('nothing undeclared splits a script: values collapse onto one bare row', t => {
    const h = harness(t)
    h.register(BILLING)
    for (const q of ['?modname=Other/Page.php', '?sort=name', '?sort=date', ''])
      h.send(`${BARE}${q}`)
    h.send('GET /list.php?sort=name')
    h.send('GET /list.php?sort=date')
    h.send('GET /assets/app.js?v=latest')
    const rows = h.rows()
    assert.deepEqual(Object.keys(rows).sort(), [
      'GET /Modules.php',
      BILLING,
      'GET /assets/app.js',
      'GET /list.php',
    ])
    assert.deepEqual(rows[BILLING], [0, 0])
  })

  it('the variant holding every other one wins; two that hold neither name the bare script', () => {
    const index = new OperationTemplateIndex()
    for (const q of ['a=x', 'a=x&b=y', 'c=z']) {
      const operation = surfaceOperationOf('GET', `/page.php?${q}`, 'source')
      assert.ok(operation)
      index.add(operation)
    }
    const keyOf = (q: string) => index.resolve('GET', `/page.php?${q}`)?.key
    assert.equal(keyOf('a=x&n=v'), 'GET /page.php?a=x')
    assert.equal(keyOf('b=y&a=x&n=v'), 'GET /page.php?a=x&b=y')
    assert.equal(keyOf('a=x&c=z'), 'GET /page.php')
    assert.equal(index.resolve('HEAD', '/page.php?a=x')?.key, 'HEAD /page.php')
    assert.equal(index.resolve('GET', '/other.php?a=x')?.key, 'GET /other.php')
  })

  it('a checkpoint restores a declared variant and still tells its requests apart', t => {
    const h = harness(t)
    h.register('GET /Modules.php?modname=User%20Admin/Edit.php')
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(h.ledger.snapshot())))
    const loaded = parseSurfaceCheckpoint(body)
    assert.ok(loaded.kind === 'loaded')
    const ledger = new RunSurfaceLedger()
    ledger.restore(loaded.surface)
    const path = '/Modules.php?modname=User+Admin/Edit.php&x=y'
    const named = ledger.identityOf({ origin: A, method: 'GET', path })
    assert.ok(named.kind === 'identified')
    assert.equal(named.identity.operation.key, 'GET /Modules.php?modname=User%20Admin/Edit.php')
  })
})

describe('open work named by a script URL', () => {
  it('a claim takes the declared variant, else the bare script, never a sibling', t => {
    const h = harness(t)
    h.register(BILLING, STAFF, BARE)
    const claimed = (text: string) => {
      const found = frontierItemNamed(h.adapter.frontier(), text)
      return found.kind === 'found' && found.item.kind === 'operation' ? found.item.op.route : null
    }
    assert.equal(claimed(BILLING), BILLING)
    assert.equal(claimed(`${STAFF}&sort=name`), STAFF)
    assert.equal(claimed(`${BARE}?sort=name`), BARE)
  })

  it('a lead posted with a page filter still names the bare script, never a sibling variant', () => {
    const names = (routePath: string, row: string) => {
      const [lead, route] = [BARE, row].map(op => {
        const [method, path] = split(op)
        return surfaceOperationOf(method, path, 'source')!.key
      })
      const origin = toCanonicalOrigin(A)
      assert.ok(origin)
      return leadNamesOperation({ origin, route: lead!, routePath }, { origin, key: route! })
    }
    assert.equal(names('/Modules.php?sort=name', BARE), true)
    assert.equal(names('/Modules.php?modname=Billing/View.php&sort=name', BILLING), true)
    assert.equal(names('/Modules.php?modname=Billing/View.php', STAFF), false)
  })
})

/** One run for every lead case: none reads back what it stores. */
const { rt } = await realSwarmRuntime({ after })

/** One run board behind the real lead verbs, whose wire is the route ledger file the real hop tap and fold wrote. */
function leadHarness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'rfef-s2-leads-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  mkdirSync(plane.hostDir)
  const { board } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  const sourceRoutes = new SourceRouteSink()
  sourceRoutes.bind({
    repoRoot: SOURCE_REPO_DIR,
    plane,
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  const emitter = new SourceLeadEmitter({
    ...{ rt, board, workerId: 'w1', area: 'src', plane },
    role: { kind: 'subworker', duty: 'prover', brief: 'verify leads' },
    ledger: { sourceRoutes },
  })
  const run = (...argv: string[]) => emitter.runBoardCommand(argv, undefined)
  let seq = 0
  return {
    ok: (...argv: string[]) => {
      const out = run(...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (reason: RegExp, ...argv: string[]) => {
      const out = run(...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    lead: (op: string) => {
      const out = run('lead', 'src', '--route', op, '--oracle', 'bola', `any member reads ${op}`)
      assert.equal(out.exitCode, 0, out.text)
    },
    explore: (roundId: string, op: string) => {
      const [method, path] = split(op)
      const exchange = {
        ...{ exchangeId: `x${++seq}`, persona: 'mia', method, path, status: 403 },
        universe: { kind: 'canonical' as const },
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${seq}`, foreignCanaryHits: [] },
      }
      adapter.foldExplore({
        ...{ workerId: 'w1', roundId, personaCount: 1, plane: plane.hostDir },
        exchanges: tapExchanges(adapter, A, [exchange]),
      })
    },
    /** One confirmed receipt whose probe sent `op`, keyed as `prove-host` and the worker loop key it. */
    confirm: (op: string, pathTemplate: string, script = split(op)[1]) => {
      const [method, pathAndQuery] = split(op)
      const probe = {
        ...{ origin: A, method, pathAndQuery, rawRequestUrl: `${A}${script}` },
        requestHeaders: {},
      }
      const identity = variantIdentityOf(probe)
      const operationKey = confirmedSubjectOf(
        {
          pathTemplate,
          probeMethod: identity.method,
          probeDispatch: identity.dispatch,
          probeProtocolOp: null,
        },
        undefined,
      )
      return board.markConfirmed({
        ...{ kind: 'floor', workerId: 'w1', oracle: 'bola', receiptId: `rc${++seq}` },
        ...{ operationKey, origin: toCanonicalOrigin(A) },
      })
    },
    states: () => board.leads.rows().map(r => r.state.kind),
  }
}

describe('a lead on one query variant of a script', () => {
  it('a confirmation closes its own variant and leaves the sibling open', t => {
    const h = leadHarness(t)
    for (const op of [BILLING, STAFF, BARE]) h.lead(op)
    assert.ok(h.confirm(`${BILLING}&sort=name&id=7`, '/Modules.php'))
    // The bare script names every handler of it; a sibling variant is another handler.
    assert.deepEqual(h.states(), ['settled_confirmed', 'open', 'settled_confirmed'])
    assert.ok(h.confirm(STAFF, '/Modules.php'), 'a sibling is no duplicate confirmation')
    assert.deepEqual(h.states(), ['settled_confirmed', 'settled_confirmed', 'settled_confirmed'])
  })

  it('a confirmation naming no variant, or one the host wrote into the request, closes neither', t => {
    const h = leadHarness(t)
    for (const op of [BILLING, STAFF]) h.lead(op)
    h.confirm(BARE, '/Modules.php')
    h.confirm(BILLING, '/Modules.php', '/Modules.php?modname={{handle}}')
    assert.deepEqual(h.states(), ['open', 'open'])
  })

  it('wire rows of one variant show on and acquit that variant only', t => {
    const h = leadHarness(t)
    for (const op of [BILLING, STAFF]) h.lead(op)
    h.explore('r1', BILLING)
    assert.match(h.ok('claim', '1'), /observed_wire=mia 403 w1:r1/)
    assert.match(h.ok('claim', '2'), /observed_wire=unprobed/)
    const acquit = (seq: string, round: string) =>
      ['acquit', seq, '--basis', 'wire', '--round', round, 'the member is refused'] as const
    h.explore('r2', `${BILLING}&sort=name`)
    h.refused(/recorded no exchange of your explore round r2/, ...acquit('2', 'r2'))
    h.ok(...acquit('1', 'r2'))
    assert.deepEqual(h.states(), ['acquitted', 'claimed'])
    h.explore('r3', STAFF)
    h.ok(...acquit('2', 'r3'))
  })

  it('REST routes, their queries and undeclared dispatches match as before', t => {
    const matches = (route: string, operationKey: string) =>
      operationMatchesLeadRoute({ origin: null, route }, { origin: null, operationKey })
    for (const [route, op, expected] of [
      ['GET /items/:id', 'GET /items/42', true],
      ['GET /items/42', 'GET /items/:id', true],
      ['GET /items?page=2', 'GET /items?sort=name', true],
      ['GET /items/:id', 'DELETE /items/:id', false],
      ['GET /items/:id', 'GET /orders/:id', false],
      ['POST /index.php?action=remove', 'POST /index.php?action=remove', true],
      ['POST /index.php?action=remove', 'POST /index.php?action=add', false],
      [BILLING, BILLING, true],
      [BILLING, STAFF, false],
      [BILLING, BARE, false],
      [BARE, BILLING, true],
    ] as const)
      assert.equal(matches(route, op), expected, `${route} <- ${op}`)

    const h = leadHarness(t)
    h.lead('GET /items/{id}')
    h.explore('r1', 'GET /items/42?tab=open')
    assert.match(h.ok('claim', '1'), /observed_wire=mia 403 w1:r1/)
    h.confirm('GET /items/42', '/items/:id')
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })
})
