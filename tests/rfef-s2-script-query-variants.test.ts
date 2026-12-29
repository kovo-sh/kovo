/**
 * Query-routed scripts keep one operation per handler: a directory index by any path its query names, any other script by
 * the pairs source declared. Drives the real codecs, source-route sink, hop tap, verdict recorder and surface ledger.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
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
import {
  frontierItemNamed,
  leadNamesOperation,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { tappedHop } from './helpers/route-hops.ts'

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
      return leadNamesOperation({ origin, route: lead!, routePath }, { origin, route: route! })
    }
    assert.equal(names('/Modules.php?sort=name', BARE), true)
    assert.equal(names('/Modules.php?modname=Billing/View.php&sort=name', BILLING), true)
    assert.equal(names('/Modules.php?modname=Billing/View.php', STAFF), false)
  })
})
