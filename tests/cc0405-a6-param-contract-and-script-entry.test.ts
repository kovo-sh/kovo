/**
 * CC0405-A6 (Rung 1, `$0`, no internal mocks), over the real hop tap, surface adapter and ledger:
 *   (a) a page's form names some inputs of an operation, never all: testing each of its fields leaves `input_execution`
 *       open, while a spec or a typed schema that lists the same fields closes it;
 *   (b) a document download (`/export.csv`) is a REST resource, while a script (`/index.php`, `/api.cgi`) still dispatches.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  declaredBranchNamesOf,
  dispatchQueryOf,
  isScriptEntry,
} from '../src/server/core/http/request-dispatch-identity.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const OP = 'POST /settings'
const FORM = '<form action="/settings" method="post"><input name="title"><input name="note"></form>'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'ada', authenticated: true }],
  })
  const named = ledger.identityOf({ origin: APP, method: 'POST', path: '/settings' })
  assert.ok(named.kind === 'identified')
  const { key } = named.identity
  let n = 0
  const send = (method: string, path: string, page: Partial<HopSpec> = {}) =>
    adapter.recordHop(
      tappedHop({
        ...{ url: `${APP}${path}`, method, persona: 'ada', status: 200, exchangeId: `x${++n}` },
        ...page,
      }),
    )
  send('POST', '/settings')
  return {
    ...{ ledger, key },
    /** The app serves the page whose form submits to the operation. */
    serveForm: () => send('GET', '/form', { html: FORM }),
    declareSpec: () =>
      ledger.recordParamSlots(
        key,
        ['title', 'note'].map(name => ({ name, location: 'body' })),
      ),
    /** The kernel refuted an injection claim on each of `names`. */
    test: (...names: string[]) => {
      const out = ledger.recordProve({
        ...{ origin: APP, method: 'POST', path: '/settings', oracle: 'xss_stored', persona: 'ada' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        ...{ verdict: { kind: 'kernel_judged', outcome: 'open' } },
        reasonCode: 'public_operation_veto',
        probedInput: { kind: 'params', params: paramNamesOf('body', names) },
      })
      assert.equal(out.kind, 'recorded')
    },
    contract: () => {
      const record = ledger.operation(key)
      assert.ok(record)
      return new ParamFrontier(ledger).contractOf([record])
    },
    declaredNames: () => ledger.operation(key)?.declaredParams.map(p => p.name),
    isInputOpen: () => {
      const row = adapter
        .coverage()
        .open_operations.find(r => `${r.method} ${r.pathTemplate}` === OP)
      assert.ok(row, 'access control is never judged here, so the row stays')
      return row.outstandingProofFamilies.includes('input_execution')
    },
  }
}

describe('(a) what declares the inputs of an operation', () => {
  it('TP: a form whose every field was tested leaves its inputs open', () => {
    const s = surface()
    assert.deepEqual(s.contract(), { kind: 'undeclared' })
    s.serveForm()
    assert.deepEqual(s.declaredNames(), ['title', 'note'])
    assert.deepEqual(s.contract(), { kind: 'ui_affordance' })
    s.test('title', 'note')
    assert.equal(s.isInputOpen(), true)
  })

  it('clean twin: a spec that lists the same fields bounds them, a form beside it or not; refuting each leaves other sinks open', () => {
    for (const withForm of [false, true]) {
      const s = surface()
      if (withForm) s.serveForm()
      s.declareSpec()
      assert.deepEqual(s.contract(), { kind: 'authoritative_schema', read: 'whole' })
      s.test('title')
      assert.equal(s.isInputOpen(), true, 'one field is still owed')
      s.test('note')
      assert.equal(s.isInputOpen(), true, 'one oracle speaks for its own sink alone')
    }
  })

  it('clean twin: a typed schema bounds them, and a spec read in part does not', () => {
    const s = surface()
    s.ledger.recordDeclaredParams(s.key, paramNamesOf('body', ['title']), ['graphql'])
    s.test('title')
    assert.deepEqual(s.contract(), { kind: 'authoritative_schema', read: 'whole' })
    assert.equal(s.isInputOpen(), true)
    s.ledger.recordUnreadParams(s.key)
    assert.deepEqual(s.contract(), { kind: 'authoritative_schema', read: 'partly_unread' })
    assert.equal(s.isInputOpen(), true)
  })
})

describe('(b) script entries and document downloads', () => {
  const url = (path: string) => new URL(path, APP)

  it('TP: a document download is a resource: its query names no action, and its declared branch is kept', () => {
    for (const ext of [
      'pdf',
      'csv',
      'xlsx',
      'docx',
      'zip',
      'xml',
      'txt',
      'json',
      'PDF',
      'tar.gz',
    ]) {
      const path = `/reports/summary.${ext}`
      assert.equal(isScriptEntry(path), false, path)
      assert.equal(dispatchQueryOf('POST', url(`${path}?view=full`)), '', path)
      assert.deepEqual(declaredBranchNamesOf(url(`${path}?team_id`)), ['team_id'], path)
    }
    assert.equal(dispatchQueryOf('GET', url('/index.xml?view=full')), '')
  })

  it('clean twin: a script still dispatches on its query', () => {
    for (const file of [
      'index.php',
      'api.cgi',
      'page.aspx',
      'save.do',
      'app.js',
      'main.ts',
      'export.csv.php',
    ]) {
      assert.equal(isScriptEntry(`/${file}`), true, file)
      assert.equal(dispatchQueryOf('POST', url(`/${file}?view=full`)), '?view=full', file)
      assert.deepEqual(declaredBranchNamesOf(url(`/${file}?team_id`)), [], file)
    }
    assert.equal(isScriptEntry('/'), true)
    for (const path of ['/items', '/items/7', '/.env', '/items.', '/v1.2/items'])
      assert.equal(isScriptEntry(path), false, path)
  })
})
