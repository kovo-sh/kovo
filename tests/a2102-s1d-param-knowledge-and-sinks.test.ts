/**
 * What the open work says of an operation's parameters and of a stored marker (Rung 1, `$0`, < 5s, no internal mocks: real
 * tap projection, adapter, surface ledger and board):
 *   - an operation nothing declares parameters on reads `params=undeclared`, never like one whose parameters were all tested;
 *   - a name only the wire showed may be data, so it is never printed as a parameter;
 *   - each write whose marker a later read showed is named on the Root's `[host facts]` lines, and an API echo is not.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
  type RootOpenWork,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { paramNamesOf, type ParamName } from '../src/server/protocol/param-name.ts'
import type { SinkLanding } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const OTHER = 'http://app-b.test'
const ITEM = 'PUT /api/items/:id'
const SENT = 'PUT /api/items/7'
/** SYNTHETIC: a map key that is data. */
const EMAIL = 'mia@app-a.test'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['ada', 'bob'].map(id => ({ id, authenticated: true })),
  })
  let n = 0
  let shown: RootOpenWork = FRESH_OPEN_WORK
  const keyOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    const named = ledger.identityOf({ origin: APP, method, path })
    assert.ok(named.kind === 'identified', op)
    return named.identity.key
  }
  return {
    ...{ adapter, ledger, keyOf },
    answer(op: string, persona = 'ada', body: readonly string[] = [], origin = APP): string {
      const [method = '', path = ''] = op.split(' ')
      const exchangeId = `x${++n}`
      const hop = tappedHop({ url: `${origin}${path}`, method, persona, status: 200, exchangeId })
      adapter.recordHop(hop)
      if (body.length > 0)
        ledger.recordSentParams(
          keyOf(op),
          { names: paramNamesOf('body', body), unread: false },
          true,
        )
      return exchangeId
    },
    declare: (op: string, ...names: string[]) =>
      ledger.recordDeclaredParams(keyOf(op), paramNamesOf('body', names), ['html_form']),
    /** The kernel refuted an injection claim that tested `params`. */
    test(op: string, params: readonly ParamName[]) {
      const [method = '', path = ''] = op.split(' ')
      const out = ledger.recordProve({
        ...{ origin: APP, method, path, oracle: 'xss_stored', persona: 'ada' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        ...{ verdict: { kind: 'kernel_judged', outcome: 'open' } },
        ...{ reasonCode: 'public_operation_veto', probedInput: { kind: 'params', params } },
      })
      assert.equal(out.kind, 'recorded')
    },
    /** The parameter cells of one board row. */
    cells(op: string): string[] {
      const found = frontierItemNamed(adapter.frontier(), op)
      assert.ok(found.kind === 'found', op)
      return renderFrontierItem(found.item, { kind: 'open' })
        .split('\t')
        .filter(c => /^(params|unsentParams|unreadRequests|explored_only|testedBy)=/.test(c))
    },
    knowledge: (op: string) =>
      adapter.coverage().open_operations.find(r => `${r.method} ${r.pathTemplate}` === op)?.params,
    land: (...pairs: [write: string, sink: string, context?: SinkLanding['context']][]) =>
      adapter.noteSinkLandings(
        pairs.map(([writeExchangeId, sinkExchangeId, context]): SinkLanding => ({
          ...{ writeOp: '', field: 'name', sinkMethod: 'GET', sinkPage: '', viewer: null },
          ...{ context: context ?? { kind: 'text', element: null }, excerpt: '[mint]' },
          ...{ presentBeforeWrite: false, writeExchangeId, sinkExchangeId, universe: 'canonical' },
        })),
      ),
    /** The `traced_sinks` line of the Root's next turn (`''`: nothing changed). */
    turn(): string {
      const now = rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES)
      const lines = renderRootOpenWork(now, shown).split('\n')
      shown = now
      return lines.find(l => l.startsWith('[host facts] traced_sinks')) ?? ''
    },
  }
}

describe('what is known of an operation’s parameters', () => {
  it('TP: undeclared, declared and all-tested each read differently', () => {
    const s = surface()
    s.answer(SENT)
    assert.deepEqual(s.cells(ITEM), ['params=undeclared'])
    assert.deepEqual(s.knowledge(ITEM), {
      kind: 'undeclared',
      sentCount: 0,
      unreadRequests: 0,
      triedInputOracles: [],
    })

    s.declare(SENT, 'title', 'note')
    assert.deepEqual(s.cells(ITEM), ['unsentParams=body:title,body:note'])
    s.answer(SENT, 'ada', ['title'])
    assert.deepEqual(s.cells(ITEM), ['unsentParams=body:note', 'explored_only=body:title'])
    s.test(SENT, paramNamesOf('body', ['title', 'note']))
    assert.deepEqual(s.cells(ITEM), ['testedBy=xss_stored(body:title,body:note)'])
    const testedBy = { sources: ['html_form'], testedBy: ['xss_stored'] }
    assert.deepEqual(s.knowledge(ITEM), {
      kind: 'declared',
      unsent: { names: [], unreadRequests: 0 },
      exploredOnly: [],
      tested: paramNamesOf('body', ['title', 'note']).map(p => ({ ...p, ...testedBy })),
      triedInputOracles: ['xss_stored'],
    })
  })

  it('clean twin: a name only the wire showed is never listed, and declares nothing', () => {
    const s = surface()
    s.answer(SENT, 'ada', ['title', EMAIL])
    assert.deepEqual(s.cells(ITEM), ['params=undeclared'])
    s.declare(SENT, 'title')
    assert.deepEqual(s.cells(ITEM), ['explored_only=body:title'])
    assert.ok(!JSON.stringify(s.knowledge(ITEM)).includes(EMAIL))
  })

  it('clean twin: a spec that declares no input is no gap, unless part of it was unreadable', () => {
    for (const bound of [
      (s: ReturnType<typeof surface>) => s.ledger.recordNoInput(s.keyOf(SENT)),
      (s: ReturnType<typeof surface>) => declareClosedSchema(s.ledger, APP, SENT),
    ]) {
      const s = surface()
      s.answer(SENT)
      bound(s)
      assert.deepEqual(s.cells(ITEM), [])
      assert.equal(s.knowledge(ITEM)?.kind, 'declared')
      s.ledger.recordUnreadParams(s.keyOf(SENT))
      assert.deepEqual(s.cells(ITEM), ['params=undeclared'])
    }
  })
})

describe('the traced_sinks line', () => {
  it('TP: names each write and the read that showed its marker, once per session', () => {
    const s = surface()
    const write = s.answer('PATCH /api/me')
    const page = s.answer('GET /team/7', 'bob')
    assert.equal(s.turn(), '')
    s.land([write, page], [write, page])
    const crossed = 'PATCH /api/me(ada)->GET /team/:id(bob)'
    assert.equal(s.turn(), `[host facts] traced_sinks=1 [${crossed}]`)
    assert.equal(s.turn(), '', 'nothing changed')
    const own = s.answer('GET /me')
    s.land([write, page], [write, own])
    assert.equal(s.turn(), '[host facts] traced_sinks=2 +[PATCH /api/me(ada)->GET /me(ada)]')
    assert.match(renderRootProgressLegend(), /traced_sinks: /)
  })

  it('spells both origins of a pair that crosses them', () => {
    const s = surface()
    const write = s.answer('PATCH /api/me')
    const page = s.answer('GET /team', 'bob', [], OTHER)
    s.land([write, page])
    const crossed = `PATCH /api/me @${APP}(ada)->GET /team @${OTHER}(bob)`
    assert.equal(s.turn(), `[host facts] traced_sinks=1 [${crossed}]`)
  })

  it('clean twin: an API echo to its own writer and an unknown exchange name nothing', () => {
    const s = surface()
    const write = s.answer('PATCH /api/me')
    const echo = s.answer('GET /api/me')
    s.land([write, echo, { kind: 'json_field', path: 'name' }], [write, 'x99'])
    assert.equal(s.turn(), '')
  })
})
