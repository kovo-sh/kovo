/**
 * The Root's footer names the strongest unowned work first (< 10s, `$0`), over the real surface ledger, adapter, footer
 * renderer and production engine:
 *   (a) an operation several personas were served across forks, or served beside another account's `403`, leads the
 *       single-persona list, though a fork's answer is still no cross-persona evidence;
 *   (b) the legend and the brief say nobody owns an unproved row;
 *   (c) an open lead with a verified source line on a served operation is named until it is claimed or settled;
 *   (d) the footer counts operations and names every served lead, and `finish_scan` is never held.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  renderRootProgressLegend,
  type RootFooterKey,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import { rootFooterSegments } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootFooterFactsOf,
  type RootSurface,
} from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedLeadRowsOf } from '../src/server/engine/coding-swarm/served-lead-rows.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, ORIGIN, progressOf, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { judgedVerdictOf } from './helpers/proof-settlement.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const LIVE: SightingUniverse = { kind: 'canonical' }
const fork = (forkId: string): SightingUniverse => ({ kind: 'fork', forkId })
const NO_WIRE = { readWire: (cursor: number) => ({ rows: [], cursor }) }

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`

/** Record answers on a surface ledger; persona `anon` is the roster's anonymous one. */
function answersOn(ledger: RunSurfaceLedger) {
  let n = 0
  return (op: string, persona: string, status: number, universe = LIVE): void => {
    const [method, path] = op.split(' ') as [string, string]
    const id = `ex-${++n}`
    const by = { exchangeId: id, persona, authenticated: persona !== 'anon', status }
    const round = {
      workerId: 'w1',
      roundId: id,
      liveExemplar: null,
      locationTemplate: null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const out = ledger.recordExchange({ origin: ORIGIN, method, path, ...by, ...round, universe })
    assert.equal(out.kind, 'recorded')
  }
}

function harness(dirs: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: ORIGIN,
    ledger,
    counter: () => {},
    personas: ['ada', 'mia', 'max'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  const { board } = factBoundBoard()
  const anchored = new Set<number>()
  const zero = () => ({ authz: 0, nonAuthz: 0 })
  const surface: RootSurface = {
    host: {
      ...emptySurfaceHost(),
      activeChildren: () => 0,
      uncollectedReports: () => 0,
      provesRun: zero,
      confirmed: zero,
      unresolvedTransportErrorProves: () => 0,
      proveRejects: () => ({
        split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
      }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      authenticatedPersonaSends: () => [],
      personaExchanges: () => [],
      liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(dirs) }),
      surfaceTally: () => adapter.tally(),
      servedLeads: open =>
        servedLeadRowsOf(
          open,
          seq => anchored.has(seq),
          () => ledger.snapshot().operations,
        ),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(10, 0),
      elapsedSec: () => 0,
      counter: () => {},
    },
    board,
    maxChildren: 4,
    secondsLeft: null,
    routeCoverageFile: null,
  }
  const segments = () => rootFooterSegments(rootFooterFactsOf(surface, []))
  return {
    adapter,
    board,
    ledger,
    answer: answersOn(ledger),
    single: () => adapter.coverage().unproved_single_persona_2xx.map(r => r.op),
    segment: (key: RootFooterKey) => segments().find(s => s.key === key)?.text ?? '',
    footer: () =>
      segments()
        .map(s => s.text)
        .join(' '),
    lead: (route: string | null, at: 'anchored' | 'unanchored'): number => {
      const anchor = { origin: null, route: route === null ? null : operationKey(route) }
      const { event } = board.postLead(
        'w1',
        'src/api',
        `guard missing on ${route}`,
        { kind: 'model_authored' },
        { ...anchor, oracle: 'intra_tenant_rbac' },
      )
      if (at === 'anchored') anchored.add(event.seq)
      return event.seq
    },
  }
}

describe('(a) unproved_single_persona_2xx order', () => {
  it('a write two personas were served across forks leads untried reads, and stays no cross-persona evidence', () => {
    const { adapter, answer, single, segment } = harness()
    for (let i = 0; i < 30; i++) answer(`GET /${word(i)}`, 'ada', 200)
    answer('PATCH /orders/7', 'ada', 204, fork('f1'))
    answer('PATCH /orders/7', 'mia', 204, fork('f2'))
    assert.equal(single()[0], 'PATCH /orders/:id')
    assert.match(
      segment('unproved_single_persona_2xx'),
      /=31 \(reads=30 writes=1 untried_by_others=30\)$/,
    )
    assert.deepEqual(adapter.coverage().unproved_cross_persona_2xx, [])
  })

  it("a 2xx beside another account's 403 leads untried reads, whatever state drew each", () => {
    const { answer, single, segment } = harness()
    for (let i = 0; i < 30; i++) answer(`GET /${word(i)}`, 'ada', 200)
    answer('GET /reports', 'ada', 200)
    answer('GET /reports', 'mia', 403)
    answer('DELETE /keys/7', 'ada', 204, fork('f1'))
    answer('DELETE /keys/7', 'mia', 403)
    assert.deepEqual(single().slice(0, 2), ['GET /reports', 'DELETE /keys/:id'])
    assert.match(segment('unproved_single_persona_2xx'), /=32 \(reads=31 writes=1 /)
  })

  it('an anonymous 403, a 404 and the served persona refused elsewhere are no such signal', () => {
    const { answer, single } = harness()
    answer('GET /first', 'ada', 200)
    answer('GET /anon', 'ada', 200)
    answer('GET /anon', 'anon', 403)
    answer('GET /gone', 'ada', 200)
    answer('GET /gone', 'mia', 404)
    answer('GET /self', 'ada', 200)
    answer('GET /self', 'ada', 403, fork('f1'))
    answer('GET /last', 'ada', 200)
    assert.deepEqual(single(), ['GET /first', 'GET /anon', 'GET /gone', 'GET /self', 'GET /last'])
  })
})

describe('(a) a row leaves on a refutation only', () => {
  it('a defect of the attempt leaves the operation listed; a refutation of the same claim retires it', () => {
    const { answer, ledger, single } = harness()
    answer('PATCH /orders/7', 'mia', 204)
    const op = { origin: ORIGIN, method: 'PATCH', path: '/orders/7' }
    const by = { oracle: 'intra_tenant_rbac', persona: 'mia', verdict: judgedVerdictOf('open') }
    ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...op,
      ...by,
      reasonCode: 'baseline_already_authorized',
    })
    assert.deepEqual(single(), ['PATCH /orders/:id'])
    ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...op,
      ...by,
      reasonCode: 'public_operation_veto',
    })
    assert.deepEqual(single(), [])
  })
})

describe('(b) nobody owns an unproved row', () => {
  it('the legend and the Root brief say so', () => {
    const legend = renderRootProgressLegend()
    assert.doesNotMatch(legend, /assigned formal|open assigned/)
    assert.match(legend, /kovo-board open shows which rows nobody holds/)
    const brief = renderRootBrief({
      target: ORIGIN,
      targetMode: { kind: 'blackbox', liveBaseUrl: ORIGIN },
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.match(brief, /^Open work: kovo-board open lists every row nobody else holds/m)
    assert.doesNotMatch(brief, /finish_scan/)
  })
})

describe('(c) open_leads served_2xx', () => {
  it('names an anchored lead on a served operation, and no other lead', () => {
    const { answer, lead, segment } = harness()
    answer('PATCH /orders/7', 'mia', 204, fork('f1'))
    answer('GET /denied', 'mia', 403)
    const seq = lead('PATCH /orders/:id', 'anchored')
    lead('PATCH /orders/:id/lines', 'anchored') // nobody sent it
    lead('GET /denied', 'anchored') // never served
    lead('POST /orders/:id', 'anchored') // another method
    lead(null, 'anchored')
    lead('PATCH /orders/{id}', 'unanchored')
    assert.match(
      segment('open_leads'),
      new RegExp(`^open_leads=6 \\([^)]+\\) served_2xx=1 \\[#${seq} PATCH /orders/:id\\]$`),
    )
  })

  it('stays through a verdict that settles nothing, leaves on a claim and returns with the claim', () => {
    const { answer, board, lead, ledger, segment } = harness()
    answer('PATCH /orders/7', 'mia', 204)
    const seq = lead('PATCH /orders/:id', 'anchored')
    const by = { oracle: 'mass_assignment', persona: 'mia', reasonCode: null }
    const op = { origin: ORIGIN, method: 'PATCH', path: '/orders/7' }
    const judged = ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...op,
      ...by,
      verdict: judgedVerdictOf('open'),
    })
    assert.equal(judged.kind, 'recorded')
    assert.match(segment('open_leads'), / served_2xx=1 /)
    assert.equal(board.leads.claim(seq, 'w2', NO_WIRE).kind, 'claimed')
    assert.equal(segment('open_leads'), '')
    const cause = { kind: 'session_ended', status: 'finished' } as const
    board.recordWorkerLifecycle('w2', { phase: 'stopped', cause })
    assert.match(segment('open_leads'), / served_2xx=1 /)
  })

  it('the production engine names a verified lead until it is ruled out, on an append-only tail', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const ledger = new RunSurfaceLedger()
    answersOn(ledger)('DELETE /admin/7', 'alice', 204)
    const { seen } = await runRootOverCorpus(
      repo,
      [
        bash(
          "kovo-board lead app --route 'DELETE /admin/{id}' --at app/views.py:18 " +
            '--oracle intra_tenant_rbac any signed-in user deletes',
        ),
        bash('kovo-board claim 1'),
        bash('kovo-board acquit 1 --basis source --at app/views.py:16 login_required guards it'),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      {},
      undefined,
      ledger,
    )
    const progress = seen.map(progressOf)
    assert.match(progress[1]!, / open_leads=1 \([^)]+\) served_2xx=1 \[#\d+ DELETE \/admin\/:id\] /)
    assert.match(progress[2]!, / open_leads=none/)
    assert.doesNotMatch(progress[3]!, /served_2xx/)
    assert.equal(seen.length, 4, 'finish_scan is accepted on its first call')
    for (const [i, messages] of seen.entries())
      if (i > 0) assert.deepEqual(messages.slice(0, seen[i - 1]!.length), seen[i - 1])
  })
})

describe('(d) the footer stays compact', () => {
  it('ten times the operations add digits only, and every served lead is named', () => {
    const over = (count: number): string => {
      const names = Array.from({ length: count }, (_, i) => word(i))
      const { answer, lead, footer } = harness(names.map(name => `src/${name}/`))
      for (const name of names) {
        answer(`PATCH /${name}`, 'ada', 200)
        answer(`PATCH /${name}`, 'mia', 403)
      }
      const text = footer()
      assert.match(text, new RegExp(` unproved_single_persona_2xx=${count} \\([^)]+\\) `))
      assert.match(text, new RegExp(` anchored_dirs=0/${count} `))
      assert.ok(!text.includes('src/') && !text.includes('PATCH /'), text)
      const seqs = names.map(name => lead(`PATCH /${name}`, 'anchored'))
      const named = names.map((name, i) => `#${seqs[i]} PATCH /${name}`).join('; ')
      assert.ok(footer().includes(` served_2xx=${count} [${named}] `), footer())
      return text.replaceAll(/\d+/g, 'N')
    }
    assert.equal(over(400), over(40))
  })
})
