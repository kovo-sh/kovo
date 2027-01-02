/**
 * T23 (Rung 1, hermetic, `$0`, < 5s): open work is stated on change, and the review pass argues its cases in order.
 *   (a) the worker, lead and open work counts ride every footer delta while they stand, and so does the coverage file pointer;
 *   (b) open leads split by the oracle they name;
 *   (c) `anchored_dirs=<n>/<total>` counts checkout directories with a live code line, whatever they are called, `.git` or not;
 *   (d) the review pass argues its sealed effects in lead order and opens nothing else, whatever lane is free.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import {
  anchoredDirShareOf,
  readLiveSourceDirs,
  renderAnchoredDirs,
} from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import {
  FRESH_ROOT_FOOTER,
  openLeadSplitOf,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { EMPTY_TALLY, NO_PROVES, NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const facts = (over: Partial<RootFooterFacts>): RootFooterFacts => ({
  money: moneyLeft(10, 0),
  spendUsd: 0,
  secondsLeft: null,
  activeChildren: 0,
  activeAuditors: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 2,
  labCopy: { kind: 'idle' },
  idleSlots: 2,
  uncollectedReports: 0,
  provesRun: { authz: 0, nonAuthz: 0 },
  confirmed: { authz: 0, nonAuthz: 0 },
  confirmedFootholds: null,
  policySealedFootholds: null,
  transportErrorUnresolved: 0,
  rejectSplit: {
    policySealed: 0,
    notApplicable: 0,
    noRound: 0,
    hostUnarmed: 0,
    kernelOpen: 0,
    transient: 0,
  },
  forbidden: { forbidden: 0, sends: 0 },
  personaExchanges: [],
  authenticatedSends: [],
  surfaceCollapse: '',
  boardLeads: 0,
  refusedWrites: 0,
  anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
  surface: EMPTY_TALLY,
  routeCoverageFile: null,
  ...over,
})

test('(a) an unchanged count is stated once, a zero included; the open work and the coverage file pointer ride every delta', () => {
  let state = FRESH_ROOT_FOOTER
  const delta = (over: Partial<RootFooterFacts>): string => {
    const next = renderRootFooterDelta(rootFooterSegments(facts(over)), state)
    state = next.state
    return next.text
  }
  const left = 'left=$10.00 (100%) / none'
  const open = { openLeads: { authz: 1, nonAuthz: 2, untagged: 3 } }
  const work = 'open_work(open_leads=6)'
  const lead = 'open_leads=6 (authz=1 non_authz=2 untagged=3)'
  assert.ok(delta(open).includes(` ${lead} idle_worker_slots=2 `))
  for (let turn = 0; turn < 3; turn += 1)
    assert.equal(delta(open), `${left} active_children=0 ${lead} idle_worker_slots=2 ${work}`)
  const busy = { activeChildren: 2, idleSlots: 0 }
  const standing = 'active_children=2 idle_worker_slots=0 active_provers=2'
  assert.equal(delta(busy), `${left} ${standing} open_leads=none open_work=none`)
  assert.equal(delta(busy), `${left} ${standing}`, 'elided zeros do not repeat')
  const spilled = { ...busy, routeCoverageFile: '/kovo-shared/route-coverage.json' }
  for (let turn = 0; turn < 3; turn += 1)
    assert.equal(
      delta(spilled),
      `${left} ${standing} route_coverage=/kovo-shared/route-coverage.json`,
    )
})

describe('(a) open work stands until it is settled', () => {
  const ORIGIN = 'http://app-a.test'
  /** One real ledger, and the footer deltas and named lines a Root session reads off it turn by turn. */
  function session() {
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: ['ada', 'bob'].map(id => ({ id, authenticated: true })),
    })
    let footer = FRESH_ROOT_FOOTER
    let n = 0
    return {
      adapter,
      turn: (): string => {
        const next = renderRootFooterDelta(
          rootFooterSegments(facts({ surface: adapter.tally() })),
          footer,
        )
        footer = next.state
        return next.text
      },
      named: () =>
        renderRootOpenWork(rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES), FRESH_OPEN_WORK),
      frontier: () => rootFrontierOf(adapter.tally()),
      send: (method: string, path: string, persona: string, status: number): void => {
        const exchangeId = `x${++n}`
        const sent = ledger.recordExchange({
          ...{ origin: ORIGIN, method, path, persona, status, exchangeId, authenticated: true },
          ...{ locationTemplate: null, credentialBearing: { kind: 'none' } },
          ...{ wireObservedServedIdParams: [], attestedOwners: [], liveExemplar: null },
          ...{ universe: { kind: 'canonical' }, workerId: 'w1', roundId: exchangeId },
        })
        assert.equal(sent.kind, 'recorded')
      },
      /** A closing verdict in every family (`closingVerdictOf`), on an operation whose inputs a spec declares. */
      settle: (method: string, path: string, persona: string): void => {
        declareClosedSchema(ledger, ORIGIN, `${method} ${path}`)
        for (const oracle of [
          'intra_tenant_rbac',
          'xss_stored',
          'header_contract',
          'sensitive_disclosure',
        ]) {
          const out = ledger.recordProve({
            ...{ origin: ORIGIN, method, path, persona, oracle },
            ...{ attestedOwners: [], wireObservedServedIdParams: [] },
            ...closingVerdictOf(oracle),
          })
          assert.equal(out.kind, 'recorded')
        }
      },
    }
  }
  const WORK_KEYS = /open_work|unsent_mutating_ops|probed_unserved_ops/

  test('TP: open work, unsent writes and refused operations repeat on every turn and are named', () => {
    const s = session()
    s.send('GET', '/notes', 'ada', 200)
    s.send('GET', '/admin', 'bob', 403)
    s.adapter.seedDeclaredRoutes([{ method: 'DELETE', pathTemplate: '/notes' }])
    for (let turn = 0; turn < 3; turn += 1) {
      const text = s.turn()
      assert.match(text, / unsent_mutating_ops=1 /)
      assert.match(text, / probed_unserved_ops=1 /)
      assert.match(text, / open_work\(unsent_mutating_ops=1 unproved_2xx_reads=1 /)
    }
    const refused = 'answered=bob:403 untested=anonymous,ada'
    assert.deepEqual(s.named().trim().split('\n'), [
      NO_PROVES_LINE,
      '[host facts] unproved_served_claims=1 [GET /notes (authz,input_execution,header_contract,disclosure) ' +
        'coverage=single_persona_2xx served=ada untested=anonymous,bob proves=0]',
      '[host facts] unsent_mutating_ops=1 [DELETE /notes (sibling_acted=ada)]',
      `[host facts] probed_unserved_ops=1 [GET /admin ${refused}]`,
    ])
    assert.deepEqual(s.frontier().unsentMutating, ['DELETE /notes'])
    assert.deepEqual(s.frontier().probedUnservedOps, [`GET /admin (${refused})`])
  })

  test('clean twin: once every served and refused operation is settled, nothing stands', () => {
    const s = session()
    s.send('GET', '/notes', 'ada', 200)
    s.send('GET', '/admin', 'bob', 403)
    assert.match(s.turn(), / probed_unserved_ops=1 /)
    s.settle('GET', '/notes', 'ada')
    s.settle('GET', '/admin', 'bob')
    assert.match(s.turn(), / probed_unserved_ops=none/, 'the drop is stated once')
    assert.doesNotMatch(s.turn(), WORK_KEYS)
    assert.equal(s.named(), `\n${NO_PROVES_LINE}`)
    assert.deepEqual(Object.values(s.frontier()).flat(), [])
    const { operations } = s.adapter.coverage()
    const confirmed = operations.flatMap(o =>
      o.proofs.flatMap(p => (p.verdict.kind === 'confirmed' ? [p.oracle] : [])),
    )
    assert.deepEqual(confirmed, ['xss_stored', 'xss_stored'], 'only an input claim needs a finding')
  })

  test('a guessed path every persona drew 404 on is no open work', () => {
    const s = session()
    for (const persona of ['ada', 'bob']) s.send('GET', '/guess', persona, 404)
    assert.doesNotMatch(s.turn(), WORK_KEYS)
    assert.equal(s.named(), `\n${NO_PROVES_LINE}`)
  })
})

test('(b) leads split by the oracle they name', () => {
  assert.deepEqual(openLeadSplitOf(['cross_tenant_read', 'ssrf', null, null]), {
    authz: 1,
    nonAuthz: 1,
    untagged: 2,
  })
})

function checkout(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-t23-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  return root
}

describe('(c) anchored_dirs=<n>/<total>', () => {
  const FILES = {
    'main.py': 'run()\n',
    'vendor/pay.js': 'charge()\n',
    'node_modules/own/a.js': 'own()\n',
    'docs/guide.md': 'prose\n',
    'empty/only.ts': '// a comment\n',
  }
  const LIVE = ['./', 'node_modules/own/', 'vendor/']
  const listed = (root: string): string[] => {
    const live = readLiveSourceDirs(root, name => assert.fail(name))
    assert.ok(live.kind === 'listed')
    return [...live.dirs].sort()
  }

  test('counts directories with a live line, never by name, with no .git at all', t => {
    const root = checkout(t, FILES)
    assert.deepEqual(listed(root), LIVE)
    const live = readLiveSourceDirs(root, name => assert.fail(name))
    const share = anchoredDirShareOf(['docs/', 'absent/', 'vendor/'], live)
    assert.equal(renderAnchoredDirs(share), 'anchored_dirs=1/3')
  })

  test('a real, a corrupt and a pointer-file .git all read the same, and .git itself never counts', t => {
    const real = checkout(t, FILES)
    execFileSync('git', ['-C', real, 'init', '-q'], { stdio: 'ignore' })
    const corrupt = checkout(t, { ...FILES, '.git/hooks/run.js': 'hook()\n' })
    const pointer = checkout(t, { ...FILES, '.git': 'gitdir: /absent/worktree\n' })
    const nested = checkout(t, { ...FILES, 'docs/.git': 'gitdir: ../absent\n' })
    for (const root of [real, corrupt, pointer, nested]) assert.deepEqual(listed(root), LIVE)
  })

  test('no symlink is entered: neither out of the checkout, nor in a cycle, nor to a file', t => {
    const outside = checkout(t, { 'lib/out.js': 'out()\n' })
    const root = checkout(t, { ...FILES, 'links/note.md': 'prose\n' })
    symlinkSync(join(outside, 'lib'), join(root, 'escape'))
    symlinkSync(root, join(root, 'links/cycle'))
    symlinkSync(join(outside, 'lib/out.js'), join(root, 'links/out.js'))
    assert.deepEqual(listed(root), LIVE)
  })

  test('a checkout with no live line reads 0; one with no file reads unknown, and is counted', t => {
    const prose = readLiveSourceDirs(checkout(t, { 'a.md': 'prose\n' }), n => assert.fail(n))
    assert.equal(renderAnchoredDirs(anchoredDirShareOf(['./'], prose)), 'anchored_dirs=0/0')
    const counters: string[] = []
    const empty = readLiveSourceDirs(checkout(t, {}), n => void counters.push(n))
    assert.equal(renderAnchoredDirs(anchoredDirShareOf(['./'], empty)), 'anchored_dirs=1/unknown')
    assert.deepEqual(counters, ['root.live_source_dirs.nothing_tracked'])
  })

  test('an unreadable directory is counted and the rest is still listed', t => {
    const counters: string[] = []
    const count = (n: string) => void counters.push(n)
    const absent = readLiveSourceDirs(join(checkout(t, {}), 'absent'), count)
    assert.equal(absent.kind, 'untracked')
    assert.deepEqual(counters.splice(0), [
      'root.live_source_dirs.dir_unreadable',
      'root.live_source_dirs.nothing_tracked',
    ])
    if (process.getuid?.() === 0)
      return t.diagnostic('root reads mode 000: subdirectory case not run')
    const root = checkout(t, { ...FILES, 'locked/a.js': 'a()\n' })
    chmodSync(join(root, 'locked'), 0o000)
    try {
      const live = readLiveSourceDirs(root, count)
      assert.ok(live.kind === 'listed')
      assert.deepEqual([...live.dirs].sort(), LIVE)
    } finally {
      chmodSync(join(root, 'locked'), 0o700)
    }
    assert.deepEqual(counters, ['root.live_source_dirs.dir_unreadable'])
  })
})

describe('(d) review lane order', () => {
  test('with a free lane, sealed effects open in lead order and a served-only lead never does', async t => {
    const cases = loadG4Cases()
    const caseOf = (id: string) => cases.find(c => c.id === id)!
    const own = caseOf('catalog-address-cross-tenant')
    const other = caseOf('catalog-invoice-reassuring-comment')
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-t23-pass-'))
    t.after(() => rmSync(scratch, { recursive: true, force: true }))
    const leadFor = (item: typeof own, id: string) => {
      const rows = [{ id: item.id, snapshot: g4SnapshotOf(item) }]
      return { ...storedLeadOf('run', selectWireLeads({ rows, confirmed: [] }).leads[0]!), id }
    }
    const leads = [leadFor(own, 'served'), leadFor(own, 'sealed-a'), leadFor(other, 'sealed-b')]
    const argued: string[] = []
    const wall = AbortSignal.timeout(4_000)
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo: await stageAppRepo(own.app, scratch),
      leads,
      snapshotOf: ({ id }) => {
        const snapshot = g4SnapshotOf(id === 'sealed-b' ? other : own)
        return id === 'served' ? servedOnlyCapsule(snapshot) : snapshot
      },
      settledChoices: new Map(),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      source: NO_SOURCE_FACTS,
      attorney: {
        argue: async ({ leadId }) => {
          argued.push(leadId)
          // Turns of the event loop in which a free lane could have opened the served-only lead too.
          for (let i = 0; i < 20; i += 1) await new Promise(resolve => setImmediate(resolve))
          return { kind: 'no_verdict', detail: 'the scripted reviewer declines' }
        },
      },
      record: () => assert.fail('nothing convicts'),
      ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 1 }, secrets: [] },
      ...{ lanes: 3, signal: wall },
      onProviderStrain: () => () => undefined,
    })
    assert.deepEqual(argued, ['sealed-a', 'sealed-b'])
    assert.equal(summary.outcomes['source_excluded.unwitnessed_source_only'], 1)
    assert.equal(summary.wallExhausted, 0)
    assert.equal(summary.faulted, 0)
  })
})
