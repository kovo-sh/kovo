/**
 * T23 (Rung 1, hermetic, `$0`, < 5s): open work is stated on change, and the review pass argues its cases in order.
 *   (a) `open_leads` / `idle_worker_slots` ride the footer delta only when they change, the coverage file pointer always;
 *   (b) open leads split by the oracle they name;
 *   (c) `anchored_dirs=<n>/<total>` counts checkout directories with a live code line, whatever they are called, `.git` or not;
 *   (d) the review pass starts every sealed review first; an independent source case takes a free lane at once, a dependent
 *       one only after its sealed review settled.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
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
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { attorneyLaneOrder } from '../src/server/verify/policy-corroboration/attorney-lane-order.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { reviewedQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'

const facts = (over: Partial<RootFooterFacts>): RootFooterFacts => ({
  budgetUsd: 10,
  spendUsd: 0,
  secondsLeft: null,
  activeChildren: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  maxChildren: 2,
  idleSlots: 2,
  uncollectedReports: 0,
  provesRun: { authz: 0, nonAuthz: 0 },
  confirmed: { authz: 0, nonAuthz: 0 },
  transportErrorUnresolved: 0,
  rejectSplit: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
  forbidden: { forbidden: 0, sends: 0 },
  personaExchanges: [],
  authenticatedSends: [],
  surfaceCollapse: '',
  boardLeads: 0,
  refusedWrites: 0,
  anchoredDirs: { anchored: 0, total: 0 },
  surface: EMPTY_TALLY,
  routeCoverageFile: null,
  ...over,
})

test('(a) an unchanged count is stated once, a zero included; the coverage file pointer rides every delta', () => {
  let state = FRESH_ROOT_FOOTER
  const delta = (over: Partial<RootFooterFacts>): string => {
    const next = renderRootFooterDelta(rootFooterSegments(facts(over)), state)
    state = next.state
    return next.text
  }
  const left = 'left=$10.00 (100%) / none'
  const open = { openLeads: { authz: 1, nonAuthz: 2, untagged: 3 } }
  const lead = 'open_leads=6 (authz=1 non_authz=2 untagged=3)'
  assert.ok(delta(open).includes(` ${lead} idle_worker_slots=2 `))
  for (let turn = 0; turn < 3; turn += 1) assert.equal(delta(open), left)
  const busy = { activeChildren: 2, idleSlots: 0 }
  assert.equal(delta(busy), `${left} active_children=2 idle_worker_slots=0 open_leads=none`)
  assert.equal(delta(busy), left, 'zeros do not repeat')
  const spilled = { ...busy, routeCoverageFile: '/kovo-shared/route-coverage.json' }
  for (let turn = 0; turn < 3; turn += 1)
    assert.equal(delta(spilled), `${left} route_coverage=/kovo-shared/route-coverage.json`)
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
  test('[...sealed, ...independent, ...dependent], each group in its given order', () => {
    const at = (path: string) => ({ origin: 'http://app-a.test', operationKey: `GET ${path}` })
    const sealed = [{ lead: at('/a'), question: reviewedQuestionOf('bola') }]
    const source = (path: string, vulnClass = 'bola') => ({
      case: { subject: at(path), vulnClass },
    })
    const [dep1, free1, dep2, free2] = [source('/a'), source('/b'), source('/a'), source('/c')]
    const otherQuestion = source('/a', 'ssrf')
    assert.deepEqual(attorneyLaneOrder(sealed, [dep1, free1, dep2, otherQuestion, free2], []), [
      ...sealed,
      ...[free1, otherQuestion, free2],
      ...[dep1, dep2],
    ])
  })

  test('with a free lane, an independent source case opens beside the sealed review; a dependent one waits for it', async t => {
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
    const leads = [leadFor(own, 'sealed'), leadFor(own, 'dependent'), leadFor(other, 'independent')]
    const argued: string[] = []
    let sealedEnded = false
    const wall = AbortSignal.timeout(4_000)
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo: await stageAppRepo(own.app, scratch),
      leads,
      snapshotOf: ({ id }) => {
        const snapshot = g4SnapshotOf(id === 'independent' ? other : own)
        return id === 'sealed' ? snapshot : servedOnlyCapsule(snapshot)
      },
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(own.app)] },
      attorney: {
        spanClaims: SCRIPTED_SPAN_CLAIMS,
        argue: async ({ leadId }) => {
          argued.push(leadId)
          if (leadId === 'sealed') {
            // Turns of the event loop in which the free second lane could have opened the dependent case too.
            for (let i = 0; i < 20; i += 1) await new Promise(resolve => setImmediate(resolve))
            assert.deepEqual(argued, ['sealed', 'independent'])
            sealedEnded = true
          } else assert.equal(sealedEnded, leadId === 'dependent', `${leadId} opened out of turn`)
          return { kind: 'no_verdict', detail: 'the scripted reviewer declines' }
        },
      },
      record: () => assert.fail('nothing convicts'),
      ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 1 }, secrets: [] },
      ...{ lanes: 2, signal: wall },
      onProviderStrain: () => () => undefined,
    })
    assert.deepEqual(argued, ['sealed', 'independent', 'dependent'])
    assert.equal(summary.wallExhausted, 0)
    assert.equal(summary.faulted, 0)
  })
})
