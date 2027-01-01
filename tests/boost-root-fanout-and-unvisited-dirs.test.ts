/**
 * The Root's fan-out opening and the `anchored_dirs=<A>/<T>` fact (hermetic, `$0`):
 *   (a) `<T>` is the live directories, `unknown` without a file in the checkout and `0` on a black-box run;
 *   (b) it is the count alone, no directory name, and the pointer to the coverage file naming them rides every footer delta;
 *   (c) the opening tail is one line that fans out per module / route family and refills slots; the head is run-invariant.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import {
  anchoredDirShareOf,
  readLiveSourceDirs,
  type AnchoredDirShare,
} from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import {
  ROOT_FOOTER_KEYS,
  renderRootProgressLegend,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const POINTER = 'route_coverage=/kovo-shared/route-coverage.json'

const dirs = (n: number): string[] => Array.from({ length: n }, (_, i) => `src/m${i + 10}/`)

const facts = (anchoredDirs: AnchoredDirShare): RootFooterFacts => ({
  money: moneyLeft(10, 0),
  spendUsd: 0,
  secondsLeft: 300,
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
  anchoredDirs,
  surface: EMPTY_TALLY,
  routeCoverageFile: '/kovo-shared/route-coverage.json',
})

describe('anchored_dirs=<A>/<T>', () => {
  test('renders the exact share', () => {
    const cases: readonly (readonly [AnchoredDirShare, string])[] = [
      [{ anchored: 3, total: 40, unvisited: dirs(37) }, 'anchored_dirs=3/40'],
      [{ anchored: 40, total: 40, unvisited: [] }, 'anchored_dirs=40/40'],
      [{ anchored: 5, total: 2, unvisited: [] }, 'anchored_dirs=5/2'],
      [{ anchored: 0, total: 0, unvisited: [] }, 'anchored_dirs=0/0'],
      [{ anchored: 1, total: null, unvisited: null }, 'anchored_dirs=1/unknown'],
    ]
    for (const [share, text] of cases)
      assert.ok(renderRootFooter(facts(share)).includes(` ${text} route_ledger=`), text)
  })

  test('counts the unvisited directories of a real checkout; a black-box run reads 0', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-unvisited-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const path of ['main.js', 'src/a/x.js', 'src/b/y.js']) {
      mkdirSync(dirname(join(root, path)), { recursive: true })
      writeFileSync(join(root, path), 'run()\n')
    }
    const live = readLiveSourceDirs(root, name => assert.fail(name))
    const share = anchoredDirShareOf(['src/a/'], live)
    assert.deepEqual(share.unvisited, ['./', 'src/b/'])
    const footer = renderRootFooter(facts(share))
    assert.ok(footer.includes(' anchored_dirs=1/3 route_ledger='), footer)
    assert.equal(footer.includes('src/'), false, 'no directory is named in the footer')
    const blackBox = readLiveSourceDirs(null, name => assert.fail(name))
    assert.deepEqual(anchoredDirShareOf([], blackBox), { anchored: 0, total: 0, unvisited: [] })
  })

  test('is one segment; a delta restates it on change only and always keeps the coverage pointer', () => {
    const segments = rootFooterSegments(facts({ anchored: 1, total: 9, unvisited: dirs(8) }))
    assert.deepEqual(
      segments.filter(s => s.key === 'anchored_dirs').map(s => s.text),
      ['anchored_dirs=1/9'],
    )
    const left = 'left=$10.00 (100%) / 300s active_children=0 idle_worker_slots=2'
    const { state } = renderRootFooterDelta(segments, FRESH_ROOT_FOOTER)
    assert.equal(renderRootFooterDelta(segments, state).text, `${left} ${POINTER}`)
    assert.equal(
      renderRootFooterDelta(
        rootFooterSegments(facts({ anchored: 2, total: 9, unvisited: dirs(7) })),
        state,
      ).text,
      `${left} anchored_dirs=2/9 ${POINTER}`,
    )
  })

  test('its legend row stands before route_ledger', () => {
    const at = ROOT_FOOTER_KEYS.indexOf('anchored_dirs')
    assert.equal(ROOT_FOOTER_KEYS[at + 1], 'route_ledger')
    assert.match(renderRootProgressLegend(), /; anchored_dirs: [^;]+; route_ledger: /)
  })
})

describe('Root fan-out opening', () => {
  const tail = SESSION_OPENING_TAIL.root

  test('one line: one module or route family per worker, within the budget; provers follow the leads', () => {
    assert.equal(tail.includes('\n'), false)
    assert.match(
      tail,
      /across every distinct top-level module or route family, within the remaining budget/,
    )
    assert.match(tail, /Do not bundle unrelated modules into one worker/)
    assert.match(tail, /Then start provers on the leads as they arrive\.$/)
  })

  test('no banned phrase and no static worker count', () => {
    assert.doesNotMatch(tail, /\b(must|required|mandatory|always|never probe)\b/i)
    assert.doesNotMatch(tail, /listed below|reset writes automatically|kovo-run --prove/)
    assert.doesNotMatch(tail, /Prefer fewer, deeper workers|balance the first spawn_worker lanes/)
    assert.doesNotMatch(tail, /Lane roles:|audit lanes|orientation card|repo-map\.json/)
    assert.doesNotMatch(tail, /\d/)
  })

  test('the static head is byte-identical across run facts', () => {
    const head = (app: string, repo: boolean, oracles: readonly string[]): string => {
      const origin = `https://${app}.test`
      const prompt = buildWorkerSystemPrompt(
        {
          allowedOrigins: [origin],
          personas: [{ id: app, authenticated: true, tenant: app, role: 'owner' }],
          repo: repo ? { rootDir: '/repos', readSlice: async () => '' } : null,
          kernel: { listOracles: () => [...oracles] },
          telemetry: { recordCounter: () => {} },
        },
        `${origin}/`,
        'root',
      )
      const end = prompt.indexOf('\nRun facts:\n')
      assert.ok(end > 0)
      return prompt.slice(0, end)
    }
    const all = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName)
    assert.equal(head('app-a', true, all), head('app-b', false, []))
  })
})
