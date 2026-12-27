/**
 * The Root's fan-out opening and the `unvisited_dirs=<N> (<dir>, ...)` fact beside `anchored_dirs=<A>/<T>` (hermetic, `$0`):
 *   (a) the count is the live directories no anchor names, `unknown` without a file in the checkout and `0` on a black-box run;
 *   (b) it names every such directory, sorted and unclipped, and the coverage file pointer still rides every footer delta;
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
  renderUnvisitedDirs,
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

const POINTER = 'route_coverage=/kovo-shared/route-coverage.json'

const dirs = (n: number): string[] => Array.from({ length: n }, (_, i) => `src/m${i + 10}/`)

const facts = (anchoredDirs: AnchoredDirShare): RootFooterFacts => ({
  budgetUsd: 10,
  spendUsd: 0,
  secondsLeft: 300,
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
  anchoredDirs,
  surface: EMPTY_TALLY,
  routeCoverageFile: '/kovo-shared/route-coverage.json',
})

describe('unvisited_dirs=<N>', () => {
  test('renders right beside anchored_dirs with the exact remainder', () => {
    const cases: readonly (readonly [AnchoredDirShare, string])[] = [
      [
        { anchored: 3, total: 40, unvisited: dirs(37) },
        `anchored_dirs=3/40 unvisited_dirs=37 (${dirs(37).join(', ')})`,
      ],
      [{ anchored: 40, total: 40, unvisited: [] }, 'anchored_dirs=40/40 unvisited_dirs=0'],
      [{ anchored: 5, total: 2, unvisited: [] }, 'anchored_dirs=5/2 unvisited_dirs=0'],
      [{ anchored: 0, total: 0, unvisited: [] }, 'anchored_dirs=0/0 unvisited_dirs=0'],
      [
        { anchored: 1, total: null, unvisited: null },
        'anchored_dirs=1/unknown unvisited_dirs=unknown',
      ],
    ]
    for (const [share, text] of cases)
      assert.ok(renderRootFooter(facts(share)).includes(` ${text} route_ledger=`), text)
  })

  test('names the unvisited directories of a real checkout; a black-box run reads 0', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-unvisited-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const path of ['main.js', 'src/a/x.js', 'src/b/y.js']) {
      mkdirSync(dirname(join(root, path)), { recursive: true })
      writeFileSync(join(root, path), 'run()\n')
    }
    const live = readLiveSourceDirs(root, name => assert.fail(name))
    const text = 'unvisited_dirs=2 (./, src/b/)'
    assert.equal(renderUnvisitedDirs(anchoredDirShareOf(['src/a/'], live)), text)
    const footer = renderRootFooter(facts(anchoredDirShareOf(['src/a/'], live)))
    assert.ok(footer.includes(` anchored_dirs=1/3 ${text} route_ledger=`), footer)
    assert.equal(footer.includes('src/a'), false, 'an anchored directory is not listed')
    const blackBox = readLiveSourceDirs(null, name => assert.fail(name))
    assert.equal(renderUnvisitedDirs(anchoredDirShareOf([], blackBox)), 'unvisited_dirs=0')
  })

  test('is one segment; a delta restates it on change only and always keeps the coverage pointer', () => {
    const segments = rootFooterSegments(facts({ anchored: 1, total: 9, unvisited: dirs(8) }))
    assert.deepEqual(
      segments.filter(s => s.key === 'unvisited_dirs').map(s => s.text),
      [`unvisited_dirs=8 (${dirs(8).join(', ')})`],
    )
    const left = 'left=$10.00 (100%) / 300s'
    const { state } = renderRootFooterDelta(segments, FRESH_ROOT_FOOTER)
    assert.equal(renderRootFooterDelta(segments, state).text, `${left} ${POINTER}`)
    assert.equal(
      renderRootFooterDelta(
        rootFooterSegments(facts({ anchored: 2, total: 9, unvisited: dirs(7) })),
        state,
      ).text,
      `${left} anchored_dirs=2/9 unvisited_dirs=7 (${dirs(7).join(', ')}) ${POINTER}`,
    )
  })

  test('its legend row follows anchored_dirs', () => {
    const at = ROOT_FOOTER_KEYS.indexOf('anchored_dirs')
    assert.equal(ROOT_FOOTER_KEYS[at + 1], 'unvisited_dirs')
    assert.match(
      renderRootProgressLegend(),
      /; anchored_dirs: [^;]+; unvisited_dirs: [^;]+; route_ledger: /,
    )
  })
})

describe('Root fan-out opening', () => {
  const tail = SESSION_OPENING_TAIL.root

  test('one line: one module or route family per worker, up to the idle slots and budget, refilled on exit', () => {
    assert.equal(tail.includes('\n'), false)
    assert.match(
      tail,
      /across every distinct top-level module or route family, up to idle_worker_slots and the remaining budget/,
    )
    assert.match(tail, /Do not bundle unrelated modules into one worker/)
    assert.match(
      tail,
      /As workers exit, refill their slots while unvisited directories and budget remain/,
    )
  })

  test('no banned phrase and no static worker count', () => {
    assert.doesNotMatch(tail, /\b(must|required|mandatory|always|never probe)\b/i)
    assert.doesNotMatch(tail, /listed below|reset writes automatically|kovo-run --prove/)
    assert.doesNotMatch(tail, /Prefer fewer, deeper workers|balance the first spawn_worker lanes/)
    assert.doesNotMatch(tail, /Lane roles:|audit lanes|orientation card|repo-map\.json/)
    assert.doesNotMatch(tail.replace('idle_worker_slots > 0', ''), /\d/)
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
