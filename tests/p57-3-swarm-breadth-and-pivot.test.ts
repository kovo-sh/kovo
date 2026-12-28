/**
 * Breadth and pivot facts (hermetic, `$0`, no internal mocks):
 *   (a) `route-coverage.json` names every live source directory no verified anchor names yet; the Root's footer counts them;
 *   (b) an `effect_policy_open` round whose live effect qualifies for review sends its author on to untested siblings,
 *       on the real settlement seam;
 *   (c) a same-tenant tenancy rejection says in plain words to prove `intra_tenant_rbac` on the existing records.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  anchoredDirShareOf,
  readLiveSourceDirs,
  renderUnvisitedDirs,
  type LiveSourceDirs,
} from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { grantSeedTierRefusalHint } from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { TenancyTopologyGapFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { plainRejectHintOf } from '../src/server/verify/coding-prove/prove-reject-plain-text.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { bash, progressOf, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'

useAuthzLoopbackHost()

const listed = (...dirs: string[]): LiveSourceDirs => ({ kind: 'listed', dirs: new Set(dirs) })

const footerOf = (anchored: readonly string[], live: LiveSourceDirs): RootFooterFacts => ({
  budgetUsd: 10,
  spendUsd: 0,
  secondsLeft: 300,
  activeChildren: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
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
  anchoredDirs: anchoredDirShareOf(anchored, live),
  surface: EMPTY_TALLY,
  routeCoverageFile: null,
})

function checkout(t: TestContext, paths: readonly string[]): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p57-3-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const path of paths) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), 'run()\n')
  }
  return root
}

describe('unvisited source directories: counted in the footer, named in route-coverage.json', () => {
  it('lists the live directories no anchor names, sorted; an anchor outside them hides none', () => {
    const share = anchoredDirShareOf(['src/b/', 'docs/'], listed('src/c/', 'src/b/', './', 'lib/'))
    assert.deepEqual(share, { anchored: 1, total: 4, unvisited: ['./', 'lib/', 'src/c/'] })
    assert.equal(renderUnvisitedDirs(share), 'unvisited_dirs=3')
  })

  it('a large checkout keeps every name in the share and none in the footer', () => {
    const dirs = Array.from({ length: 2000 }, (_, i) => `pkg/m${1000 + i}/src/`)
    const share = anchoredDirShareOf([], listed(...dirs.toReversed()))
    assert.deepEqual(share.unvisited, dirs)
    assert.equal(renderUnvisitedDirs(share), 'unvisited_dirs=2000')
    const footer = renderRootFooter(footerOf([], listed(...dirs)))
    assert.ok(footer.includes(' anchored_dirs=0/2000 unvisited_dirs=2000 route_ledger='), footer)
    assert.equal(footer.includes('pkg/'), false, 'the footer carries no directory path')
  })

  it('reads 0 once every directory is anchored or on a black-box run, unknown without a file', () => {
    const done = anchoredDirShareOf(['lib/', 'src/'], listed('lib/', 'src/'))
    assert.deepEqual(done, { anchored: 2, total: 2, unvisited: [] })
    assert.equal(renderUnvisitedDirs(done), 'unvisited_dirs=0')
    const blackBox = anchoredDirShareOf([], { kind: 'black_box' })
    assert.deepEqual(blackBox, { anchored: 0, total: 0, unvisited: [] })
    assert.equal(renderUnvisitedDirs(blackBox), 'unvisited_dirs=0')
    const untracked = anchoredDirShareOf(['./'], { kind: 'untracked' })
    assert.deepEqual(untracked, { anchored: 1, total: null, unvisited: null })
    assert.equal(renderUnvisitedDirs(untracked), 'unvisited_dirs=unknown')
  })

  it('rides the full footer, and a delta only when it changed', t => {
    const live = readLiveSourceDirs(checkout(t, ['src/a/x.js', 'src/b/y.js', 'src/c/z.js']), name =>
      assert.fail(name),
    )
    const before = footerOf(['src/a/'], live)
    const text = 'anchored_dirs=1/3 unvisited_dirs=2'
    assert.ok(renderRootFooter(before).includes(` ${text} route_ledger=`))
    const { state } = renderRootFooterDelta(rootFooterSegments(before), FRESH_ROOT_FOOTER)
    const left = 'left=$10.00 (100%) / 300s'
    assert.equal(renderRootFooterDelta(rootFooterSegments(before), state).text, left)
    const after = rootFooterSegments(footerOf(['src/a/', 'src/c/'], live))
    assert.equal(
      renderRootFooterDelta(after, state).text,
      `${left} anchored_dirs=2/3 unvisited_dirs=1`,
    )
  })

  it('a real engine run counts them in the footer and names them all in route-coverage.json, shrinking as anchors land', async t => {
    const { seen, coverage } = await runRootOverCorpus(
      checkout(t, ['app/items.js', 'lib/db.js', 'web/page.js']),
      [
        bash("kovo-board route - <<'EOF'\nGET /items app/items.js:1\nEOF"),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      { explicitOverride: 1 },
    )
    assert.deepEqual(
      coverage.map(c => [c.anchoredDirs, c.unvisitedDirs]),
      [
        [[], ['app/', 'lib/', 'web/']],
        [['app/'], ['lib/', 'web/']],
      ],
    )
    assert.match(progressOf(seen[1]!), / anchored_dirs=1\/3 unvisited_dirs=2 route_ledger=/)
  })
})

describe('effect_policy_open sends its author on to untested siblings', () => {
  it('on the settled round itself', async () => {
    const { out, why } = await proveOnForks({
      oracle: 'cross_tenant_read',
      tenants: TWO_WORKSPACES,
      script: crossScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.ok(
      out.hint?.includes(
        'the live effect qualifies for Tier 2 policy review: ' +
          'do not hunt for a 403 or re-prove this same operation; move on to untested sibling parameters or routes.',
      ),
      why,
    )
  })
})

describe('same_tenant_not_cross_tenant in plain words', () => {
  const PIVOT =
    'Pivot immediately to intra_tenant_rbac on existing seeded records without mutating team or role membership.'
  const gap: TenancyTopologyGapFacts = {
    kind: 'tenancy_topology_gap',
    pivot: { gap: 'same_tenant_not_cross_tenant', oracle: 'intra_tenant_rbac', mode: 'bfla' },
    probePersona: 'bob',
    probeTenant: 'team-a',
    peers: ['alice', 'carol'],
  }

  it('names the pair, its tenant and the pivot', () => {
    assert.deepEqual(plainRejectHintOf(gap), {
      diagnosis:
        'bob and same-tenant peer (alice, carol) share tenant team-a, so cross-tenant isolation does not apply. ' +
        PIVOT,
      exampleId: null,
    })
    assert.equal(
      plainRejectHintOf({ ...gap, probeTenant: null, peers: [] })?.diagnosis,
      `bob and same-tenant peer share tenant unknown, so cross-tenant isolation does not apply. ${PIVOT}`,
    )
  })

  it('says nothing of an observed cross-tenant denial, whose pivot is the tenancy oracle', () => {
    const pivot = {
      gap: 'cross_tenant_denial_observed',
      oracle: 'cross_tenant_write',
      mode: 'delete',
    } as const
    assert.equal(plainRejectHintOf({ ...gap, pivot }), null)
  })

  it('a grant seed refused on its tier gives the same pivot', () => {
    const hint = grantSeedTierRefusalHint({
      kind: 'tier_refused',
      ownerPersona: 'alice',
      ownerRole: 'member',
      probePersona: 'bob',
      probeRole: null,
    })
    assert.match(hint, /^grant seed tier refused: owner alice \(role member\) /)
    assert.ok(hint.endsWith(`off-ladder holder. ${PIVOT}`), hint)
  })
})
