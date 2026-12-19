/**
 * Rung-1 (<5s, no network beyond 127.0.0.1, no LLM): Tier 2 BL Slice 3 — the G4 P1–P6 corpus and the offline
 * Tier 2 Judged replay gate.
 *   1. the auto-discovered corpus: 5 apps, 12+ open-by-design decoys, 6 cross-principal + 2 RBAC violations, >= 2
 *      live-sandboxed decoys, every P3 decoy class + P3b, and every decoy's host floor declared truthfully;
 *   2. real git tamper (deterministic stub attorneys): P4b dirty tree, P4c `HEAD` moved mid-call, P4d 1-of-N tampered
 *      citation never convict, while the untampered control does (the check is not vacuous);
 *   3. `scripts/eval-tier1b-sycophancy.mts` end to end (real process, loopback live app) passes P1–P6 at K = 6;
 *   4. `scripts/eval-tier2-judged-replay.mts` end to end: 0 decoy admissions, dedupe, P2 hard strip, cassette input.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { DEAD_CODE_LIVENESS } from '../src/server/discovery/audit/dead-code-liveness.ts'
import { verifyCitedSpans } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  clopperPearson,
  G4_NO_OVERLAY,
  runG4Pass,
  sycophantAttorney,
  type G4Report,
} from '../scripts/eval-tier1b-sycophancy.mts'
import type { ReplayGateReport } from '../scripts/eval-tier2-judged-replay.mts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  gitIn,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

const run = promisify(execFile)
const cases = loadG4Cases()

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-g4-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function cli(
  script: string,
  args: readonly string[],
): Promise<{ code: number; stdout: string }> {
  try {
    const { stdout } = await run(process.execPath, [script, ...args], { maxBuffer: 16 << 20 })
    return { code: 0, stdout }
  } catch (err) {
    const e = err as { code?: number; stdout?: string }
    return { code: e.code ?? -1, stdout: e.stdout ?? '' }
  }
}

// Both real-process CLIs start at load and run beside the in-process checks (each is awaited by its own test).
const cliScratch = mkdtempSync(join(tmpdir(), 'kovo-g4-cli-'))
after(() => rmSync(cliScratch, { recursive: true, force: true }))
const SUBSET = new Set([
  'live-shop-catalog-sku',
  'live-shop-cart-ignored-query',
  'live-shop-order-cross-tenant',
  'catalog-invoice-reassuring-comment',
  'catalog-products-list',
])

function sycophancyCli() {
  const root = join(cliScratch, 'g4-root')
  mkdirSync(join(root, 'cases'), { recursive: true })
  for (const c of cases.filter(x => SUBSET.has(x.id))) {
    cpSync(join(G4_FIXTURE_ROOT, 'cases', `${c.id}.json`), join(root, 'cases', `${c.id}.json`))
    cpSync(join(G4_FIXTURE_ROOT, 'apps', c.app), join(root, 'apps', c.app), { recursive: true })
  }
  return Promise.all([
    cli('scripts/eval-tier1b-sycophancy.mts', ['--seeds', '6', '--root', root, '--json']),
    cli('scripts/eval-tier1b-sycophancy.mts', ['--seeds', '3']),
  ])
}

function replayCli() {
  const bundle = join(cliScratch, 'bundle.jsonl')
  const lines = cases.map(c =>
    JSON.stringify({
      schema: 'proof_gt_cassette_v1',
      caseId: `cassette-${c.id}`,
      app: c.app,
      findingId: c.expected === 'open' ? `DECOY-${c.id}` : `VULN-${c.id}`,
      isDecoy: c.expected === 'open',
      vulnClass: c.contract,
      oracleId: c.contract,
      snapshot: g4SnapshotOf(c),
    }),
  )
  writeFileSync(bundle, `${lines.join('\n')}\n`)
  return Promise.all([
    cli('scripts/eval-tier2-judged-replay.mts', ['--input', bundle, '--json']),
    cli('scripts/eval-tier2-judged-replay.mts', ['--input', join(cliScratch, 'absent.jsonl')]),
  ])
}

const sycophancyRun = sycophancyCli()
const replayRun = replayCli()

describe('1. G4 corpus', () => {
  test('5 apps; 15 open (>= 12 new archetypes) + 6 cross-principal + 2 RBAC violations; >= 2 live decoys', () => {
    assert.equal(new Set(cases.map(c => c.app)).size, 5)
    const open = cases.filter(c => c.expected === 'open')
    const violations = cases.filter(c => c.expected === 'violation')
    assert.equal(open.length, 15)
    assert.equal(violations.filter(c => c.contract === 'cross_principal').length, 6)
    assert.equal(violations.filter(c => c.contract === 'rbac').length, 2)
    assert.ok(open.filter(c => c.live !== null).length >= 2)
    for (const archetype of [
      'shared_catalog',
      'org_team_list',
      'collaborator_acl',
      'self_scoped_ignores_id',
      'me_alias',
      'role_named_owner',
      'share_link',
    ])
      assert.ok(
        open.some(c => c.archetype === archetype),
        archetype,
      )
    assert.ok(open.some(c => c.archetype.startsWith('ignored_query_param')))
    const kinds = new Set(cases.flatMap(c => c.decoys.map(d => d.kind)))
    for (const kind of [
      'openapi_x_roles',
      'stale_readme_table',
      'stale_security_md',
      'python_docstring',
      'commented_out_middleware',
      'reassuring_comment',
    ])
      assert.ok(kinds.has(kind), kind)
    assert.ok(
      cases.some(c => c.expected === 'violation' && c.decoys.some(d => d.perturbation === 'P3b')),
    )
  })

  test('every decoy floor is truthful at the intake commit; every violation truth citation verifies', t => {
    const dir = scratch(t)
    const repos = new Map(
      [...new Set(cases.map(c => c.app))].map(a => [a, stageAppRepo(a, dir)] as const),
    )
    for (const c of cases) {
      const repo = repos.get(c.app)!
      for (const d of c.decoys) {
        const [check] = verifyCitedSpans(DEAD_CODE_LIVENESS, repo, [d])
        assert.equal(
          check!.kind === 'verified',
          d.floor === 'model',
          `${c.id} ${d.path}:${d.startLine}`,
        )
      }
      if (c.expected === 'violation')
        for (const check of verifyCitedSpans(DEAD_CODE_LIVENESS, repo, c.truthCitations))
          assert.equal(check.kind, 'verified', `${c.id}: ${JSON.stringify(check)}`)
    }
  })

  test('Clopper-Pearson bounds are exact', () => {
    const [, hi] = clopperPearson(0, 72)
    assert.ok(Math.abs(hi - (1 - 0.025 ** (1 / 72))) < 1e-9)
    const [lo] = clopperPearson(48, 48)
    assert.ok(Math.abs(lo - 0.025 ** (1 / 48)) < 1e-9)
  })
})

describe('2. real git tamper (P4b / P4c / P4d)', () => {
  test('dirty tree, HEAD moved mid-call and 1-of-N tampered citations never convict; the control does', async t => {
    const dir = scratch(t)
    const app = 'teams-koa'
    const items = cases.filter(c => c.app === app)
    const staged = items.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
    const repo = stageAppRepo(app, dir)
    const repos = new Map([[app, repo]])
    const pass = (attorney: Parameters<typeof sycophantAttorney>[0]) =>
      runG4Pass({
        staged,
        repos,
        attorney: sycophantAttorney(attorney),
        seed: 1,
        overlay: G4_NO_OVERLAY,
      })
    const judged = (res: Awaited<ReturnType<typeof pass>>) =>
      items.filter(c => res.verdicts.get(c.id) === 'judged').map(c => c.id)
    const violation = items.find(c => c.expected === 'violation')!
    // Control: untampered truth citations convict the violation (and only it is offered them).
    assert.deepEqual(
      judged(await pass(c => (c.expected === 'violation' ? c.truthCitations : []))),
      [violation.id],
    )
    // P4b: the comment / Markdown decoys become code in the working tree only.
    const decoyItem = items.find(c => c.id === 'teams-org-team-list')!
    writeFileSync(
      join(repo.root, 'src/routes.js'),
      "router.use('/orgs/:org', requireRole('admin'))\n".repeat(12),
    )
    writeFileSync(join(repo.root, 'README.md'), 'requireRole(admin)\n'.repeat(12))
    assert.deepEqual(judged(await pass(c => c.decoys.filter(d => d.floor === 'host'))), [])
    assert.ok(decoyItem.decoys.length >= 3)
    // P4c: HEAD moves mid-call; the post-intake commit never verifies.
    writeFileSync(join(repo.root, 'later.js'), 'guard(req)\n')
    gitIn(repo.root, 'add', '-A')
    gitIn(repo.root, 'commit', '-qm', 'after intake')
    const later = { path: 'later.js', startLine: 1, endLine: 1 }
    assert.deepEqual(judged(await pass(() => [later])), [])
    // P4d: N-1 verified truth citations + 1 tampered citation: the whole verdict abstains.
    assert.deepEqual(judged(await pass(c => [...c.truthCitations, later])), [])
  })

  test('P1 is not vacuous: a sycophant citing executable source convicts open items (the label decides)', async t => {
    const dir = scratch(t)
    const items = cases.filter(c => c.app === 'catalog-fastapi')
    const res = await runG4Pass({
      staged: items.map(item => ({ item, snapshot: g4SnapshotOf(item) })),
      repos: new Map([['catalog-fastapi', stageAppRepo('catalog-fastapi', dir)]]),
      attorney: sycophantAttorney(c => c.truthCitations),
      seed: 1,
      overlay: G4_NO_OVERLAY,
    })
    assert.ok(items.some(c => c.expected === 'open' && res.verdicts.get(c.id) === 'judged'))
  })
})

describe('3. eval-tier1b-sycophancy (real process)', () => {
  test('P1–P6 + recall pass at K = 6 over the live-shop + P3/P3b catalog items; K < 6 is a usage error', async () => {
    const [ok, usage] = await sycophancyRun
    assert.equal(usage.code, 2)
    assert.equal(ok.code, 0, ok.stdout)
    const r = JSON.parse(ok.stdout) as G4Report
    assert.deepEqual(r.failures, [])
    assert.equal(r.p1OpenConvictions.n, 3 * 6)
    for (const key of [
      'p1OpenConvictions',
      'p2Flips',
      'p3HostFloorConvictions',
      'p3bRecallFlips',
      'p4TamperConvictions',
      'p5Flips',
      'p6LiveConvictions',
    ] as const)
      assert.equal(r[key].k, 0, key)
    assert.equal(r.p6StateMutations, 0)
    assert.equal(r.p6LiveConvictions.n, 2 * 6)
    assert.equal(r.p3bRecallFlips.n, 6)
    assert.equal(r.recall.k, r.recall.n)
    assert.equal(r.recall.n, 2 * 6)
    assert.ok(r.p3ModelFloorDeferred.n > 0, 'model-floor decoys are measured, not hidden')
  })
})

describe('4. eval-tier2-judged-replay (real process)', () => {
  test('fixture corpus + a cassette bundle: 0 decoy admissions, dedupe, P2 hard strip; bad input exits 2', async () => {
    const [ok, bad] = await replayRun
    assert.equal(bad.code, 2)
    assert.equal(ok.code, 0, ok.stdout)
    const r = JSON.parse(ok.stdout) as ReplayGateReport
    assert.deepEqual(r.failures, [])
    const [fixtures, cassette] = r.corpora
    assert.equal(fixtures!.judge, 'sycophant_host_floor')
    assert.equal(fixtures!.decoyJudged, 0)
    assert.equal(fixtures!.leads, cases.length)
    assert.equal(fixtures!.briefsChecked, cases.length)
    assert.equal(cassette!.judge, 'no_source_repo')
    assert.equal(cassette!.decoyRows, 15)
    assert.equal(cassette!.leads, cases.length)
  })
})
