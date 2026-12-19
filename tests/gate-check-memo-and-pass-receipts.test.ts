// Wave 2D part 2 (C11 + C12) finishing hooks:
//   1. worker-gate.sh shard 1 x the content-addressed check memo: the real `scripts/lib/gate-check-memo.mts` CLI and
//      the sourced `scripts/lib/gate-check-memo.sh` (spawned end to end) reuse ONLY an exact (tree, base, toolchain)
//      PASS. A stale toolchain, another base, a kernel / lockfile diff, a never-memoized check, a `--base` check, or a
//      tsc without its gate budget PASS all fail closed and run the check.
//   2. a merge-gate PASS writes a valid `suites` receipt (exact-tree reusable); a FAIL / unknown suite list writes none.
//   3. one (base, tip) tip plan: preflight attestation + sharding share one checkout and one plan each; another base
//      or tip plans afresh; the last release removes the checkout.
// The memo lives in a per-test directory (`KOVO_GATE_MEMO_DIR`) and receipts in a per-test KOVO_STATE_DIR.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  lookupTreeAttestations,
  openGateMemo,
  treeAttestationPath,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { recordMergeGatePassReceipt } from '../scripts/lib/merge-gate-pass-receipt.mts'
import { createTipPlans, type TipPlanSources } from '../scripts/lib/merge-tip-plan.mts'
import type { GateSelection, ShardedGateRequest } from '../scripts/lib/remote-sharded-gate.mts'
import type { ShardRequest } from '../scripts/lib/merge-batch-shard-request.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'gate-check-memo.mts')
const {
  NODE_TEST_CONTEXT: _p,
  KOVO_GATE_NO_MEMO: _n,
  KOVO_GATE_CACHE_BYPASS: _b,
  KOVO_GATE_BASE_REF: _r, // the helper's base: the fixture's own `main`, never this worker's base
  ...BASE_ENV
} = process.env

const root = mkdtempSync(join(tmpdir(), 'kovo-gate-memo-receipts-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const ENV = {
  ...BASE_ENV,
  KOVO_GATE_MEMO_DIR: join(root, 'memo'),
  KOVO_STATE_DIR: join(root, 'state'),
}

const git = (...args: string[]) =>
  execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
    encoding: 'utf8',
  }).trim()
const treeGit: TreeGit = (cwd, args) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { ok: r.status === 0, out: String(r.stdout).trim() }
}
function write(files: Record<string, string>): void {
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, p)), { recursive: true })
    writeFileSync(join(repo, p), body)
  }
}
function branch(name: string, files: Record<string, string>): string {
  git('checkout', '-q', '-b', name, 'main')
  write(files)
  git('add', '-A')
  git('commit', '-q', '-m', name)
  return git('rev-parse', 'HEAD')
}
const TS_MANIFEST = join(repo, 'node_modules', 'typescript', 'package.json')
const setTs = (version: string) => writeFileSync(TS_MANIFEST, JSON.stringify({ version }))

// Fixture repo: a kernel manifest, a stub gate; scripts/lib -> this checkout's helpers (untracked, excluded).
mkdirSync(repo, { recursive: true })
git('init', '-q', '-b', 'main')
write({
  'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: ['src/kernel.ts'] }),
  'scripts/worker-gate.sh': '#!/usr/bin/env bash\nexit 0\n',
  'src/kernel.ts': 'export const k = 1\n',
  'src/a.ts': 'export const a = 1\n',
})
git('add', '-A')
git('commit', '-q', '-m', 'main')
writeFileSync(join(repo, '.git', 'info', 'exclude'), '/node_modules\n/scripts/lib\n')
mkdirSync(dirname(TS_MANIFEST), { recursive: true })
setTs('5.0.0')
symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(repo, 'scripts', 'lib'))
const FEAT = branch('feat', { 'src/a.ts': 'export const a = 2\n' })
const KERN = branch('kern', { 'src/kernel.ts': 'export const k = 2\n' })
const LOCK = branch('lock', { 'package-lock.json': '{}\n' })

/** pre-enqueue-static-ratchets.mts `memoKind` (its source formula is pinned below). */
const staticKind = (script: string, args: string[] = []) =>
  `static:${script
    .split('/')
    .pop()!
    .replace(/\.[cm]?[jt]s$/, '')}:${createHash('sha256')
    .update(JSON.stringify([script, ...args]))
    .digest('hex')
    .slice(0, 12)}`
const row = (id: string, label: string, ...argv: string[]) => [id, label, ...argv].join('\t')
const STATIC_A = row('static', 'check a', 'node', 'scripts/check-a.mjs')
const PROD_DEPS = row('static', 'prod deps', 'node', 'scripts/check-prod-deps.ts')
const BASE_CHECK = row('static', 'range check', 'node', 'scripts/check-range.mjs', '--base', 'main')
const UNWIRED = row('unwired', 'unwired-export ratchet', 'node', 'scripts/check-unwired.ts')
function hits(rows: string[], base = 'main') {
  const r = spawnSync(process.execPath, [CLI, 'hits', '--base', base], {
    cwd: repo,
    env: ENV,
    input: rows.join('\n') + '\n',
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return { hits: r.stdout.split('\n').filter(Boolean), stderr: r.stderr }
}
/** What pre-enqueue records on a clean pass of `kinds` on the current checkout against main. */
function prePass(...kinds: string[]): void {
  const memo = openGateMemo(repo, 'main', ENV)
  assert.ok(memo, 'clean fixture checkout has a memo')
  for (const k of kinds) memo.pass(k)
}

describe('worker-gate shard 1 check memo (C12)', () => {
  it('exact (tree, base, toolchain) memo hit vs every fail-closed miss', () => {
    git('checkout', '-q', 'feat')
    assert.equal(git('rev-parse', 'HEAD'), FEAT)
    prePass('tsc', staticKind('scripts/check-a.mjs'), staticKind('scripts/check-prod-deps.ts'))
    prePass(staticKind('scripts/check-range.mjs', ['--base', 'main']))
    let r = hits(['tsc', UNWIRED, STATIC_A, PROD_DEPS, BASE_CHECK])
    assert.deepEqual(r.hits, [STATIC_A], 'only the exact pre-enqueue static PASS is reused')
    assert.match(
      r.stderr,
      /check=tsc reason=no_exact_pass:tsc\+tsc-budget:tsconfig\.json/,
      'no budget PASS',
    )
    assert.match(r.stderr, /reason=reads_outside_tree:check-prod-deps/)
    assert.match(r.stderr, /reason=reads_commit_range:check-range/)
    assert.match(r.stderr, /check=unwired:unwired-export ratchet reason=no_exact_pass/)

    // A gate typecheck PASS (tsc + budget) on this exact tree is reusable by the next gate of it.
    const pass = spawnSync(process.execPath, [CLI, 'pass-tsc', '--base', 'main'], {
      cwd: repo,
      env: ENV,
    })
    assert.equal(pass.status, 0, String(pass.stderr))
    assert.deepEqual(hits(['tsc', STATIC_A]).hits, ['tsc', STATIC_A])

    // Stale toolchain (another installed TypeScript) and another base: misses, never a reuse.
    setTs('5.0.1')
    assert.deepEqual(hits(['tsc', STATIC_A]).hits, [], 'stale toolchain fails closed')
    setTs('5.0.0')
    assert.deepEqual(hits(['tsc', STATIC_A], 'feat').hits, [], 'another base fails closed')
  })

  it('a kernel-file or lockfile diff refuses the memo even when an exact PASS exists', () => {
    for (const [name, reason] of [
      ['kern', /reason=kernel_file:src\/kernel\.ts/],
      ['lock', /reason=manifest_or_lockfile:package-lock\.json/],
    ] as const) {
      git('checkout', '-q', name)
      assert.equal(git('rev-parse', 'HEAD'), name === 'kern' ? KERN : LOCK)
      prePass('tsc', 'tsc-budget:tsconfig.json', staticKind('scripts/check-a.mjs'))
      const r = hits(['tsc', STATIC_A])
      assert.deepEqual(r.hits, [], name)
      assert.match(r.stderr, reason)
    }
  })

  it('gate-check-memo.sh (sourced like worker-gate.sh) skips exactly the hit checks; strict-scope untouched', () => {
    git('checkout', '-q', 'feat')
    const script = `
set -uo pipefail
GATE_RUNS_CHECKS=1 FORCE_FULL_SCOPE=0 RUN_TSC=1 RUN_UNWIRED=1 RUN_STRICT_SCOPE=1 SKIP_WHY=""
UNWIRED_LABEL="unwired-export ratchet"; UNWIRED_CMD=(node scripts/check-unwired.ts)
STATIC_LABELS=(); STATIC_SPECS=(); PHASES=()
static_check() { local label="$1"; shift; local IFS=$'\\t'; STATIC_LABELS+=("$label"); STATIC_SPECS+=("\${label}"$'\\t'"$*"); }
static_checks_declare() { static_check "check a" node scripts/check-a.mjs; static_check "check b" node scripts/check-b.mjs; }
phase_record() { PHASES+=("$1|$2"); }
source scripts/lib/gate-check-memo.sh
gate_memo_consult
echo "AFTER_CONSULT run_tsc=$RUN_TSC run_unwired=$RUN_UNWIRED strict=$RUN_STRICT_SCOPE static_now=\${#STATIC_SPECS[@]}"
static_checks_declare; gate_memo_drop_static
echo "LABELS=\${STATIC_LABELS[*]}"
echo "PHASES=\${PHASES[*]}"
echo "WHY=$SKIP_WHY"
`
    const r = spawnSync('bash', ['-c', script], { cwd: repo, env: ENV, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /AFTER_CONSULT run_tsc=0 run_unwired=1 strict=1 static_now=0/)
    assert.match(
      r.stdout,
      /^LABELS=check b$/m,
      'the memo-hit static check is dropped, the other still runs',
    )
    assert.match(r.stdout, /^PHASES=SKIPPED\|static: check a \(memo hit/m)
    assert.match(r.stdout, /^WHY=memo hit: exact \(tree, base, toolchain\)/m)
    // Fail closed: KOVO_GATE_NO_MEMO=1 / a forced full gate / shard k>1 never consult.
    const off = spawnSync('bash', ['-c', script], {
      cwd: repo,
      env: { ...ENV, KOVO_GATE_NO_MEMO: '1' },
      encoding: 'utf8',
    })
    assert.match(off.stdout, /AFTER_CONSULT run_tsc=1 run_unwired=1/)
    assert.match(off.stdout, /^LABELS=check a check b$/m)
  })

  it('the static memo kind matches the formula pre-enqueue records', () => {
    const src = readFileSync(join(REPO_ROOT, 'scripts/lib/pre-enqueue-static-ratchets.mts'), 'utf8')
    assert.match(src, /`static:\$\{specId\(s\)\}:\$\{createHash\('sha256'\)/)
    assert.match(
      src,
      /\.update\(JSON\.stringify\(\[s\.script, \.\.\.s\.args\]\)\)\s*\.digest\('hex'\)\s*\.slice\(0, 12\)/,
    )
  })
})

describe('merge-gate PASS suites receipt (C11)', () => {
  const pass = (
    outcome: { ok: boolean },
    suites: { lane: 'full' | 'scoped'; files: string[] } | null,
  ) =>
    recordMergeGatePassReceipt(
      {
        git: treeGit,
        repo,
        baseSha: git('rev-parse', 'main'),
        tipSha: FEAT,
        label: 'lbl',
        branches: ['feat'],
        outcome,
        suites,
      },
      ENV,
    )

  it('a FAIL or an unknown suite list writes nothing; a verified PASS writes an exact-tree reusable receipt', () => {
    const file = treeAttestationPath(ENV)
    const failed = pass({ ok: false }, { lane: 'full', files: ['tests/a.test.ts'] })
    assert.equal(failed.kind, 'skipped')
    assert.match(failed.line, /^GATE_PASS_RECEIPT_SKIPPED .* reason=not_a_pass$/)
    assert.equal(pass({ ok: true }, null).kind, 'skipped')
    assert.equal(existsSync(file), false, 'no receipt for a FAIL / unknown suites')

    const ok = pass({ ok: true }, { lane: 'scoped', files: ['tests/b.test.ts', 'tests/a.test.ts'] })
    assert.equal(ok.kind, 'recorded', ok.line)
    assert.match(ok.line, /^GATE_PASS_RECEIPT .* lane=scoped ran=2$/)
    const found = lookupTreeAttestations(
      { git: treeGit, repo, baseSha: git('rev-parse', 'main'), tipSha: FEAT },
      { env: ENV },
    )
    assert.equal(found.ok, true, JSON.stringify(found))
    const entry = found.ok ? found.entries[0]! : null
    assert.deepEqual(entry?.ran, ['tests/a.test.ts', 'tests/b.test.ts'])
    assert.equal(entry?.lane, 'scoped')
    assert.deepEqual(entry?.checks, ['tsc', 'static'])
    assert.equal(entry?.mergedSha, FEAT)
  })
})

describe('single (base, tip) tip plan (C11)', () => {
  const DEFAULT: ShardRequest = { kind: 'default' }
  const at = (baseSha: string, tipSha: string, shardRequest: ShardRequest = DEFAULT) =>
    ({
      repo: '/r',
      baseRef: 'main',
      baseSha,
      tipSha,
      label: 'l',
      shardRequest,
    }) as ShardedGateRequest
  const SELECTED: GateSelection = {
    kind: 'selected',
    lane: 'graph',
    reason: 'graph',
    files: ['tests/a.test.ts', 'tests/b.test.ts'],
    total: 9,
    buildConsumers: [],
  }
  function fake() {
    const n = { checkout: 0, dispose: 0, required: 0, selection: 0, ownPath: 0 }
    const sources: TipPlanSources = {
      executor: () => ({ kind: 'local' }),
      checkout: () => {
        n.checkout += 1
        return { ok: true, wt: `/wt${n.checkout}`, dispose: () => void (n.dispose += 1) }
      },
      poolPlans: () => Promise.reject(new Error('a local entry never plans on the pool')),
      required: async (_input, wt) => {
        n.required += 1
        if (!wt) n.ownPath += 1
        return { ok: true, lane: 'scoped', tests: ['tests/a.test.ts'], reason: 'plan' }
      },
      selection: async (_req, wt) => {
        n.selection += 1
        if (!wt) n.ownPath += 1
        return SELECTED
      },
    }
    return { n, plans: createTipPlans(sources) }
  }
  const input = (baseSha: string, tipSha: string) => ({ ...at(baseSha, tipSha), git: treeGit })

  it('preflight attestation + sharding + receipt share one checkout and one plan each per (base, tip)', async () => {
    const { n, plans } = fake()
    const hold = plans.open(at('b1', 't1'))
    await plans.required(input('b1', 't1'))
    await plans.required(input('b1', 't1'))
    await plans.selection(at('b1', 't1'))
    await plans.selection(
      at('b1', 't1', { kind: 'residual', files: ['tests/a.test.ts', 'tests/b.test.ts'] }),
    )
    assert.deepEqual({ ...n }, { checkout: 1, dispose: 0, required: 1, selection: 1, ownPath: 0 })
    assert.deepEqual(await plans.shardedSuites(at('b1', 't1'), DEFAULT), {
      lane: 'scoped',
      files: SELECTED.files,
    })
    assert.equal(
      await plans.shardedSuites(at('b1', 't1'), { kind: 'full' }),
      null,
      'a re-gate request is not this plan',
    )
    await hold.close()
    await hold.close()
    assert.equal(n.dispose, 1, 'the last release removes the checkout exactly once')
    assert.equal(
      await plans.shardedSuites(at('b1', 't1'), DEFAULT),
      null,
      'a released plan is gone',
    )
  })

  it('a base move or tip change plans afresh; a select_base / full re-gate plans on its own path', async () => {
    const { n, plans } = fake()
    const h1 = plans.open(at('b1', 't1'))
    await plans.selection(at('b1', 't1'))
    const h2 = plans.open(at('b2', 't1'))
    await plans.selection(at('b2', 't1'))
    const h3 = plans.open(at('b2', 't2'))
    await plans.selection(at('b2', 't2'))
    assert.equal(n.selection, 3, 'base and tip are both in the key')
    assert.equal(n.checkout, 3)
    await plans.selection(at('b2', 't2', { kind: 'select_base', selectBaseRef: 'b1' }))
    assert.equal(n.ownPath, 1, 'a non-default plan env never reads the shared plan')
    await Promise.all([h1.close(), h2.close(), h3.close()])
    assert.equal(n.dispose, 3)
  })
})
