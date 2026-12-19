/**
 * THROUGHPUT-5X-B-PRE-ENQUEUE-CONTRACT-AUTOFIX: a branch editing a mapped script (worker-gate.sh / scripts/check-*,
 * the kernel-manifest generator / file SCC / layer map, the path-move ledger / aliases) runs its fast contract suites
 * in the default static-only pre-enqueue check, and a failure carries the structured `failedContractSuites` + compact
 * fix-up diagnostics into the PRE_ENQUEUE_FAIL line and the repair-brief failure body.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { PASSING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const ratchets = await load('scripts/lib/pre-enqueue-static-ratchets.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const CLUSTER = 'tests/cluster-static-runner-and-signal-ledger.test.ts'
const FLASH = 'tests/check-no-flash-orchestrator.test.ts'
const LAYERING = 'tests/layering-and-static-analysis-architecture.test.ts'
const W4D = 'tests/arch-w4d-closeout.test.ts'
const SHIM = 'tests/conserved-mass-live-shim-split.test.ts'
const SJSON = 'tests/scripts-json-selector-coverage.test.ts'
const CHECK = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')

const scratch = mkdtempSync(join(tmpdir(), 'kovo-contract-map-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
/** A root carrying every mapped suite (or only `present`). */
function rootWith(present = [CLUSTER, FLASH, LAYERING, W4D, SHIM, SJSON]): string {
  const root = mkdtempSync(join(scratch, 'root-'))
  for (const t of present) {
    mkdirSync(dirname(join(root, t)), { recursive: true })
    writeFileSync(join(root, t), PASSING_TEST)
  }
  return root
}

describe('script -> contract suite mapping', () => {
  const root = rootWith()
  const suites = (changed: string[]) => ratchets.scriptContractSuites(root, changed).tests
  const cases: Array<[string, string[]]> = [
    ['scripts/worker-gate.sh', [CLUSTER]],
    ['scripts/check-unwired.ts', [CLUSTER]],
    ['scripts/check-bl-heuristic-ratchet.mts', [CLUSTER]],
    ['scripts/check-no-flash-orchestrator.mts', [FLASH, CLUSTER]],
    [FLASH, [FLASH]],
    ['scripts/check-legacy.mjs', [CLUSTER]],
    ['scripts/gen-kernel-manifest.ts', [LAYERING]],
    ['scripts/lib/file-scc.ts', [LAYERING]],
    ['scripts/layer-map.json', [LAYERING, SJSON]],
    ['scripts/path-moves.json', [W4D, SHIM, SJSON]],
    ['scripts/size-baseline.json', [SJSON]],
    ['scripts/path-moves.d/w4d-moves.json', [W4D, SHIM]],
    ['scripts/lib/path-aliases.ts', [W4D, SHIM]],
    // Not mapped: nested check-* helpers, non-TS check scripts, unrelated scripts / sources.
    ['scripts/lib/check-helpers.ts', []],
    ['scripts/check-shape.sh', []],
    ['scripts/worker-gate-helper.sh', []],
    ['src/server/kernel/a.ts', []],
  ]
  for (const [path, want] of cases)
    test(`${path} -> ${want.join(', ') || '(none)'}`, () => assert.deepEqual(suites([path]), want))

  test('a multi-trigger branch unions the suites (sorted, deduplicated) and names its triggers', () => {
    const changed = [
      'scripts/check-a.ts',
      'scripts/worker-gate.sh',
      'scripts/layer-map.json',
      'README.md',
    ]
    assert.deepEqual(ratchets.scriptContractSuites(root, changed), {
      tests: [CLUSTER, LAYERING, SJSON].sort(),
      triggers: ['scripts/check-a.ts', 'scripts/layer-map.json', 'scripts/worker-gate.sh'],
    })
  })

  test('a mapped suite absent from the tree is not selected', () => {
    const partial = rootWith([W4D])
    assert.deepEqual(ratchets.scriptContractSuites(partial, ['scripts/path-moves.json']).tests, [
      W4D,
    ])
  })

  test('every mapped suite exists in this checkout', () => {
    const all = ratchets.SCRIPT_CONTRACT_SUITES.flatMap((r: Rec) => r.suites)
    assert.deepEqual([...new Set(all)].sort(), [CLUSTER, FLASH, LAYERING, W4D, SHIM, SJSON].sort())
    assert.deepEqual(
      ratchets.scriptContractSuites(REPO_ROOT, [
        'scripts/path-moves.json',
        'scripts/worker-gate.sh',
        'scripts/layer-map.json',
      ]).tests,
      [W4D, CLUSTER, SHIM, LAYERING, SJSON].sort(),
    )
  })
})

describe('structured contract failure extraction', () => {
  const fail = (failedFiles: string[], reason = 'fast-test') => ({
    reason,
    failedFiles,
    firstError: '  - [unlisted]   registry row drifted  ',
  })

  test('a fast-test failure naming contract suites -> failedContractSuites + compact diagnostics', () => {
    const got = ratchets.preEnqueueContractFailure(fail([SHIM, 'tests/other.test.ts', CLUSTER]))
    assert.deepEqual(got.failedContractSuites, [CLUSTER, SHIM])
    assert.match(
      got.diagnostics[0],
      /^contract suite tests\/cluster-static-runner.* \(script contract: worker-gate\.sh/,
    )
    assert.match(
      got.diagnostics[1],
      /^contract suite tests\/conserved-mass.* \(script contract: path-move ledger/,
    )
    assert.equal(got.diagnostics[2], 'first failing case: - [unlisted] registry row drifted')
    assert.match(got.diagnostics[3], new RegExp(`node --test ${CLUSTER} ${SHIM}`))
  })

  test('no contract suite failed, or not a fast-test failure -> null', () => {
    assert.equal(ratchets.preEnqueueContractFailure(fail(['tests/other.test.ts'])), null)
    assert.equal(ratchets.preEnqueueContractFailure(fail([CLUSTER], 'tsc')), null)
    assert.equal(ratchets.preEnqueueContractFailure(fail([])), null)
  })

  test('the PRE_ENQUEUE_FAIL line and failure body carry the structured fields (diagnostics last)', () => {
    const r = {
      ok: false,
      ...fail([LAYERING]),
      detail: `  FAIL ${LAYERING} (1 failed)\n  - [unlisted] registry row drifted`,
      elapsedMs: 5,
      selected: 1,
      deferredBuild: 0,
      selection: 'contract-suite: 1 suite(s) for scripts/layer-map.json',
    }
    const text: string = pre.formatPreEnqueueFailure('s', r)
    const lines = text.split('\n')
    assert.match(
      lines[0]!,
      new RegExp(`failed=${LAYERING} failed_contract_suites=${LAYERING} first_error=`),
    )
    assert.equal(
      lines[1],
      'worker-gate: FAILED_PHASES=fast behavioral suites (pre-enqueue impacted tests)',
    )
    const tagged = lines.filter(l => l.startsWith('PRE_ENQUEUE_CONTRACT_FAIL '))
    assert.equal(tagged.length, 3)
    assert.deepEqual(lines.slice(-3), tagged)
    // A non-contract fast-test failure keeps the plain shape.
    const plain: string = pre.formatPreEnqueueFailure('s', {
      ...r,
      failedFiles: ['tests/x.test.ts'],
    })
    assert.ok(!/contract/.test(plain), plain)
  })
})

test('the pre-enqueue docs shortcut requires the Flash guard to pass', t => {
  const repo = preEnqueueRepo()
  t.after(() => repo.dispose())
  const doc = '.agents/skills/example/SKILL.md'
  mkdirSync(dirname(join(repo.repo, doc)), { recursive: true })
  const plan = (content: string) => {
    writeFileSync(join(repo.repo, doc), content)
    const p = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
      cwd: repo.repo,
      env: { ...process.env, KOVO_GATE_BASE_REF: 'main', KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1' },
      encoding: 'utf8',
    })
    assert.equal(p.status, 0, p.stderr)
    return { ...JSON.parse(p.stdout), stderr: p.stderr }
  }
  assert.equal(plan('# Council\n\nModel: inherit\n').mode, 'docs-only')
  const red = plan('# Council\n\nModel: "flash"\n')
  assert.equal(red.mode, 'full')
  assert.equal(red.reason, 'Flash orchestration model ban failed')
  assert.ok(red.stderr.includes(`${doc}:3:`), red.stderr)
})

describe('pre-enqueue check runs the contract suites (real git + runner + tree-mode process)', () => {
  const repo = preEnqueueRepo()
  after(() => repo.dispose())
  const { NODE_TEST_CONTEXT: _p, KOVO_PRE_ENQUEUE_RUN_TESTS: _o, ...BASE } = process.env
  const ENV = {
    ...BASE,
    KOVO_NO_FLAKE_RETRY: '1',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
    KOVO_PRE_ENQUEUE_RUN_TESTS: '0', // pins the static-only opt-out (the impacted suites run by default)
  }
  // `scripts/` becomes a real directory of per-entry links so a branch can add its own `scripts/check-*.mts`.
  repo.git('rm', '-q', '--cached', 'scripts')
  rmSync(join(repo.repo, 'scripts'))
  mkdirSync(join(repo.repo, 'scripts'))
  // Committed links are blobs of their target path, so the manifest the trailer guards `git show` is a real copy.
  const MANIFEST = 'kernel-manifest.json'
  for (const e of readdirSync(join(REPO_ROOT, 'scripts')).filter(e => e !== MANIFEST))
    symlinkSync(join(REPO_ROOT, 'scripts', e), join(repo.repo, 'scripts', e))
  copyFileSync(join(REPO_ROOT, 'scripts', MANIFEST), join(repo.repo, 'scripts', MANIFEST))
  const RED = 'scripts/check-contract-red.mts'
  const suite =
    "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { existsSync } from 'node:fs'\n" +
    `test('contract', () => assert.ok(!existsSync(new URL('../${RED}', import.meta.url)), 'registry row drifted'))\n`
  repo.commit({ [CLUSTER]: suite }, 'contract suite')
  const branch = (name: string, file: string) => {
    repo.git('checkout', '-q', '-b', name, 'main')
    const tip = repo.commit({ [file]: 'export {}\n' })
    repo.git('checkout', '-q', 'main')
    return tip
  }
  const green = branch('agents/contract-green', 'scripts/check-contract-ok.mts')
  const red = branch('agents/contract-red', RED)

  test('a passing contract suite runs by default and attests under a contract-suite: selection', () => {
    const r = pre.runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: 'agents/contract-green', sha: green, skip: false },
      { env: ENV },
    )
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.deepEqual(r.ran, [CLUSTER])
    assert.equal(r.selection, 'contract-suite: 1 suite(s) for scripts/check-contract-ok.mts')
  })

  test('a failing contract suite bounces with structured failedContractSuites', () => {
    const r = pre.runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: 'agents/contract-red', sha: red, skip: false },
      { env: ENV },
    )
    assert.deepEqual([r.ok, r.reason], [false, 'fast-test'], JSON.stringify(r))
    assert.deepEqual(ratchets.preEnqueueContractFailure(r).failedContractSuites, [CLUSTER])
    // The merge-failed row's summary (the AUTO_REPAIR brief input) keeps the fix-up diagnostics.
    const summary = results.extractMergeErrorSummary(pre.formatPreEnqueueFailure('contract-red', r))
    assert.match(summary, /PRE_ENQUEUE_CONTRACT_FAIL contract suite tests\/cluster-static-runner/)
    assert.match(summary, /PRE_ENQUEUE_CONTRACT_FAIL first failing case: .*registry row drifted/)
  })

  test('tree mode (real process): the remote verdict line round-trips into the same structured failure', () => {
    const main = repo.git('rev-parse', 'main')
    repo.git('checkout', '-q', red)
    try {
      const p = spawnSync(process.execPath, [CHECK, 'tree', '--main', main, '--tip', red], {
        cwd: repo.repo,
        env: ENV,
        encoding: 'utf8',
        timeout: 60_000,
      })
      assert.equal(p.status, 1, p.stdout + p.stderr)
      const line = p.stdout.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))!
      const v = pre.parseTreeResult(line.slice('PRE_ENQUEUE_RESULT '.length))
      assert.match(
        v.selection,
        /^contract-suite: 1 suite\(s\) for scripts\/check-contract-red\.mts/,
      )
      assert.deepEqual(ratchets.preEnqueueContractFailure(v).failedContractSuites, [CLUSTER])
    } finally {
      repo.git('checkout', '-q', 'main')
    }
  })
})
