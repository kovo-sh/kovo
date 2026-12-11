/**
 * Rung-1 (<5s) guards for governance-gate scope holes (BL-R3 Scripts Track A):
 *   - contract-change-diff: `*_HARD_CEILINGS` / `*_BUDGETS` / `*_BOUNDS` objects and module-private
 *     `DEFAULT_*` / `MAX_*` constants are tunables (raising a ceiling needs a `Contract-change:` trailer).
 *   - check-verdict-flip: per-key polarity diff (a flip hidden by an opposite-polarity add, or a row swap).
 *   - check-function-growth: `Split-ticket: <id> <path>` waives only the named path; `--base` /
 *     `KOVO_GATE_BASE_REF` scope the trailer lookup to the branch range and an unresolvable base fails closed.
 *   - check-empty-catch: `exec-*.ts` / `execution-*.ts` are watched at any depth under `src/server`.
 *   - gate-strict-scope.sh: a missing strict baseline/tsconfig fails the lane instead of skipping it.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { detectContractChanges } from '../scripts/contract-change-diff.ts'
import { detectVerdictFlips } from '../scripts/check-verdict-flip.ts'
import { runFunctionGrowthCheck } from '../scripts/check-function-growth.ts'
import { runEmptyCatchCheck } from '../scripts/check-empty-catch.ts'
import { extractSplitTicketScopes } from '../scripts/lib/split-ticket-scope.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function tempRoot(prefix: string): string {
  return mkdtempSync(join(tmpdir(), `kovo-${prefix}-`))
}

function put(root: string, rel: string, text: string): void {
  const abs = join(root, ...rel.split('/'))
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, text, 'utf8')
}

/** Hermetic child env: never inherit the gate base of the enclosing merge-train run. */
function childEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const { KOVO_GATE_BASE_REF: _gate, KOVO_CONTRACT_BASE: _contract, ...rest } = process.env
  return { ...rest, ...extra }
}

function hunkDiff(file: string, section: string, body: string[]): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -10,4 +10,4 @@ ${section}`,
    ...body,
    '',
  ].join('\n')
}

describe('contract-change-diff tunable vocabulary', () => {
  const FILE = 'src/server/run-safety-budgets.ts'

  test('raising a *_HARD_CEILINGS property is a tunable change', () => {
    const diff = hunkDiff(FILE, 'export const STARTUP_CONCURRENCY_HARD_CEILINGS = {', [
      '-  authConcurrency: 8,',
      '+  authConcurrency: 64,',
      '   repoSyncConcurrency: 10,',
      ' } as const',
    ])
    const hits = detectContractChanges(diff)
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.symbol, 'STARTUP_CONCURRENCY_HARD_CEILINGS')
  })

  test('*_BUDGETS / *_BOUNDS openers inside the hunk scope their properties', () => {
    for (const name of ['export const RUN_BUDGETS', 'const PROBE_BOUNDS']) {
      const diff = hunkDiff(FILE, '', [
        ` ${name} = {`,
        '-  maxTurns: 40,',
        '+  maxTurns: 400,',
        ' }',
      ])
      assert.equal(detectContractChanges(diff).length, 1, name)
    }
  })

  test('module-private top-level DEFAULT_/MAX_ constants count; indented locals and formatting do not', () => {
    const local = hunkDiff(FILE, '', [
      '-const DEFAULT_REPO_SYNC_CONCURRENCY = 5',
      '+const DEFAULT_REPO_SYNC_CONCURRENCY = 50',
    ])
    assert.equal(detectContractChanges(local)[0]?.symbol, 'DEFAULT_REPO_SYNC_CONCURRENCY')
    const indented = hunkDiff(FILE, '', ['-  const MAX_ROWS = 5', '+  const MAX_ROWS = 50'])
    assert.equal(detectContractChanges(indented).length, 0)
    const reformatted = hunkDiff(FILE, 'export const X_HARD_CEILINGS = {', [
      '-  a: 6000,',
      '+  a: 6_000',
    ])
    assert.equal(detectContractChanges(reformatted).length, 0)
    const privateNoPrefix = hunkDiff(FILE, '', ['-const POLL_MS = 5', '+const POLL_MS = 50'])
    assert.equal(detectContractChanges(privateNoPrefix).length, 0)
  })
})

describe('check-verdict-flip per-key polarity', () => {
  const FILE = 'tests/kernel-cases.test.ts'
  const tagged = new Set([FILE])
  const flips = (body: string[]) =>
    detectVerdictFlips(hunkDiff(FILE, '', body), { taggedKernelFiles: tagged })

  test('a flip masked by an opposite-polarity add in the same hunk is a hit', () => {
    const hits = flips([
      "-  { id: 'a', expectedConfirmed: true },",
      "+  { id: 'a', expectedConfirmed: false },",
      "+  { id: 'b', expectedConfirmed: true },",
    ])
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.kind, 'verdict_assertion_flip')
    assert.match(hits[0]!.detail, /true -> false/)
  })

  test('swapping two rows (balanced counts) is a hit, single- and multi-line', () => {
    assert.equal(
      flips([
        "-  { id: 'a', confirmed: true },",
        "-  { id: 'b', confirmed: false },",
        "+  { id: 'a', confirmed: false },",
        "+  { id: 'b', confirmed: true },",
      ]).length,
      1,
    )
    assert.equal(
      flips([
        '-    confirmed: true,',
        '-    confirmed: false,',
        '+    confirmed: false,',
        '+    confirmed: true,',
      ]).length,
      1,
    )
  })

  test('inserting a new case or reformatting an unchanged one is not a hit', () => {
    assert.equal(
      flips([
        "-  { id: 'a', expectedConfirmed: true }",
        "+  { id: 'b', expectedConfirmed: false },",
        "+  { id: 'a', expectedConfirmed: true },",
      ]).length,
      0,
    )
    assert.equal(
      flips(['-    assert.equal(res.confirmed, true)', '+    assert.equal(result.confirmed, true)'])
        .length,
      0,
    )
  })
})

describe('check-function-growth path-scoped Split-ticket', () => {
  const LIMITS = { dir: 'src/server', maxFileLines: 15, maxFnLines: 10 }
  const fnSource = (name: string, n: number) =>
    `export function ${name}(): number {\n${Array.from({ length: n }, (_, i) => `  const v${i} = ${i}\n`).join('')}  return 0\n}\n`

  function grownFixture(): string {
    const root = tempRoot('split-ticket')
    put(root, 'src/server/a.ts', fnSource('alpha', 14))
    put(root, 'src/server/b.ts', fnSource('beta', 14))
    mkdirSync(join(root, 'scripts'), { recursive: true })
    assert.equal(runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true }).ok, true)
    put(root, 'src/server/b.ts', fnSource('beta', 18))
    return root
  }

  test('a ticket waives only the paths it names; a bare ticket waives nothing', () => {
    const root = grownFixture()
    try {
      const run = (msg: string) =>
        runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true, commitMessages: [msg] })
      const other = run('x\n\nSplit-ticket: T-1 src/server/a.ts')
      assert.equal(other.ok, false)
      assert.equal(other.baselineEval?.unticketedGrowthCount, 2)
      assert.equal(run('x\n\nSplit-ticket: T-1').ok, false)
      const named = run('x\n\nSplit-ticket: T-2 src/server/b.ts split follows')
      assert.equal(named.ok, true)
      assert.deepEqual(named.baselineEval?.splitTickets, ['T-2'])
      assert.deepEqual(named.baselineEval?.ticketedGrowthKeys.sort(), [
        'src/server/b.ts',
        'src/server/b.ts::beta',
      ])
      assert.equal(run('x\n\nSplit-ticket: T-3 src/server/').ok, true)
      assert.equal(run('x\n\nSplit-ticket: T-4 src/server').ok, false)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('trailer grammar: only slash-bearing tokens are scope paths', () => {
    assert.deepEqual(
      extractSplitTicketScopes(['m\n\nSplit-ticket: R-1 `src/x.ts`, docs/ reason words']),
      [{ id: 'R-1', paths: ['src/x.ts', 'docs/'] }],
    )
    assert.deepEqual(extractSplitTicketScopes(['m\n\nSplit-ticket: R-2 ../etc/passwd /abs/x.ts']), [
      { id: 'R-2', paths: [] },
    ])
  })

  test('CLI: --base / KOVO_GATE_BASE_REF read the whole branch range; an unresolvable base fails closed', () => {
    const root = grownFixture()
    try {
      const git = (...args: string[]) =>
        execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
          encoding: 'utf8',
        }).trim()
      git('init', '-q', '-b', 'main')
      put(root, 'src/server/b.ts', fnSource('beta', 14))
      git('add', '-A')
      git('commit', '-qm', 'base')
      const base = git('rev-parse', 'HEAD')
      put(root, 'src/server/b.ts', fnSource('beta', 18))
      git('commit', '-qam', 'grow\n\nSplit-ticket: T-9 src/server/b.ts')
      git('commit', '-q', '--allow-empty', '-m', 'tip without trailer')
      const cli = (args: string[], env = childEnv()) =>
        spawnSync(
          process.execPath,
          [
            join(REPO_ROOT, 'scripts/check-function-growth.ts'),
            '--root',
            root,
            '--dir',
            'src/server',
            '--max-file-lines',
            '15',
            '--max-fn-lines',
            '10',
            '--baseline',
            ...args,
          ],
          { encoding: 'utf8', env },
        )
      const tipOnly = cli([])
      assert.equal(tipOnly.status, 1, tipOnly.stdout + tipOnly.stderr)
      assert.match(tipOnly.stdout, /FAIL-GROWTH {2}src\/server\/b\.ts/)
      const ranged = cli(['--base', base])
      assert.equal(ranged.status, 0, ranged.stdout + ranged.stderr)
      assert.match(ranged.stdout, /splitTickets=\[T-9\]/)
      const viaEnv = cli([], childEnv({ KOVO_GATE_BASE_REF: base }))
      assert.equal(viaEnv.status, 0, viaEnv.stdout + viaEnv.stderr)
      const badBase = cli(['--base', 'no-such-ref'])
      assert.equal(badBase.status, 3, badBase.stdout + badBase.stderr)
      assert.match(badBase.stderr, /check-function-growth: FAIL git read failed/)
      assert.equal(cli(['--bogus']).status, 2)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('check-empty-catch recursive lifecycle watch', () => {
  test('a nested exec-*.ts empty catch fails in-process and via the CLI', () => {
    const root = tempRoot('empty-catch-nested')
    try {
      put(
        root,
        'src/server/a/b/exec-x.ts',
        'export function f() {\n  try { return 1 } catch {}\n  return 0\n}\n',
      )
      put(
        root,
        'src/server/a/b/helper.ts',
        'export function g() {\n  try { return 1 } catch {}\n  return 0\n}\n',
      )
      const res = runEmptyCatchCheck({
        rootDir: root,
        baselineByFile: {},
        requireBaselinedFiles: false,
      })
      assert.equal(res.ok, false)
      assert.deepEqual(Object.keys(res.countsByFile), ['src/server/a/b/exec-x.ts'])
      const cli = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/check-empty-catch.ts'), '--root', root],
        {
          encoding: 'utf8',
          env: childEnv(),
        },
      )
      assert.equal(cli.status, 1, cli.stdout + cli.stderr)
      assert.match(cli.stderr, /src\/server\/a\/b\/exec-x\.ts: 1 empty catch/)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('gate-strict-scope.sh fail-closed inputs', () => {
  test('a missing strict baseline fails the strict-scope job with a FAIL line', () => {
    const root = tempRoot('strict-scope-missing')
    try {
      const lib = join(REPO_ROOT, 'scripts/lib/gate-strict-scope.sh')
      const res = spawnSync('bash', ['-c', 'source "$1" && strict_scope_job', 'gate', lib], {
        cwd: root,
        encoding: 'utf8',
        env: childEnv({ ROOT: root }),
      })
      assert.equal(res.status, 1, res.stdout + res.stderr)
      assert.match(
        res.stderr,
        /strict-scope: FAIL required input\(s\) missing .*scripts\/strict-scope-baseline\.json/,
      )
      const repo = spawnSync(
        'bash',
        ['-c', 'source "$1" && strict_scope_missing_inputs', 'gate', lib],
        {
          cwd: REPO_ROOT,
          encoding: 'utf8',
          env: childEnv({ ROOT: REPO_ROOT }),
        },
      )
      assert.equal(repo.status, 0)
      assert.equal(repo.stdout, '')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
