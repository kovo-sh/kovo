/**
 * Remote tsc seeding has ONE authoritative path per worktree kind: remote GATE worktrees get the host seeds via
 * scripts/lib/remote-tsc-seed.mts (pool-scheduler runRemoteGate); remote JOB worktrees seed via
 * `wt-new.sh --seed-only` -> scripts/lib/tsc-seed.mts. The never-wired per-base-SHA job seed cache
 * (scripts/lib/remote-tsc-cache-seed.mts, pmr-38fa50435ba7) was a hollow second path and stays deleted.
 *
 * Plus the check-strict-scope consumer side: scripts/check-strict-scope.ts on a warm lane build info is
 * diagnostic-identical to a clean check, faster, and falls back cleanly on a corrupt / unusable one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { main, type StrictScopeReport } from '../scripts/check-strict-scope.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'check-strict-scope.ts')

// On disk (never the RAM-backed /tmp): a private dir under the checkout's .kovo/.
mkdirSync(join(REPO_ROOT, '.kovo'), { recursive: true })
const scratch = mkdtempSync(join(REPO_ROOT, '.kovo', 'remote-tsc-cache-seed-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('remote tsc seeding: one authoritative path, no hollow job seed cache', () => {
  test('the unwired per-SHA job seed cache module stays deleted', async () => {
    const retired = pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'remote-tsc-cache-seed.mts'))
    await assert.rejects(
      import(retired.href),
      (e: NodeJS.ErrnoException) => e.code === 'ERR_MODULE_NOT_FOUND',
    )
  })
})

/** A strict-lane fixture checkout with per-file errors (2 in a.ts, 1 in b.ts, 0 in c.ts) and a matching baseline. */
function writeStrictFixture(root: string): void {
  const put = (rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  put(
    'tsconfig.strict.json',
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'ESNext',
        moduleResolution: 'bundler',
        lib: ['ES2022'],
        types: [],
        strict: true,
        noUncheckedIndexedAccess: true,
        incremental: true,
        noEmit: true,
        tsBuildInfoFile: '.kovo/tsc-strict.tsbuildinfo',
      },
      include: ['src/**/*.ts'],
    }),
  )
  put('package.json', '{"type":"module"}\n')
  put('src/a.ts', "export const a: number = 'x'\nexport const a2: string = 1\n")
  put('src/b.ts', "import { c } from './c'\nexport const b: number = c[0]\n")
  put('src/c.ts', 'export const c: number[] = [1]\n')
  put(
    'base.json',
    JSON.stringify({
      version: 1,
      generator: 't',
      description: 't',
      files: { 'src/a.ts': 2, 'src/b.ts': 1 },
    }),
  )
}

function strictArgs(root: string, ...flags: string[]) {
  return ['--root', root, '--config', 'tsconfig.strict.json', '--json', ...flags]
}

async function strictScope(root: string, ...flags: string[]): Promise<StrictScopeReport> {
  return parseReport(await runCliInProcess(main, strictArgs(root, ...flags)))
}

function parseReport(r: {
  status: number | null
  stdout: string
  stderr: string
}): StrictScopeReport {
  assert.ok(r.status === 0 || r.status === 1, `exit ${r.status}: ${r.stderr}`)
  const report = JSON.parse(r.stdout) as StrictScopeReport
  assert.equal(r.status, report.ok ? 0 : 1)
  return report
}

/** Everything the ratchet decides from: per-file counts, program/root sizes, leak + ratchet verdicts. */
const verdict = (r: StrictScopeReport) => ({
  ok: r.ok,
  counts: r.counts,
  files: r.files,
  roots: r.roots,
  leakedFiles: r.leakedFiles,
  regressions: r.regressions,
  improved: r.improved,
  rootsDiags: r.rootsDiags,
  transitiveDiags: r.transitiveDiags,
})

describe('check-strict-scope: warm lane build info (strict/scripts lanes)', () => {
  test('warm, cold, corrupt, foreign-version and unusable build info all match the clean check exactly', async () => {
    const root = join(scratch, 'strict-fixture')
    writeStrictFixture(root)
    const baseline = ['--baseline', 'base.json']
    const clean = parseReport(
      spawnSync(
        process.execPath,
        [STRICT_SCOPE, ...strictArgs(root, ...baseline, '--no-incremental')],
        { encoding: 'utf8', cwd: REPO_ROOT, timeout: 60_000, killSignal: 'SIGKILL' },
      ),
    )
    assert.deepEqual(clean.incremental, { mode: 'off', reason: 'flag' })
    assert.deepEqual(clean.counts, { 'src/a.ts': 2, 'src/b.ts': 1 })
    assert.equal(clean.ok, true)
    assert.ok(!existsSync(join(root, '.kovo')), 'no .kovo/ cache dir: auto mode writes nothing')
    assert.deepEqual((await strictScope(root, ...baseline)).incremental, {
      mode: 'off',
      reason: 'no_cache_dir',
    })

    mkdirSync(join(root, '.kovo'))
    const lane = join(root, '.kovo', 'tsc-strict.tsbuildinfo')
    const buildInfo = '.kovo/tsc-strict.tsbuildinfo'
    const cold = await strictScope(root, ...baseline)
    assert.deepEqual(cold.incremental, { mode: 'cold', buildInfo, reason: 'missing' })
    assert.deepEqual(verdict(cold), verdict(clean))
    const written = readFileSync(lane, 'utf8')
    const warm = await strictScope(root, ...baseline)
    assert.deepEqual(warm.incremental, { mode: 'warm', buildInfo })
    assert.deepEqual(verdict(warm), verdict(clean))
    assert.deepEqual(
      readdirSync(join(root, '.kovo')),
      ['tsc-strict.tsbuildinfo'],
      'the private scratch copy never outlives the check',
    )

    // A warm lane must still see a new error (tsc re-validates every file version).
    writeFileSync(
      join(root, 'src', 'c.ts'),
      "export const c: number[] = [1]\nexport const d: number = 'd'\n",
    )
    const regressed = await strictScope(root, ...baseline)
    assert.equal(regressed.incremental.mode, 'warm')
    assert.deepEqual(
      verdict(regressed),
      verdict(await strictScope(root, ...baseline, '--no-incremental')),
    )
    assert.deepEqual(regressed.regressions, [{ file: 'src/c.ts', baseline: 0, current: 1 }])
    writeFileSync(join(root, 'src', 'c.ts'), 'export const c: number[] = [1]\n')

    writeFileSync(lane, '{garbage')
    const corrupt = await strictScope(root, ...baseline)
    assert.deepEqual(corrupt.incremental, { mode: 'cold', buildInfo, reason: 'invalid_json' })
    assert.deepEqual(verdict(corrupt), verdict(clean))

    writeFileSync(lane, written.replace(/"version":"[^"]+"/, '"version":"6.0.0-foreign"'))
    const foreign = await strictScope(root, ...baseline)
    assert.deepEqual(foreign.incremental, {
      mode: 'cold',
      buildInfo,
      reason: 'ts_version_mismatch:6.0.0-foreign',
    })
    assert.deepEqual(verdict(foreign), verdict(clean))

    // A lane path tsc cannot replace: the incremental run fails, the clean check alone decides.
    rmSync(lane)
    mkdirSync(join(lane, 'blocker'), { recursive: true })
    const fallback = await strictScope(root, ...baseline)
    assert.equal(fallback.incremental.mode, 'fallback')
    assert.deepEqual(verdict(fallback), verdict(clean))
    assert.deepEqual(
      readdirSync(join(root, '.kovo')),
      ['tsc-strict.tsbuildinfo'],
      'no scratch leftovers',
    )
  })

  test('repo strict lane: warm second run is identical to the clean check and faster than the cold one', async () => {
    const dir = join(scratch, 'repo-strict-lane')
    const args = ['--baseline', 'scripts/strict-scope-baseline.json']
    const clean = await strictScope(REPO_ROOT, ...args, '--no-incremental')
    const cold = await strictScope(REPO_ROOT, ...args, '--tsbuildinfo-dir', dir)
    const warm = await strictScope(REPO_ROOT, ...args, '--tsbuildinfo-dir', dir)
    assert.equal(cold.incremental.mode, 'cold')
    assert.equal(warm.incremental.mode, 'warm')
    assert.deepEqual(verdict(cold), verdict(clean))
    assert.deepEqual(verdict(warm), verdict(clean))
    assert.ok(clean.files > 100, `repo strict lane program files: ${clean.files}`)
    assert.ok(
      warm.elapsedMs < cold.elapsedMs,
      `warm ${warm.elapsedMs}ms must beat cold ${cold.elapsedMs}ms (clean ${clean.elapsedMs}ms)`,
    )
  })
})
