/**
 * Guard: a test whose fake ssh shim answers the pool probe (a branch on the `KOVO_POOL_PROBE=1` marker) must pin the
 * scheduler's probe source through KOVO_POOL_PROBE_FIXTURE (scripts/pool-scheduler.mjs header). A spawned scheduler
 * outside the test runner wraps the probe in the orphan reaper, so a shim that misses the wrapped script falls
 * through to a local shell and admission reads the runner's own load, /proc and PATH `claude`. Files whose probePool
 * runs in-process (where the env cannot reach it) name KOVO_POOL_PROBE_FIXTURE in a comment saying why it is unset.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TESTS = join(ROOT, 'tests')
const FIXTURE_ENV = 'KOVO_POOL_PROBE_FIXTURE'
const MARKER = ['KOVO_POOL_PROBE', '1'].join('=')

/** Shim branches on the probe marker: a shell glob / case arm (`*MARKER*`, `*"MARKER"*`) or a JS `includes`. */
const PROBE_BRANCH = [
  new RegExp(`${MARKER}"?\\*`),
  new RegExp(`\\.(?:includes|startsWith)\\(\\s*['"\`]${MARKER}['"\`]\\s*\\)`),
]

/** 1-based lines of `source` that branch on the probe marker. */
function probeBranchLines(source: string): number[] {
  return source
    .split('\n')
    .flatMap((line, i) => (PROBE_BRANCH.some(re => re.test(line)) ? [i + 1] : []))
}

function testFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : testFiles(join(dir, e.name))
    return /\.m?[jt]s$/.test(e.name) ? [join(dir, e.name)] : []
  })
}

describe('pool probe shims pin KOVO_POOL_PROBE_FIXTURE', () => {
  test('the detector sees shell and JS probe branches, not process-table lines', () => {
    for (const shim of [
      `case "$*" in *${MARKER}*) echo 0 ;; esac`,
      `if [[ "$SCRIPT" == *"${MARKER}"* ]]; then echo 0; fi`,
      `  ${MARKER}*) echo 0 ;;`,
      `if (script.includes('${MARKER}')) {`,
    ])
      assert.deepEqual(probeBranchLines(shim), [1], shim)
    for (const other of [
      `'sh -c ${MARKER} worker-gate'`,
      `'8888 S 1 sh -c ${MARKER}; node scripts/arena-race.ts'`,
      `scripts[0]!.includes(sched.REMOTE_PROBE_SCRIPT)`,
    ])
      assert.deepEqual(probeBranchLines(other), [], other)
  })

  test('every test file with a probe-answering ssh shim names KOVO_POOL_PROBE_FIXTURE', () => {
    const offenders = testFiles(TESTS).flatMap(file => {
      const source = readFileSync(file, 'utf8')
      if (source.includes(FIXTURE_ENV)) return []
      return probeBranchLines(source).map(line => `${relative(ROOT, file)}:${line}`)
    })
    assert.deepEqual(
      offenders,
      [],
      `ssh shim answers the pool probe without ${FIXTURE_ENV}; set it on the spawned env (tests/helpers/` +
        'pool-probe-fixture.ts) and delete the shim probe branch',
    )
  })
})
