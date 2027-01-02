/** The run babysitter needs Node alone, so it still starts on a host where no package is installed. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import * as shellHealth from '../src/server/engine/coding-swarm/shell-health.ts'
import * as dbPlant from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import * as sandboxStartup from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import * as tokens from '../src/shared/infra-error-tokens.ts'
import { aloneIn, closureOf } from './helpers/node-only-closure.ts'

const BABYSITTER = 'scripts/run-babysitter.mjs'
const COUNTERS = 'scripts/lib/infra-error-counters.mts'
const TOKENS = 'src/shared/infra-error-tokens.ts'

test('neither the babysitter nor its error counters import a package, directly or through another file', () => {
  for (const entry of [BABYSITTER, COUNTERS]) {
    const { files, packages } = closureOf(entry)
    assert.deepEqual(packages, [], entry)
    assert.ok(files.includes(TOKENS), 'the imports were followed')
  }
})

test('the server modules hand on the same constants the counters read', () => {
  assert.equal(shellHealth.DEAD_SHELL_REASONS, tokens.DEAD_SHELL_REASONS)
  assert.equal(dbPlant.DB_PLANT_SKIPPED_TOKEN, tokens.DB_PLANT_SKIPPED_TOKEN)
  assert.equal(sandboxStartup.WORKER_SANDBOX_STARTUP_CODES, tokens.WORKER_SANDBOX_STARTUP_CODES)
})

test('without node_modules the babysitter supervises a run and still refuses GREEN on each infra token', t => {
  const dir = aloneIn(t, BABYSITTER)
  const child = join(dir, 'child.cjs')
  writeFileSync(child, 'console.log(process.argv[2])\n')
  const babysit = (name: string, line: string, flags: readonly string[]) => {
    const out = join(dir, `${name}.json`)
    const { NODE_PATH: _packages, ...env } = process.env
    const { status, stderr } = spawnSync(
      process.execPath,
      [join(dir, 'repo', BABYSITTER), ...flags, '--out', out, '--', process.execPath, child, line],
      { cwd: dir, encoding: 'utf8', env: { ...env, HOME: dir, KOVO_TMPDIR: join(dir, 'work') } },
    )
    assert.notEqual(status, null, stderr)
    return { status, stderr, report: JSON.parse(readFileSync(out, 'utf8')) }
  }
  const healthy = babysit('healthy', '[cell-done] cell=1', ['--fail-on-infra-errors'])
  assert.equal(healthy.status, 0, healthy.stderr)
  assert.equal(healthy.report.verdict, 'GREEN')
  for (const [counter, token, flags] of [
    ['sandboxDeadShell', tokens.DEAD_SHELL_REASONS[0], []],
    ['dbPlantSkipped', tokens.DB_PLANT_SKIPPED_TOKEN, []],
    // Unlike the other two, this class only counts against a run under the flag.
    [
      'workerSandboxUnavailable',
      tokens.WORKER_SANDBOX_STARTUP_CODES[0],
      ['--fail-on-infra-errors'],
    ],
  ] as const) {
    const { status, stderr, report } = babysit(counter, `${token}: stopped`, flags)
    assert.equal(report.infraErrors.counts[counter], 1, stderr)
    assert.notEqual(report.verdict, 'GREEN', counter)
    assert.equal(status, 4, stderr)
  }
})
