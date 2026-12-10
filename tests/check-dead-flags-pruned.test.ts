/**
 * SCRIPTS-PRUNE wave 1 (stream 3): dead CLI flags deleted from `scripts/check-*` stay deleted.
 *
 * Every row spawns the real script and passes a retired flag; scripts with strict argv parsing must reject it as
 * a usage error (exit 2) before doing any repo scan. A final row runs check-function-growth end to end against a
 * scratch tree, so the surviving warn-only path still produces a verdict after `--strict` / `--top` /
 * `--tighten-baseline` / `--baseline-file` were removed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

const run = (script: string, args: readonly string[], cwd = REPO_ROOT) =>
  spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', script), ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 30_000,
  })

const RETIRED: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['check-contract-change.ts', ['--staged']],
  ['check-contract-change.ts', ['--strict-per-id']],
  ['check-contract-change.ts', ['--commit-msg', 'x']],
  ['check-verdict-flip.ts', ['--check-head']],
  ['check-verdict-flip.ts', ['--commit-msg-file', 'x']],
  ['check-kernel-review.ts', ['--author-model', 'm']],
  ['check-kernel-review.ts', ['--manifest', 'x.json']],
  ['check-kernel-review.ts', ['--since', 'HEAD~1', '--list-pending']],
  ['check-oxfmt-changed.mjs', ['--staged']],
  ['check-oxfmt-changed.mjs', ['--strict']],
  ['check-prod-deps.ts', ['--no-build']],
  ['check-prod-deps.ts', ['--verbose']],
  ['check-test-shape.ts', ['--dir', 'tests']],
  ['check-port-optionality.mts', ['--baseline', 'x.json']],
  ['check-no-new-mjs.mts', ['--baseline', 'x.json']],
  ['check-kernel-purity.ts', ['--baseline', 'x.json']],
  ['check-fixture-contamination.ts', ['--baseline', 'x.json']],
  ['check-extension-footprint.ts', ['--layer-map', 'x.json', '--self-check']],
  ['check-layer-boundaries.ts', ['--layer-map', 'x.json']],
  ['check-tsc-budget.ts', ['--heap-mb', '1024']],
  ['check-boundaries-fast.ts', ['--root=.']],
  ['check-unwired.ts', ['--add-meta', 'x.json']],
]

for (const [script, args] of RETIRED) {
  test(`${script} rejects retired ${args[0]} as a usage error`, () => {
    const res = run(script, args)
    assert.equal(
      res.status,
      2,
      `${script} ${args.join(' ')} → exit ${res.status}\n${res.stdout}\n${res.stderr}`,
    )
  })
}

test('check-test-signal.ts rejects retired --only / --concurrency before spawning any exhibit', () => {
  for (const args of [
    ['--only', 'x'],
    ['--concurrency', '2'],
  ]) {
    const res = run('check-test-signal.ts', args)
    assert.notEqual(res.status, 0, `check-test-signal ${args.join(' ')} must not pass`)
    assert.match(res.stderr, /unknown argument '--(only|concurrency)'/)
  }
})

test('check-function-growth.ts warn-only CLI still reports a verdict on a scratch tree', () => {
  const root = mkdtempSync(join(tmpdir(), 'fg-pruned-'))
  try {
    mkdirSync(join(root, 'src/server'), { recursive: true })
    writeFileSync(join(root, 'src/server/a.ts'), 'export function a(): number {\n  return 1\n}\n')
    const res = run('check-function-growth.ts', ['--root', root, '--json'], root)
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout) as {
      ok: boolean
      strict: boolean
      filesScanned: number
      tighten?: unknown
    }
    assert.equal(report.ok, true)
    assert.equal(report.strict, false)
    assert.equal(report.filesScanned, 1)
    assert.equal('tighten' in report, false)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
