/**
 * ci-auto-heal re-runs the failed files of a red GitHub run on a worker, and calls the failure GitHub's alone when they pass.
 * A browser case that only skips there, because the worker has no browser, is no such proof. The real re-run over a small
 * repository, whose runner reports as run-fast-tests.sh does on a worker without a browser.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { verifyCiOnlyFailure } from '../scripts/lib/ci-heal-local-verify.mts'
import { formatToolchainAttestation } from '../scripts/lib/gate-toolchain-attestation.mts'

const FILE = 'tests/page.test.ts'
const TOOLCHAIN = { kind: 'attested', toolchain: { node: 'v26.14.0', ts: '7.1.1-rc' } } as const

const report = (ok: boolean) =>
  JSON.stringify({
    ...{ ok, toolchain: TOOLCHAIN, files: [{ file: FILE, tests: 2, pass: 1, ok }] },
    failedFiles: ok ? [] : [{ file: FILE }],
  })

test('a browser case that the worker can only skip does not turn a red GitHub run into a fault of GitHub', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-heal-browser-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const exec = (cmd: string, args: string[], opts?: { cwd: string }) => {
    const r = spawnSync(cmd, args, { cwd: opts?.cwd ?? root, encoding: 'utf8' })
    return { code: r.status ?? 1, stdout: r.stdout, stderr: r.stderr }
  }
  const runner = `if [[ "\${KOVO_REQUIRE_BROWSER_TESTS:-}" == 1 ]]; then echo '${report(false)}'; exit 1; fi
echo '${report(true)}'
`
  for (const [path, text] of [
    [FILE, ''],
    ['scripts/run-fast-tests.sh', runner],
  ] as const) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  const git = (...args: string[]) => {
    const r = exec('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args])
    assert.equal(r.code, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q')
  git('add', '-A')
  git('commit', '-qm', 'red')

  const step = 'Run fast hermetic unit suites (shard 1/14)'
  const log = [
    formatToolchainAttestation(TOOLCHAIN),
    'Fast-test summary (1s): 0/1 files passed, 1 failed (1/2 cases passed, 1 unlisted fail, 0 quarantined fail, 0 skipped)',
    `  FAIL ${FILE} (1 unlisted / 2 cases, 100ms) — opens a page`,
  ]
  const failed = { conclusion: 'failure', name: 'fast-tests (1)' }
  const verdict = verifyCiOnlyFailure({
    ...{ exec, root, headSha: git('rev-parse', 'HEAD'), maxFiles: 5, placement: { kind: 'local' } },
    jobsJson: { jobs: [{ ...failed, steps: [{ name: step, conclusion: 'failure' }] }] },
    logText: log.map(l => `${failed.name}\t${step}\t2027-01-01T00:00:00.000Z ${l}`).join('\n'),
  })
  assert.equal(verdict.verdict, 'reproduced', JSON.stringify(verdict))
})
