/**
 * scripts/merge-stream.sh run_kernel_review: the independent kernel review lane must ALWAYS run the
 * trusted reviewer entry beside merge-stream.sh (lib/merge-train-kernel-review.mts), never the candidate
 * worktree's own (possibly weakened) copy.
 * Hermetic: the function body is extracted from the script and run against stub reviewers.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SRC = readFileSync(join(REPO_ROOT, 'scripts', 'merge-stream.sh'), 'utf8')

function extractFn(name: string) {
  const start = SRC.indexOf(`${name}() {`)
  assert.ok(start >= 0, `${name} not found`)
  const end = SRC.indexOf('\n}\n', start)
  return SRC.slice(start, end + 3)
}

test('run_kernel_review uses the trusted checker and ignores a weakened candidate copy', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ms-kr-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const trusted = join(root, 'trusted')
  const candidate = join(root, 'candidate')
  mkdirSync(join(trusted, 'lib'), { recursive: true })
  mkdirSync(join(candidate, 'scripts', 'lib'), { recursive: true })
  const log = join(root, 'calls.log')
  // Candidate's own copy self-approves; the trusted reviewer rejects and records its argv.
  writeFileSync(
    join(candidate, 'scripts', 'lib', 'merge-train-kernel-review.mts'),
    `import { appendFileSync } from 'node:fs'; appendFileSync(${JSON.stringify(log)}, 'candidate\\n'); process.exit(0)\n`,
  )
  writeFileSync(
    join(trusted, 'lib', 'merge-train-kernel-review.mts'),
    `import { appendFileSync } from 'node:fs'; ` +
      `appendFileSync(${JSON.stringify(log)}, 'trusted ' + process.argv.slice(2).join(' ') + '\\n'); process.exit(7)\n`,
  )
  const script = `set -euo pipefail\nSCRIPT_DIR=${JSON.stringify(trusted)}\nJSON_OUT=0\n${extractFn('run_kernel_review')}\nrc=0; run_kernel_review ${JSON.stringify(candidate)} abc123 || rc=$?\necho "rc=$rc"\n`
  const r = spawnSync('bash', ['-c', script], { encoding: 'utf8', cwd: candidate })
  assert.match(r.stdout, /rc=7/)
  assert.equal(readFileSync(log, 'utf8'), `trusted --root ${candidate} --base abc123\n`)

  // Missing trusted reviewer fails closed (never silently passes).
  rmSync(join(trusted, 'lib', 'merge-train-kernel-review.mts'))
  const r2 = spawnSync('bash', ['-c', script], { encoding: 'utf8', cwd: candidate })
  assert.match(r2.stdout, /rc=1/)
  assert.match(r2.stderr, /trusted kernel review entry missing/)
})
