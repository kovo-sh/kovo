/**
 * scripts/merge-stream.sh run_kernel_review must reach the same R3-05 verdict as the merge train: a branch
 * adding a NEW `src/server/kernel/**` file that `scripts/kernel-manifest.json` does not list yet is a
 * kernel-lane change and must be blocked without a `Reviewed-by:` trailer (plain-manifest checker passed it).
 * Clean twin: a non-kernel-lane change passes.
 *
 * Real processes: the extracted run_kernel_review runs under bash with SCRIPT_DIR = the real scripts/ dir,
 * spawning the real lib/merge-train-kernel-review.mts + check-kernel-review.ts against a throwaway git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, type TestContext } from 'node:test'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const SRC = readFileSync(join(SCRIPTS, 'merge-stream.sh'), 'utf8')
const LISTED = 'src/server/kernel/listed-oracle.ts'
const UNLISTED = 'src/server/kernel/oracles/unlisted-oracle.ts'
const NON_KERNEL = 'src/server/plain-helper.ts'

function extractFn(name: string) {
  const start = SRC.indexOf(`${name}() {`)
  assert.ok(start >= 0, `${name} not found`)
  return SRC.slice(start, SRC.indexOf('\n}\n', start) + 3)
}

function gitIn(cwd: string, args: string[]): string {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 'qa',
    GIT_AUTHOR_EMAIL: 'qa@example.invalid',
    GIT_COMMITTER_NAME: 'qa',
    GIT_COMMITTER_EMAIL: 'qa@example.invalid',
  }
  return execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
}

function put(root: string, rel: string, body: string) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}

/** Repo whose base commit has a one-entry manifest; HEAD adds `rel` without a review trailer. */
function repoAdding(t: TestContext, rel: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ms-kernel-lane-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  gitIn(root, ['init', '-q', '-b', 'main'])
  put(root, 'scripts/kernel-manifest.json', `${JSON.stringify({ version: 1, files: [LISTED] })}\n`)
  put(root, LISTED, 'export function evaluateListedOracle(): boolean {\n  return false\n}\n')
  gitIn(root, ['add', '-A'])
  gitIn(root, ['commit', '-q', '-m', 'base'])
  const base = gitIn(root, ['rev-parse', 'HEAD'])
  put(root, rel, 'export function evaluateUnlistedOracle(): boolean {\n  return true\n}\n')
  gitIn(root, ['add', '-A'])
  gitIn(root, ['commit', '-q', '-m', 'feat: add file without review trailer'])
  return { root, base }
}

function runKernelReview(root: string, base: string, jsonOut: 0 | 1) {
  const fn = extractFn('run_kernel_review')
  const call = `rc=0; run_kernel_review ${JSON.stringify(root)} ${base} || rc=$?\necho "rc=$rc"\n`
  const script = `set -euo pipefail\nSCRIPT_DIR=${JSON.stringify(SCRIPTS)}\nJSON_OUT=${jsonOut}\n${fn}\n${call}`
  return spawnSync('bash', ['-c', script], { encoding: 'utf8', cwd: root })
}

test('clean twin: merge-stream run_kernel_review passes a non-kernel-lane change', t => {
  const { root, base } = repoAdding(t, NON_KERNEL)
  const r = runKernelReview(root, base, 0)
  assert.match(r.stdout, /rc=0/, r.stderr)
})

test('unmanifested src/server/kernel file: merge-stream run_kernel_review blocks it', t => {
  const { root, base } = repoAdding(t, UNLISTED)
  const r = runKernelReview(root, base, 0)
  assert.match(r.stdout, /rc=1/, `run_kernel_review passed an unreviewed ${UNLISTED}: ${r.stdout}`)
  assert.match(r.stderr, /BLOCKED/)
  // JSON_OUT=1 keeps stdout clean for the caller's JSON (everything goes to stderr).
  const j = runKernelReview(root, base, 1)
  assert.equal(j.stdout.trim(), 'rc=1')
  assert.match(j.stderr, /BLOCKED/)
})

test('range CLI --json reports the shared verdict', t => {
  const { root, base } = repoAdding(t, UNLISTED)
  const cli = join(SCRIPTS, 'lib', 'merge-train-kernel-review.mts')
  const r = spawnSync(process.execPath, [cli, '--root', root, '--base', base, '--json'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 1, r.stderr)
  const verdict = JSON.parse(r.stdout) as { ok: boolean; note: string }
  assert.equal(verdict.ok, false)
  assert.ok(verdict.note.length > 0, 'a blocked verdict carries a reason')
})
