/**
 * Range CLI exit codes (merge-stream.sh step 4.5 `run_kernel_review`): a review that never produced a verdict
 * (`infra_fault`: unreadable candidate diff, missing checker, timeout) must exit with a code distinct from a
 * real R3-05 violation, or merge-stream reports a never-run review as KERNEL_REVIEW_FAILED.
 * Real child processes of scripts/lib/merge-train-kernel-review.mts against throwaway git repos.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = resolve(import.meta.dirname, '../scripts/lib/merge-train-kernel-review.mts')
const KERNEL_FILE = 'src/server/kernel/fixture-oracle.ts'

function repo(t: TestContext): { dir: string; base: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ms-kr-infra-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'qa@example.invalid')
  git('config', 'user.name', 'qa')
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  mkdirSync(join(dir, 'src/server/kernel'), { recursive: true })
  writeFileSync(
    join(dir, 'scripts/kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
  )
  writeFileSync(join(dir, KERNEL_FILE), 'export const a = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(dir, KERNEL_FILE), 'export const a = 2\n')
  git('commit', '-q', '-am', 'behavioral kernel edit without review trailers')
  return { dir, base }
}

const run = (t: TestContext, root: string, base: string) =>
  spawnAsync(t, process.execPath, [CLI, '--root', root, '--base', base, '--json'], {
    cwd: root,
    timeout: 30_000,
  })

test('clean twin: an unreviewed behavioral kernel diff is a violation and exits 1', async t => {
  const { dir, base } = repo(t)
  const r = await run(t, dir, base)
  assert.equal(JSON.parse(r.stdout).kind, 'violation', r.stderr)
  assert.equal(r.status, 1)
})

test('unreadable candidate diff is infra_fault and exits distinct from a violation', async t => {
  const { dir } = repo(t)
  const r = await run(t, dir, '0000000000000000000000000000000000000000')
  const verdict = JSON.parse(r.stdout)
  assert.equal(verdict.kind, 'infra_fault', r.stdout)
  assert.notEqual(r.status, 0, 'infra_fault must stay fail-closed')
  assert.notEqual(
    r.status,
    1,
    `infra_fault exited ${r.status}, the same code as a real R3-05 violation`,
  )
})
