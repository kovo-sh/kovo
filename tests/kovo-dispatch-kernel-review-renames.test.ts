/**
 * R3-05 rename bypass regression (`<5s`, real `git`): moving a confirmation-kernel file out of
 * `src/server/kernel/**` must still name the OLD kernel path in `branchChangedFiles`, so `kernelFilesTouched`
 * requires a kernel review. With git's default rename detection, `git diff --name-only` reported only the new
 * non-kernel destination and the move silently skipped review.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

// Untyped `.mjs` module: loaded the same way as the sibling overlap suites, typed at the seam this test reads.
const krv = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  branchChangedFiles(repoRoot: string, branch: string, opts: { base: string }): string[] | null
  kernelFilesTouched(changed: readonly string[], kernel: ReadonlySet<string>): string[]
}
const { branchChangedFiles, kernelFilesTouched } = krv

const OLD = 'src/server/kernel/k-move-probe.ts'
const NEW = 'src/server/support/k-move-probe.ts'

function git(dir: string, ...args: string[]): void {
  const r = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

function writeAt(dir: string, rel: string, text: string): void {
  mkdirSync(join(dir, rel, '..'), { recursive: true })
  writeFileSync(join(dir, rel), text)
}

describe('branchChangedFiles reports both sides of a kernel file move', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-renames-'))
  after(() => rmSync(dir, { recursive: true, force: true }))

  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'config', 'user.email', 'qa@example.invalid')
  git(dir, 'config', 'user.name', 'qa')
  git(dir, 'config', 'commit.gpgsign', 'false')
  // Force rename detection on, as modern git defaults it, so the regression cannot pass by config accident.
  git(dir, 'config', 'diff.renames', 'true')
  writeAt(dir, OLD, 'export const verdict = (x: number): boolean => x > 0\n'.repeat(8))
  git(dir, 'add', '-A')
  git(dir, 'commit', '-qm', 'base')
  git(dir, 'checkout', '-qb', 'feature')
  mkdirSync(join(dir, 'src/server/support'), { recursive: true })
  git(dir, 'mv', OLD, NEW)
  git(dir, 'commit', '-qm', 'move kernel file out of kernel tree')

  it('names the deleted kernel path and the added destination', () => {
    const changed = branchChangedFiles(dir, 'feature', { base: 'main' })
    assert.ok(changed, 'git diff must succeed')
    assert.deepEqual([...changed].sort(), [NEW, OLD].sort())
  })

  it('treats the move as a kernel touch that requires R3-05 review', () => {
    const changed = branchChangedFiles(dir, 'feature', { base: 'main' })
    assert.ok(changed)
    assert.deepEqual(kernelFilesTouched(changed, new Set([OLD])), [OLD])
  })

  it('fails closed (null) when git cannot diff the range', () => {
    assert.equal(branchChangedFiles(dir, 'no-such-branch', { base: 'main' }), null)
  })
})
