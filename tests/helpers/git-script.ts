/**
 * Fixture git in one child process. Spawning from a test process that loaded the merge scripts costs ~5 CPU-ms of kernel
 * time per child (its page tables are copied) against ~0.5 ms from a small shell, so a run of set-up commands belongs in
 * one `sh` script.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync } from 'node:fs'

/** Runs the `sh -e` script in `cwd` with `args` as `$1`...; returns its trimmed stdout, and fails on a non-zero exit. */
export function gitScript(
  at: { readonly cwd: string; readonly env: NodeJS.ProcessEnv },
  script: string,
  ...args: readonly string[]
): string {
  const r = spawnSync('/bin/sh', ['-ec', script, 'sh', ...args], { ...at, encoding: 'utf8' })
  assert.equal(r.status, 0, `${script}\n${args.join(' ')}\n${r.stderr}${r.error ?? ''}`)
  return r.stdout.trim()
}

/**
 * Settings of a repository that is copied: its index still matches after the copy (which keeps mtimes but not inodes and
 * ctimes), and no commit starts a background `git maintenance`.
 */
export const COPYABLE = `git config core.trustctime false
git config core.checkStat minimal
git config maintenance.auto false`

/** An independent copy of the prepared directory `from`, which must name none of its own absolute paths. */
export function copyPrepared(from: string, to: string): void {
  cpSync(from, to, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true })
}
