/**
 * check-kernel-obligation-ir --base: a git fault while probing the base's pending list (timeout, spawn failure,
 * missing object) exits 2, never "base predates the list" + PASS. Real process with a PATH `git` shim that fails
 * only the base-tree listing; clean twin: the real git still PASSes against HEAD.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '../scripts/check-kernel-obligation-ir.ts')
const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
const shimDir = mkdtempSync(join(tmpdir(), 'kovo-obligation-git-shim-'))
after(() => rmSync(shimDir, { recursive: true, force: true }))
writeFileSync(
  join(shimDir, 'git'),
  `#!/bin/sh\nfor a in "$@"; do\n  if [ "$a" = ls-tree ]; then echo 'fatal: unable to read tree (simulated fault)' >&2; exit 128; fi\ndone\nexec ${JSON.stringify(realGit)} "$@"\n`,
)
chmodSync(join(shimDir, 'git'), 0o755)

const run = (path: string) =>
  spawnSync(process.execPath, [SCRIPT, '--base', 'HEAD'], {
    encoding: 'utf8',
    env: { ...process.env, PATH: path },
  })

test('a git fault listing the base pending list exits 2 with the fault, not PASS', () => {
  const r = run(`${shimDir}:${process.env.PATH ?? ''}`)
  assert.equal(r.status, 2, r.stdout + r.stderr)
  assert.doesNotMatch(r.stdout, /PASS/)
  assert.match(r.stderr, /--base: git fault listing .*simulated fault/)
})

test('clean twin: the real git resolves the base list and the check passes against HEAD', () => {
  const r = run(process.env.PATH ?? '')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /check-kernel-obligation-ir PASS .*\(base [0-9a-f]{40}\)/)
})
