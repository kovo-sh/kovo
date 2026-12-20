// Pre-enqueue commit-trailer guards mirror worker-gate.sh exactly: every guard names a script that ships in this
// checkout and a label the gate registers, so a retired guard (deleted script) can never linger in the pre-enqueue
// list and fail every enqueue closed on a missing file. Each guard runs base-pinned: a branch's rewritten guard never
// grades the branch (real git + the real pinned-grader bash program on a throwaway repo, <2s).
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  COMMIT_TRAILER_GUARDS,
  runCommitTrailerGuards,
  trailerGuardPhase,
} from '../scripts/lib/pre-enqueue-trailer-guards.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const gate = readFileSync(join(ROOT, 'scripts', 'worker-gate.sh'), 'utf8')

test('every pre-enqueue trailer guard script ships and the gate registers it under the same label', () => {
  assert.ok(COMMIT_TRAILER_GUARDS.length > 0)
  const missing = COMMIT_TRAILER_GUARDS.filter(g => !existsSync(join(ROOT, g.script)))
  assert.ok(
    !missing.length,
    `retired guard(s) still listed: ${missing.map(g => g.script).join(', ')}`,
  )
  for (const g of COMMIT_TRAILER_GUARDS) {
    assert.ok(
      gate.includes(`static_check "${g.label}" node ${g.script}`),
      `worker-gate.sh must run ${g.script}`,
    )
    assert.equal(trailerGuardPhase(g.reason), `static: ${g.label}`)
  }
})

test('a retired trailer guard (fix provenance) is not resurrected in pre-enqueue or the gate', () => {
  const scripts: readonly string[] = COMMIT_TRAILER_GUARDS.map(g => g.script)
  assert.ok(!scripts.includes('scripts/check-fix-provenance.ts'))
  assert.doesNotMatch(gate, /check-fix-provenance/)
})

/** Real git on a throwaway repo (`{ code, stdout }`, stdout trimmed: the pre-enqueue-check git port). */
const realGit = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

test('a branch that rewrites a trailer guard to exit 0 is still graded by main\'s guard (base-pinned)', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-trailer-pinned-'))
  try {
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const guard = COMMIT_TRAILER_GUARDS[0]!.script
    const write = (body: string) => writeFileSync(join(repo, guard), body)
    assert.equal(realGit(root, ['init', '--quiet', '-b', 'main', repo]).code, 0)
    write("console.log('  FAIL  abc123 missing Contract-Change trailer')\nprocess.exitCode = 1\n")
    assert.equal(realGit(repo, ['add', '-A']).code, 0)
    assert.equal(realGit(repo, ['commit', '--quiet', '-m', 'main guard']).code, 0)
    const main = realGit(repo, ['rev-parse', 'HEAD']).stdout
    write('process.exitCode = 0\n')
    assert.equal(realGit(repo, ['commit', '--quiet', '-am', 'branch rewrites the guard']).code, 0)
    const merged = realGit(repo, ['rev-parse', 'HEAD']).stdout
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }
    mkdirSync(env.KOVO_TMPDIR, { recursive: true })
    const r = runCommitTrailerGuards({ repoRoot: repo, main, merged }, { git: realGit, env })
    assert.ok(r.kind === 'conclusive' && r.value !== null, JSON.stringify(r))
    assert.equal(r.value.reason, COMMIT_TRAILER_GUARDS[0]!.reason)
    assert.match(r.value.firstError, /missing Contract-Change trailer/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
