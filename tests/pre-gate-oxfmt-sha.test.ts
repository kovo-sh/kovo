/**
 * PRE_GATE_OXFMT_SHA head binding (scripts/lib/pre-gate-oxfmt-sha.mts) over a real git repo: worker-exec binds the
 * head its clean PRE_GATE_OXFMT left; job-done skips its scratch-worktree re-run ONLY when the fetched branch tip is
 * exactly that commit, and runs it on any mismatch (a later commit, no / malformed marker, a missing branch).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  parsePreGateOxfmtSha,
  preGateOxfmtBinding,
  preGateOxfmtShaLine,
} from '../scripts/lib/pre-gate-oxfmt-sha.mts'

type Git = (cwd: string, args: string[]) => { code: number | null; stdout: string }
const { defaultGit } = (await import('../scripts/lib/kovo-dispatch-results.mjs' as string)) as {
  defaultGit: Git
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@localhost',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@localhost',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8' }).trim()

function repo(t: { after(fn: () => void): void }): { dir: string; head: string } {
  const dir = mkdtempSync(join(tmpdir(), 'pregate-sha-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  sh(dir, 'init', '-q', '-b', 'agents/s1')
  writeFileSync(join(dir, 'a.ts'), 'export const a = 1\n')
  sh(dir, 'add', '-A')
  sh(dir, 'commit', '-q', '-m', 'one')
  return { dir, head: sh(dir, 'rev-parse', 'HEAD') }
}
const job = { stream: 's1', branch: 'agents/s1' }

test('worker-exec binds only a formatted head', t => {
  const { dir, head } = repo(t)
  const marker = `[kovo-dispatch] PRE_GATE_OXFMT_SHA=${head}`
  assert.equal(preGateOxfmtShaLine({ fixed: true, reason: null }, dir, defaultGit), marker)
  assert.equal(preGateOxfmtShaLine({ fixed: false, reason: 'clean' }, dir, defaultGit), marker)
  assert.equal(
    preGateOxfmtShaLine({ fixed: false, reason: 'legacy-lines-only' }, dir, defaultGit),
    marker,
  )
  for (const reason of ['dirty', 'check-error', 'still-failing', 'no-worktree', 'error'])
    assert.equal(preGateOxfmtShaLine({ fixed: false, reason }, dir, defaultGit), null, reason)
  assert.equal(preGateOxfmtShaLine(undefined, dir, defaultGit), null)
  const notRepo = mkdtempSync(join(tmpdir(), 'pregate-norepo-'))
  t.after(() => rmSync(notRepo, { recursive: true, force: true }))
  assert.equal(preGateOxfmtShaLine({ fixed: false, reason: 'clean' }, notRepo, defaultGit), null)
})

test('job-done skips on the exact bound tip and re-runs on any mismatch', t => {
  const { dir, head } = repo(t)
  const log = [
    `[kovo-dispatch] PRE_GATE_OXFMT_SHA=${'0'.repeat(40)}`, // an earlier attempt's head
    'worker output',
    `[kovo-dispatch] PRE_GATE_OXFMT_SHA=${head}`,
    '[kovo-dispatch] PRE_GATE_OXFMT_SHA=not-a-sha',
  ].join('\n')
  const bound = parsePreGateOxfmtSha(log)
  assert.equal(bound, head, 'the last well-formed marker wins')

  const skip = preGateOxfmtBinding(job, bound, { git: defaultGit, repoRoot: dir })
  assert.equal(skip.kind, 'skip')
  assert.match(
    skip.kind === 'skip' ? skip.line : '',
    /PRE_GATE_OXFMT job=s1 fixed=0 reason=worker-exec-formatted/,
  )

  assert.deepEqual(preGateOxfmtBinding(job, null, { git: defaultGit, repoRoot: dir }), {
    kind: 'run',
  })
  assert.deepEqual(parsePreGateOxfmtSha('no markers here'), null)
  assert.deepEqual(
    preGateOxfmtBinding({ ...job, branch: 'agents/gone' }, head, {
      git: defaultGit,
      repoRoot: dir,
    }),
    { kind: 'run' },
  )

  // The branch moved past the bound head (an unformatted later commit): the pre-gate runs again.
  writeFileSync(join(dir, 'b.ts'), 'export const b   =  2\n')
  sh(dir, 'add', '-A')
  sh(dir, 'commit', '-q', '-m', 'two')
  assert.deepEqual(preGateOxfmtBinding(job, bound, { git: defaultGit, repoRoot: dir }), {
    kind: 'run',
  })
})
