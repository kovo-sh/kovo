/**
 * Generated briefs quote raw log tails through `redact` (scripts/ci-auto-heal.mjs; post-merge P0 retry briefs and
 * the CI heal prompt). Log lines carry devbox home paths, which the dispatcher's brief lint
 * (`hardcoded-home-repo-path`) refuses, leaving the P0 unowned. `redact` rewrites home prefixes to `~/` so the
 * quoted tail passes the real lint, while secrets and ANSI escapes stay redacted.
 */
import assert from 'node:assert/strict'
import { it } from 'node:test'

const { redact } = (await import('../scripts/ci-auto-heal.mjs' as string)) as {
  redact(s: string): string
}
const { lintWorkerBrief } = (await import('../scripts/check-worker-brief.mjs' as string)) as {
  lintWorkerBrief(text: string): { findings: Array<{ id: string }> }
}

const SECRET = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const homeFindings = (text: string) =>
  lintWorkerBrief(text).findings.filter(f => f.id === 'hardcoded-home-repo-path')

it('a log line with a home worktree path passes the brief lint after redact, and the secret stays redacted', () => {
  const line =
    `\x1b[31mTRAIN_SIBLING_REBASE stream=fix-p0-x reason=branch checked out at /home/dev/worktrees/fix-p0-abc ` +
    `repo=/home/dev/guardian/scripts token=${SECRET}\x1b[0m`
  assert.ok(homeFindings(line).length > 0, 'precondition: the raw line trips the lint')
  const out = redact(line)
  assert.deepEqual(homeFindings(out), [])
  assert.match(out, /checked out at ~\/worktrees\/fix-p0-abc repo=~\/guardian\/scripts/)
  assert.ok(!out.includes(SECRET))
  assert.match(out, /token=\[redacted\]/)
  assert.ok(!out.includes('\x1b'))
})

it('rewrites macOS and root homes, and leaves non-home absolute paths alone', () => {
  assert.equal(
    redact('/Users/dev/foundry/x and /root/worktrees/y'),
    '~/foundry/x and ~/worktrees/y',
  )
  assert.equal(redact('/srv/root/x /tmp/kovo/home'), '/srv/root/x /tmp/kovo/home')
})
