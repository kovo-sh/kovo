/**
 * createLandingPublisher: push protection is a verdict on ONE landing's content, never on origin. The refused
 * landing is `content_refused` (even when an earlier outage's carried start is past `landingPushOutageMaxMs`); a later
 * landing made only of its members (merge-batch's split of the refused group) still pushes for its own verdict, while
 * an unrelated landing stays refused behind the incident without a push.
 * Push-hook seam: `git push` answers with git's ` ! [remote rejected]` per-ref status; the follow-up fetch shows origin
 * unmoved (the base is an ancestor of the landing).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  LANDING_PUSH_OUTAGE_EXHAUSTED,
  type RunHook,
  createLandingPublisher,
} from '../scripts/lib/merge-batch-publish.mts'
import { recordLandingPushIncident } from '../scripts/lib/merge-batch-push-incident.mts'
import { MERGE_GATE_HANG_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-merge-gate.ts'

const BASE = 'b'.repeat(40)
const REFUSED = ' ! [remote rejected] HEAD -> main (pre-receive hook declined)\n'

function fixture(t: TestContext, refuse: (sha: string) => boolean) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-publish-content-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const now = Date.parse('2026-12-15T03:00:00.000Z')
  const pushed: string[] = []
  const said: string[] = []
  const run: RunHook = (_cmd, args) => {
    if (args[0] !== 'push') return { status: 0, stdout: '', stderr: '' }
    const sha = String(args[2]).split(':')[0]
    pushed.push(sha)
    return refuse(sha) ? { status: 1, stdout: '', stderr: REFUSED } : { status: 0 }
  }
  const pub = createLandingPublisher({
    repo: stateDir,
    stateDir,
    base: 'main',
    push: true,
    now: () => now,
    say: l => said.push(l),
    warn: l => said.push(`warn: ${l}`),
    startSync: () => {},
    onLanded: () => {},
    run,
    timeoutMs: 1_000,
    revParse: () => BASE,
    isAncestor: () => true,
  })
  const land = (sha: string, branches: string[]) =>
    pub.land({ group: 1, sha, branches, passedAt: 0 }, () => ({ ok: true }))
  return { stateDir, now, pushed, said, land }
}

test('a carried outage past the ceiling never turns a content refusal into an origin-wide exhausted violation', t => {
  const fx = fixture(t, () => true)
  recordLandingPushIncident(fx.stateDir, {
    reason: 'transport',
    base: 'main',
    sha: 'c'.repeat(40),
    branches: ['earlier'],
    detail: 'git push origin main rc=128',
    at: new Date(fx.now - MERGE_GATE_HANG_BUDGETS.landingPushOutageMaxMs - 60_000).toISOString(),
  })
  const out = fx.land('1'.repeat(40), ['innocent', 'offender'])
  assert.equal(out.kind, 'content_refused', JSON.stringify(out))
  assert.ok(!fx.said.some(l => l.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED)), fx.said.join('\n'))
})

test('split re-landings of refused members push; an unrelated landing stays halted without a push', t => {
  const offending = '2'.repeat(40)
  const fx = fixture(t, sha => sha === offending || sha === '1'.repeat(40))
  assert.equal(fx.land('1'.repeat(40), ['innocent', 'offender']).kind, 'content_refused')
  assert.deepEqual(fx.land('3'.repeat(40), ['innocent']), { kind: 'landed', localLag: '' })
  assert.equal(fx.land(offending, ['offender']).kind, 'content_refused')
  const unrelated = fx.land('4'.repeat(40), ['other'])
  assert.equal(unrelated.kind, 'not_published')
  assert.equal(unrelated.kind === 'not_published' && unrelated.outcome.kind, 'infra_fault')
  assert.deepEqual(
    fx.pushed,
    ['1'.repeat(40), '3'.repeat(40), offending],
    'the unrelated landing is never pushed',
  )
})
