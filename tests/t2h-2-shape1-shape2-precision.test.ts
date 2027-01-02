/**
 * Rung-1 (<10s, $0, loopback only): a real run close over a handler that lacks the scope its sibling inherits is judged. Only
 * the model is scripted.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

/** One run closed for real over `source`; the loopback model convicts with `claim`. */
async function judged(t: TestContext, source: readonly string[], claim: string) {
  const s = await closeScan(t)
  const repo = join(
    projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId),
    ...['acme', 'app'],
  )
  writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal(stripped())
  assert.ok(CONVICTS.kind === 'submitted')
  const args = CONVICTS.args as Record<string, unknown>
  const citations = [cite(1), cite(2)]
  const convicts = (reasoning: string) => ({
    text: '',
    calls: [{ name: 'submit_verdict', arguments: { ...args, reasoning, citations } }],
  })
  const { bodies, profile } = await modelServer(t, [convicts(claim)])
  await close(s, liveBinder(profile), { session: s.open() })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    requests: bodies.length,
    outcomes: settled?.detail['outcomes'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

test('TP: a sibling that inherits the scope the executed handler lacks', async t => {
  const source = [
    'class Rotate extends Plain { post(u) { return rotate(u) } }',
    'class OwnerScope { rows(u) { return keys.filter(k => k.owner === u.id) } } class List extends OwnerScope {}',
  ]
  const claim = 'List inherits the OwnerScope filter and Rotate does not'
  const expected = { requests: 1, outcomes: { judged: 1 }, persisted: 1 }
  assert.deepEqual(await judged(t, source, claim), expected)
})
