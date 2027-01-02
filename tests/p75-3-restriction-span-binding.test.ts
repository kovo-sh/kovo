/**
 * Rung 1 (<5s, `$0`, loopback only): a same-entity sibling restriction convicts on the reviewer's one verdict, with no second
 * model call, and the reviewer's case file carries no paragraph of its own on cited restrictions.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { dryRun } from '../scripts/eval-tier2-stratified-live.mts'
import { loadScreenCases } from '../scripts/lib/tier2-stratified-census.mts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

test('the reviewer case file carries no cited-restriction paragraph', () => {
  for (const name of ['case-file.ts', 'review-standard.ts', 'case-doc.ts', 'case-text.ts']) {
    const file = `../src/server/verify/policy-corroboration/${name}`
    const source = readFileSync(new URL(file, import.meta.url), 'utf8')
    assert.ok(!source.includes('CITED RESTRICTIONS'), name)
  }
})

test('both eval arms build every case', () => {
  // The enum-free arm cuts production text, and its own cut throws when an anchor drifts.
  assert.ok(dryRun(loadScreenCases(null)).conversations > 0)
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const convicts = (violationCase: string, patch: object = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', {
    ...(CONVICTS.args as object),
    reasoning: violationCase,
    ...patch,
  })
}
/** One run over committed `source`, closed for real over the provider transport; the model answers with `replies` in order. */
async function reviewed(
  t: TestContext,
  source: readonly string[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    end: {
      outcomes: settled?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
    },
  }
}
const JUDGED = { outcomes: { judged: 1 }, persisted: 1, requests: 1 }

const LIST_OWN =
  'export const list = (req, res) => res.json(keys.filter(k => k.team === req.user.team))'
const VIEW = 'export const view = (req, res) => res.json(keys.find(k => k.id === req.params.id))'
const UPDATE = 'export const update = (req, res) => res.json(save(req.params.id, req.body))'

describe('a same-entity sibling restriction convicts', () => {
  test('TP: an unscoped view beside its scoped sibling, with uncited routing mentioned in passing', async t => {
    const violationCase =
      'The router mounts view behind the session middleware; view finds any key, while list limits keys to the team.'
    const { end } = await reviewed(t, [VIEW, LIST_OWN], [convicts(violationCase)])
    assert.deepEqual(end, JUDGED)
  })

  for (const [name, handler] of [
    ['update', UPDATE],
    ['delete', 'export const remove = (req, res) => res.json(drop(req.params.id))'],
  ] as const)
    test(`TP: an unscoped ${name} of an existing record beside a read scope of the same entity`, async t => {
      const { end } = await reviewed(
        t,
        [handler, LIST_OWN],
        [convicts(`The ${name} takes any key id, while list limits keys to the team.`)],
      )
      assert.deepEqual(end, JUDGED)
    })
})
