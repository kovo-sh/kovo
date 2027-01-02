/**
 * Rung 1 (<5s, `$0`, loopback only): the reviewer prompt says that a create is restricted only by a create rule, a create
 * convicted on one is judged, and the notice of a shortened probe states the length it shows.
 * Whether the live model applies the rule is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { SPAN_CLAIM_REQUEST_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { fitProbe } from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const convicts = (violationCase: string, patch: object = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), violationCase, ...patch })
}
/** One run closed for real over the provider transport; the loopback model answers with `replies` in order. */
async function reviewed(
  t: TestContext,
  replies: Parameters<typeof modelServer>[1],
  source?: string,
) {
  const s = await closeScan(t)
  if (source !== undefined) {
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), source)
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  }
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const { trace } = session.graph
  return {
    end: {
      outcomes: settled?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
      retried: trace.get('policy.review.insufficient.retried') ?? 0,
    },
  }
}
describe('a create is restricted only by a create rule', () => {
  test('the reviewer is told', () => {
    const reviewer = flat(defenseAttorneySystemPromptOf())
    for (const rule of [
      'this operation returns, updates or deletes (existing records; a create requires ' +
        'same_entity_same_operation_restricted from a create rule)',
      'e.g. reading, updating or deciding existing records is guarded while creating is not',
    ])
      assert.ok(reviewer.includes(rule), rule)
  })

  const UNGUARDED_CREATE = 'export const create = (req, res) => res.json(insert(req.body))\n'
  const roleGuarded = (name: string, action: string): string =>
    `export const ${name} = (req, res) => (req.user.role === 'owner' ? ${action} : res.status(403).end())\n`

  test('TP: a create convicted on a create guard is judged', async t => {
    const { end } = await reviewed(
      t,
      [
        convicts('This create skips the owner check the other create of the same entity runs.', {
          restrictionBasis: 'same_entity_same_operation_restricted',
        }),
      ],
      UNGUARDED_CREATE + roleGuarded('createKey', 'res.json(insert(req.body))'),
    )
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, persisted: 1, requests: 1, retried: 0 },
    })
  })
})

test('the notice states the length shown, wherever the other text of the prompt puts the cut', () => {
  const snapshot = stripped()
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: ROTATE },
      ...{ snapshot, secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    }),
  )
  assert.ok(probe !== null)
  // Two UTF-16 units and four bytes a character: over four sizes the bound falls both between and inside characters.
  const text = '🔑'.repeat(SPAN_CLAIM_REQUEST_MAX_BYTES / 4)
  const paged = { ...probe, response: { kind: 'full', text } } as const
  for (const otherBytes of [0, 1, 2, 3]) {
    const fitted = fitProbe(paged, otherBytes, [], 'standard')
    assert.ok(fitted.kind === 'bodies_cut')
    const shown = JSON.parse(fitted.json) as { response: { text: string } }
    const { length } = shown.response.text
    assert.ok(
      length > 0 && fitted.notice[0]!.includes(`first ${length} characters`),
      `${otherBytes}`,
    )
  }
})
