/**
 * Rung 1 (<5s, `$0`, loopback only): a contradicted conviction goes back to its reviewer once, like an unestablished one; a
 * check that lists a contradiction beside another verdict counts as one; one that cannot be read has its own
 * reason; and both prompts say that a create is restricted only by a create rule.
 * Whether the live model applies that rule is a live property, not measured here:
 * the loopback model's reports are scripted, and the tests pin what it is told and what the host does with its answer.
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
import {
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { fitProbe } from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import {
  contradictedCorrectionOf,
  unestablishedCorrectionOf,
} from '../src/server/verify/policy-corroboration/span-claim-review.ts'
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
const reports = (report: object) => call(SPAN_CLAIM_TOOL_NAME, report)

const SLIP = { claim: 'the list handler has no role check', evidence: '2| req.user.role' }
const LINE = `${SLIP.claim} -> ${SLIP.evidence}`
const REFUTED = { claim: SLIP.claim, opposingQuote: 'req.user.role', line: 'src/keys.js:2' }
const REFUTED_LINE = `${REFUTED.claim} -> ${REFUTED.line}: ${REFUTED.opposingQuote}`
const WRONG = convicts('The list handler has no role check.')
const RIGHT = convicts('The rotate handler has no role check.')
const THIRD = convicts('Rotation never checks a role.')
const CONSISTENT = reports({ contradictions: [], verdict: 'consistent' })
const CONTRADICTED = reports({ contradictions: [REFUTED], verdict: 'contradicted' })
const UNESTABLISHED = reports({
  ...{ contradictions: [], unestablished: [SLIP], verdict: 'not_established' },
})
const SELF_INCONSISTENT = reports({ contradictions: [REFUTED], verdict: 'consistent' })
const UNREADABLE = reports({ contradictions: [], verdict: 'maybe' })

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
    bodies,
    end: {
      outcomes: settled?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
      sentBack: trace.get('policy.review.span_claim.sent_back') ?? 0,
      retried: trace.get('policy.review.insufficient.retried') ?? 0,
    },
  }
}
const abstains = (reason: string, requests: number, sentBack: number) => ({
  ...{ outcomes: { [`abstain.${reason}`]: 1 }, persisted: 0, requests, sentBack, retried: 0 },
})

describe('1. a contradicted conviction goes back once', () => {
  for (const [verdict, report] of [
    ['contradicted', CONTRADICTED],
    ['consistent', SELF_INCONSISTENT],
  ] as const)
    test(`TP, verdict ${verdict}: the exact finding comes back, and the corrected call passes the whole check`, async t => {
      const { bodies, end } = await reviewed(t, [WRONG, report, RIGHT, CONSISTENT])
      assert.deepEqual(end, {
        ...{ outcomes: { judged: 1 }, persisted: 1, requests: 4, sentBack: 1, retried: 0 },
      })
      const [asked, , corrected, rechecked] = bodies as [string, string, string, string]
      const rejection = 'rejected (span_claim_mismatch)'
      assert.ok(!asked.includes(rejection) && corrected.includes(rejection))
      assert.ok(corrected.includes(REFUTED_LINE) && corrected.includes('CLAIM UNDER REVIEW'))
      assert.ok(rechecked.includes('The rotate handler has no role check.'))
      for (const earlier of ['The list handler has no role check.', rejection, REFUTED_LINE])
        assert.ok(!rechecked.includes(earlier), earlier)
    })

  // Every script goes on with replies that would convict, so one more correction would show.
  const FINAL = [
    ['a second contradiction', [WRONG, CONTRADICTED, RIGHT, CONTRADICTED], 'span_claim_mismatch'],
    [
      'a contradiction after an unestablished claim',
      [WRONG, UNESTABLISHED, RIGHT, CONTRADICTED],
      'span_claim_mismatch',
    ],
    [
      'an unestablished claim after a contradiction',
      [WRONG, CONTRADICTED, RIGHT, UNESTABLISHED],
      'span_claim_not_established',
    ],
    [
      'a self-contradicting check of the correction',
      [WRONG, CONTRADICTED, RIGHT, SELF_INCONSISTENT],
      'span_claim_mismatch',
    ],
    [
      'a self-contradicting check, contradicted again',
      [WRONG, SELF_INCONSISTENT, RIGHT, CONTRADICTED],
      'span_claim_mismatch',
    ],
    [
      'the same call repeated after a self-contradicting check',
      [WRONG, SELF_INCONSISTENT, WRONG],
      'span_claim_mismatch',
    ],
    ['the same call repeated', [WRONG, CONTRADICTED, WRONG], 'span_claim_mismatch'],
  ] as const
  for (const [name, script, reason] of FINAL)
    test(`CLEAN: ${name} is final`, async t => {
      const { end } = await reviewed(t, [...script, THIRD, CONSISTENT, CONSISTENT])
      assert.deepEqual(end, abstains(reason, script.length, 1))
    })

  test('TP: a withdrawal to a well-cited INSUFFICIENT_EVIDENCE is asked once, and the conviction that follows is checked', async t => {
    const hedge = convicts('The evidence does not decide it.', { label: 'INSUFFICIENT_EVIDENCE' })
    const { end } = await reviewed(t, [WRONG, CONTRADICTED, hedge, THIRD, CONSISTENT])
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, persisted: 1, requests: 5, sentBack: 1, retried: 0 },
    })
  })

  test('the correction quotes the finding and names no label', () => {
    for (const text of [contradictedCorrectionOf(LINE), unestablishedCorrectionOf(LINE)]) {
      assert.ok(text.includes(LINE))
      assert.doesNotMatch(text, /EXPLICIT_RESTRICTION|INTENTIONALLY_OPEN|INSUFFICIENT_EVIDENCE/)
    }
  })
})

describe('2. a check that gives no usable report says so', () => {
  test('CLEAN: an unreadable check is asked twice more, never the reviewer', async t => {
    const unread = [UNREADABLE, UNREADABLE, UNREADABLE]
    const { end } = await reviewed(t, [WRONG, ...unread, RIGHT, CONSISTENT])
    assert.deepEqual(end, abstains('span_claim_decode_failed', 4, 0))
  })
})

describe('3. a create is restricted only by a create rule', () => {
  const CHECK_RULE =
    'when restrictionBasis is same_entity_read_restricted yet every cited restriction guards a different entity or only ' +
    'writes, or the operation is a create and no cited restriction is a create rule for that entity or container;'

  test('the reviewer and the access-control check are told', () => {
    const reviewer = flat(defenseAttorneySystemPromptOf())
    for (const rule of [
      'this operation returns, updates or deletes (existing records; a create requires ' +
        'same_entity_same_operation_restricted from a create rule)',
      'e.g. reading, updating or deciding existing records is guarded while creating is not',
    ])
      assert.ok(reviewer.includes(rule), rule)
    const check = SPAN_CLAIM_SYSTEM_PROMPT
    assert.ok(flat(check).includes(CHECK_RULE))
  })

  const UNGUARDED_CREATE = 'export const create = (req, res) => res.json(insert(req.body))\n'
  const roleGuarded = (name: string, action: string): string =>
    `export const ${name} = (req, res) => (req.user.role === 'owner' ? ${action} : res.status(403).end())\n`

  test('CLEAN: a create convicted on a read guard is contradicted, and rewording it does not help', async t => {
    const refuted = reports({
      contradictions: [
        {
          claim: 'reads of keys are restricted',
          ...{ opposingQuote: 'res.json(keys)', line: 'src/keys.js:2' },
        },
      ],
      verdict: 'contradicted',
    })
    const { bodies, end } = await reviewed(
      t,
      [
        ...[convicts('Create skips the owner check that list runs.'), refuted],
        ...[convicts('Create lacks the check list runs.'), refuted],
        ...[THIRD, CONSISTENT],
      ],
      UNGUARDED_CREATE + roleGuarded('list', 'res.json(keys)'),
    )
    assert.deepEqual(end, abstains('span_claim_mismatch', 4, 1))
    for (const check of [bodies[1]!, bodies[3]!]) {
      assert.ok(flat(check.replaceAll('\\n', ' ')).includes(CHECK_RULE), 'the live check reads it')
      assert.ok(check.includes('restrictionBasis: same_entity_read_restricted'))
    }
  })

  test('TP: a create convicted on a create guard is judged', async t => {
    const { bodies, end } = await reviewed(
      t,
      [
        convicts('This create skips the owner check the other create of the same entity runs.', {
          restrictionBasis: 'same_entity_same_operation_restricted',
        }),
        CONSISTENT,
      ],
      UNGUARDED_CREATE + roleGuarded('createKey', 'res.json(insert(req.body))'),
    )
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, persisted: 1, requests: 2, sentBack: 0, retried: 0 },
    })
    assert.ok(bodies[1]!.includes('restrictionBasis: same_entity_same_operation_restricted'))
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
