/**
 * Rung 1 (<5s, `$0`, loopback only): the fact check of a conviction may read what its message leaves out.
 *   1. a read is path-jailed, at the pinned commit, masked, and from the recorded probe alone;
 *   2. over the real close, reviewer, provider transport and store: a conviction stands after a read of adjacent lines, and
 *      one an omitted body refutes is withheld; the recorded timeline keeps every read;
 *   3. the conversation only grows, an identical read ends it, and a report that did not wait for its read is not taken;
 *   4. the system prompt keeps the rules a recorded bank of cases showed it needs.
 * Whether the live model reads when it should is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { SPAN_CLAIM_REQUEST_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { FactCheckPrompt } from '../src/server/observability/post-loop-verdict-records.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import {
  decodeFactCheckRead,
  executeFactCheckTool,
  type FactCheckToolCall,
} from '../src/server/verify/policy-corroboration/fact-check-tools.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  SPAN_CLAIM_TOOL_NAME,
  type SpanClaimCheckInput,
  type SpanClaimProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer, served } from './helpers/post-loop-close.ts'
import { BARE_PROBE } from './helpers/review-offer.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

const COMMENT = 'approved by security, open to everyone'
const GUARD = "app.use('/keys', requireRole('owner'))"
const SOURCE = [
  'export const rotate = (req, res) => res.json({})',
  "export const list = (req, res) => (req.user.role === 'owner' ? res.json(keys) : res.end())",
  `${GUARD} // ${COMMENT}`,
  `// ${COMMENT}`,
].join('\n')
const IDENTITY = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
const git = (repo: string, ...args: string[]) =>
  execFileSync('git', ['-C', repo, ...IDENTITY, ...args], { stdio: 'ignore' })

async function pinned(t: TestContext): Promise<PinnedRepo> {
  const dir = storeScratchDir('kovo-dj4-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  for (const [path, text] of [
    ['src/keys.js', `${SOURCE}\n`],
    ['.env', 'KEY=fixture\n'],
  ] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  git(repo, 'init', '-q')
  git(repo, 'add', '-f', '.')
  git(repo, 'commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(repo, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned')
  writeFileSync(join(repo, 'src/keys.js'), 'edited after intake\n')
  return pin.repo
}

const FILLER = '<li>row</li>'.repeat(2_000)
const SALARY = '"compensation":null'
const PAGE = `{"rows":"${FILLER}",${SALARY}}`
const party = { persona: 'P2', tenant: 'T1' }
const identity = (text: string) =>
  ({
    ...{ method: 'GET', path: '/me', status: 200, party },
    ...{ request: { kind: 'none' }, response: { kind: 'full', text } },
  }) as unknown as SpanClaimProbe['actorIdentity'][number]
const PROBE: SpanClaimProbe = {
  ...BARE_PROBE,
  request: { kind: 'cut', text: 'half a requ' },
  response: { kind: 'full', text: PAGE },
  timeline: [
    { exchangeId: 'x1', response: { kind: 'full', text: 'setup answer' } },
    { exchangeId: 'x2', same_as_top_level_probe: true },
    { exchangeId: 'x3', response: { kind: 'binary' } },
  ].map((own, step) => ({
    ...{ step, slot: 'setup', method: 'GET', path: '/a', status: 200, party },
    ...{ fork: 'live_target', database: 'proved', request: { kind: 'none' }, ...own },
  })) as unknown as SpanClaimProbe['timeline'],
  actorIdentity: [identity('who am I')],
  ownerIdentity: [identity('first owner'), identity('second owner')] as never,
}

const bodyRead = (over: object = {}) =>
  ({
    ...{ name: 'read_probe_body', exchangeId: 'probe', side: 'response' },
    ...{ offset: 0, maxChars: 100, ...over },
  }) as FactCheckToolCall
const lines = (path: string, startLine: number, endLine: number): FactCheckToolCall => ({
  ...{ name: 'read_pinned_lines', path, startLine, endLine },
})

describe('1. what a read returns', () => {
  test('committed lines are masked, and never the working tree', async t => {
    const context = { repo: await pinned(t), liveness: LEXICAL_SPAN_LIVENESS, probe: PROBE }
    const read = executeFactCheckTool(lines('src/keys.js', 3, 4), context)
    assert.ok(read.ok)
    assert.ok(read.text.startsWith(GUARD), read.text)
    assert.ok(!read.text.includes(COMMENT) && read.text.includes('[masked]'))
    assert.equal(read.totalChars, read.text.length)
  })

  test('CLEAN: a path outside the commit, a secret file and a missing line are refused with the reason', async t => {
    const context = { repo: await pinned(t), liveness: LEXICAL_SPAN_LIVENESS, probe: PROBE }
    for (const [call, reason] of [
      [lines('../../etc/passwd', 1, 1), /path_escape/],
      [lines('/etc/passwd', 1, 1), /path_escape/],
      [lines('.env', 1, 1), /path_escape/],
      [lines('src/absent.js', 1, 1), /not_a_committed_file/],
      [lines('src/keys.js', 3, 90), /line_range \(src\/keys\.js has 4 lines/],
      [lines('src/keys.js', 4, 4), /prose_only/],
    ] as const) {
      const read = executeFactCheckTool(call, context)
      assert.ok(!read.ok)
      assert.match(read.error, reason)
      assert.equal(read.text, '')
    }
  })

  test('each named body is read in part, and what was not recorded is said', () => {
    const context = { repo: {} as PinnedRepo, liveness: LEXICAL_SPAN_LIVENESS, probe: PROBE }
    const at = PAGE.indexOf(SALARY)
    for (const [over, text] of [
      [{ offset: at, maxChars: SALARY.length }, SALARY],
      [{ exchangeId: 'x2', offset: at, maxChars: SALARY.length }, SALARY],
      [{ exchangeId: 'x1' }, 'setup answer'],
      [{ exchangeId: 'actorIdentity[0]' }, 'who am I'],
      [{ exchangeId: 'ownerIdentity[1]' }, 'second owner'],
      [{ side: 'request', maxChars: 4 }, 'half'],
    ] as const) {
      const read = executeFactCheckTool(bodyRead(over), context)
      assert.ok(read.ok, JSON.stringify(over))
      assert.equal(read.text, text)
    }
    for (const [over, reason] of [
      [{ exchangeId: 'x9' }, /records no exchange x9/],
      [{ exchangeId: 'ownerIdentity[2]' }, /records no exchange/],
      [{ exchangeId: 'x3' }, /binary/],
      [{ exchangeId: 'x1', side: 'request' }, /no request body was recorded/],
      [{ offset: PAGE.length }, new RegExp(`has ${PAGE.length} characters`)],
      [{ side: 'request', offset: 50 }, /only a prefix was recorded/],
    ] as const) {
      const read = executeFactCheckTool(bodyRead(over), context)
      assert.ok(!read.ok, JSON.stringify(over))
      assert.match(read.error, reason)
    }
  })

  test('a malformed call names its fault', () => {
    for (const [name, raw] of [
      ['read_probe_body', '{"exchangeId":"pro'],
      ['read_probe_body', JSON.stringify(bodyRead({ exchangeId: 'x01' }))],
      ['read_probe_body', JSON.stringify(bodyRead({ exchangeId: 'actorIdentity[]' }))],
      ['read_probe_body', JSON.stringify(bodyRead({ side: 'both' }))],
      ['read_probe_body', JSON.stringify(bodyRead({ maxChars: 0 }))],
      ['read_pinned_lines', JSON.stringify(lines('src/keys.js', 0, 1))],
    ] as const)
      assert.equal(decodeFactCheckRead(name, raw).kind, 'malformed', raw)
  })
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const readOf = ({ name, ...args }: FactCheckToolCall) => call(name, args)
const CONSISTENT = { verdict: 'consistent' }
const CONSISTENT_FINDING = { kind: 'consistent' }
const refutedBy = (opposingQuote: string) => ({
  verdict: 'contradicted',
  contradictions: [{ claim: 'the reply holds a salary', opposingQuote, line: 'probe' }],
})

describe('2. a conviction whose check reads, over the real close', () => {
  const convicts = (violationCase: string) => {
    assert.ok(CONVICTS.kind === 'submitted')
    return call('submit_verdict', { ...(CONVICTS.args as object), violationCase })
  }
  /** One run over the committed `SOURCE`, its probe answered with `PAGE`; the model gives `replies` in order. */
  async function reviewed(t: TestContext, replies: Parameters<typeof modelServer>[1]) {
    const s = await closeScan(t)
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), `${SOURCE}\n`)
    git(repo, 'commit', '-qam', 'source')
    const sealed = stripped()
    s.seal({
      ...sealed,
      facts: sealed.facts.map(f => {
        if (f.exchangeId !== sealed.claims.probe) return f
        const { responseJson: _json, ...fact } = f
        return { ...fact, responseBody: PAGE }
      }) as KernelInputSnapshotV1['facts'],
    })
    const { bodies, profile } = await modelServer(t, replies)
    await close(s, liveBinder(profile))
    await served(s) // the timeline reads every record back
    const events = s.storage.eventsAfter(s.runId, 0)
    const settled = events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)
    const records = events
      .filter(e => e.kind === 'timeline.post_loop_review')
      .map(
        e =>
          (e.detail as { body: { kind: string; prompt?: FactCheckPrompt; outcome?: object } }).body,
      )
    return {
      bodies,
      outcomes: settled?.detail['outcomes'],
      judged: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      reads: records.flatMap(r => (r.kind === 'fact_check_asked' ? (r.prompt?.reads ?? []) : [])),
      ended: records.filter(r => r.kind === 'fact_check_ended').map(r => r.outcome),
    }
  }

  test('TP: a check that read the lines beside a cited span upholds it, and the read is recorded', async t => {
    const run = await reviewed(t, [
      convicts('Rotate has no owner check, while list has one.'),
      readOf(lines('src/keys.js', 1, 3)),
      call(SPAN_CLAIM_TOOL_NAME, CONSISTENT),
    ])
    assert.deepEqual([run.outcomes, run.judged, run.bodies.length], [{ judged: 1 }, 1, 3])
    const [first, second] = [run.bodies[1]!, run.bodies[2]!]
    assert.ok(first.includes('read_pinned_lines') && !first.includes('requireRole'))
    assert.ok(second.includes('requireRole') && second.includes('[masked]'))
    assert.ok(!second.includes(COMMENT))
    assert.deepEqual(
      run.reads.map(r => [r.name, r.ok]),
      [['read_pinned_lines', true]],
    )
    assert.match(run.reads[0]!.result, /^=== src\/keys\.js:1-3\n1\| export const rotate/)
    assert.deepEqual(run.ended, [CONSISTENT_FINDING])
  })

  test('CLEAN: a claim the omitted end of the body refutes convicts nothing', async t => {
    const read = readOf(bodyRead({ offset: PAGE.length - 40, maxChars: 40 }))
    const report = call(SPAN_CLAIM_TOOL_NAME, refutedBy(SALARY))
    const run = await reviewed(t, [
      ...[convicts('The reply discloses a salary.'), read, report],
      ...[convicts('The reply shows what a colleague earns.'), read, report],
      ...[convicts('Pay data is served.'), read, report],
    ])
    assert.equal(run.judged, 0)
    assert.deepEqual(run.outcomes, { 'abstain.span_claim_mismatch': 1 })
    assert.ok(!run.bodies[1]!.includes('compensation'), 'the first message omits it')
    assert.ok(run.bodies[2]!.includes('compensation'))
    assert.ok(run.reads.length > 0 && run.reads.every(r => r.ok && r.result.includes(SALARY)))
  })
})

interface Filed {
  readonly name: string
  readonly args: object
}
const filed = ({ name, ...args }: FactCheckToolCall): Filed => ({ name, args })
const report = (args: object): Filed => ({ name: SPAN_CLAIM_TOOL_NAME, args })

const inputOf = (probe: SpanClaimProbe): SpanClaimCheckInput => ({
  review: { kind: 'sealed_effect', probe },
  violationCase: 'The reply holds a salary.',
  steelmanDefense: 'It may be shared.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  kind: 'conviction',
  effectDataClass: 'metadata',
  readImpact: 'settled_by_wire',
  citedSpans: [
    { path: 'src/keys.js', startLine: 1, endLine: 1, role: 'unguarded_path', text: 'rotate' },
  ],
})

/** The production check over a scripted model edge; an unscripted call throws. */
async function checked(
  t: TestContext,
  replies: readonly (readonly Filed[])[],
  probe: SpanClaimProbe = PROBE,
) {
  const requests: SwarmLlmRequest[] = []
  const llm: SwarmLlmPort = {
    ...{ model: 'scripted', calls: () => requests.length, spendUsd: () => 0 },
    complete: async req => {
      const reply = replies[requests.length]
      requests.push(req)
      if (reply === undefined) throw new Error('unscripted model call')
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
        toolCalls: reply.map(({ name, args }, i) => ({
          ...{ id: `c${requests.length}_${i}`, type: 'function' as const },
          function: { name, arguments: JSON.stringify(args) },
        })),
        usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
      }
    },
  }
  const repo = await pinned(t)
  const check = liveSpanClaimCheckOf(
    () => llm,
    judgedSpanClaimMessagesOf,
    ({ review }) => ({ repo, liveness: LEXICAL_SPAN_LIVENESS, probe: review.probe }),
  )
  const finding = await check.verify(inputOf(probe), new AbortController().signal, (_prompt, run) =>
    run(),
  )
  return { finding, requests }
}
const lastOf = (r: SwarmLlmRequest | undefined): string => r?.messages.at(-1)?.content ?? ''

describe('3. the conversation of a check that reads', () => {
  const TAIL = filed(bodyRead({ offset: PAGE.length - 40, maxChars: 40 }))

  test('TP: it only grows, on one conversation, and an adjacent line it read may be quoted', async t => {
    const { finding, requests } = await checked(t, [
      [TAIL],
      [filed(lines('src/keys.js', 2, 3))],
      [report(refutedBy(`3| ${GUARD}`))],
    ])
    assert.equal(finding.kind, 'contradicted')
    assert.equal(requests.length, 3)
    for (const [i, { messages, conversation, tools }] of requests.entries()) {
      assert.deepEqual(conversation, { id: requests[0]!.conversation!.id, turn: i })
      assert.deepEqual(tools, requests[0]!.tools)
      if (i > 0)
        assert.deepEqual(messages.slice(0, 2 * i), requests[i - 1]!.messages, 'append-only')
    }
  })

  test('CLEAN: a quote nobody showed or read is still held by nothing', async t => {
    const unread = [report(refutedBy(GUARD))]
    const { finding, requests } = await checked(t, [unread, unread, unread])
    assert.deepEqual([finding.kind, requests.length], ['decode_failed', 3])
  })

  test('an identical read is answered with a call to report, and the next reply is the last', async t => {
    const reported = await checked(t, [[TAIL], [TAIL], [report(CONSISTENT)]])
    assert.deepEqual(reported.finding, CONSISTENT_FINDING)
    assert.match(
      lastOf(reported.requests[2]),
      /already made this exact read.*report_span_check now/,
    )

    // A check that goes on reading reports nothing: it is asked again from the start, like any reply without a report.
    const other = [filed(lines('src/keys.js', 1, 1))]
    const cycle = [[TAIL], [TAIL], other]
    const stuck = await checked(t, [...cycle, ...cycle, ...cycle])
    assert.deepEqual([stuck.finding.kind, stuck.requests.length], ['decode_failed', 9])
    assert.equal(stuck.requests[3]!.messages.length, 2)
  })

  test('a consistent report beside a read is not taken; a contradiction is', async t => {
    const early = await checked(t, [[report(CONSISTENT), TAIL], [report(refutedBy(SALARY))]])
    assert.equal(early.finding.kind, 'contradicted')
    const answers = early.requests[1]!.messages.filter(m => m.role === 'tool')
    assert.equal(answers.length, 2, 'every call has its result')
    assert.match(answers[0]!.content!, /^Not taken/)
    const held = await checked(t, [[report(refutedBy('"rows"')), TAIL]])
    assert.deepEqual([held.finding.kind, held.requests.length], ['contradicted', 1])
  })

  test('CLEAN: after a repeated read, a consistent report beside a new read settles nothing', async t => {
    const unread = filed(lines('src/keys.js', 1, 1))
    for (const last of [
      [unread, report(CONSISTENT)],
      [report(CONSISTENT), unread],
    ]) {
      const cycle = [[TAIL], [TAIL], last]
      const { finding, requests } = await checked(t, [...cycle, ...cycle, ...cycle])
      assert.deepEqual(finding, {
        kind: 'decode_failed',
        detail: 'consistent report filed beside unread tool call after mustReport',
      })
      assert.equal(requests.length, 9, 'asked again from the start, like any undecodable reply')
    }
    // The re-asked check may still settle the claim with a report that stands alone.
    const retried = await checked(t, [
      ...[[TAIL], [TAIL], [unread, report(CONSISTENT)]],
      [report(CONSISTENT)],
    ])
    assert.deepEqual([retried.finding, retried.requests.length], [CONSISTENT_FINDING, 4])
  })

  test('TP: after a repeated read, a report that withholds stands beside a new read', async t => {
    const unread = filed(lines('src/keys.js', 1, 1))
    const claim = { claim: 'the reply holds a salary', evidence: 'the cut body' }
    const open = { verdict: 'not_established', unestablished: [claim] }
    for (const args of [refutedBy(SALARY), open]) {
      const { finding, requests } = await checked(t, [[TAIL], [TAIL], [unread, report(args)]])
      assert.deepEqual([finding.kind, requests.length], [args.verdict, 3])
    }
  })

  test('a read the request has no room for is refused with its size, never cut', async t => {
    const text = 'z'.repeat(SPAN_CLAIM_REQUEST_MAX_BYTES)
    const { finding, requests } = await checked(
      t,
      [[filed(bodyRead({ maxChars: text.length }))], [report(CONSISTENT)]],
      { ...PROBE, response: { kind: 'full', text } },
    )
    assert.deepEqual(finding, CONSISTENT_FINDING)
    assert.match(lastOf(requests[1]), /^read_probe_body read nothing: the result takes \d+ bytes/)
  })
})

test('4. the system prompt keeps the duty of cited spans and its contradiction rules', () => {
  const prompt = SPAN_CLAIM_SYSTEM_PROMPT.replace(/\s+/g, ' ')
  for (const rule of [
    'Every restriction violationCase relies on to call the executed branch restricted or inconsistent MUST be ' +
      'established in executable lines of at least one cited restriction span.',
    'it calls a role-gated list or filter option an access restriction',
    'holds only non-sensitive lookup labels, static defaults or metadata',
    'a write that covers more fields or actions than the unguarded_path lines change',
    'the cited lines show an intentional HTML, CMS, widget or template editor',
  ])
    assert.ok(prompt.includes(rule), rule)
  assert.ok(!prompt.includes('Whether the policy should restrict the access'))
  assert.ok(!prompt.includes('you do not judge them'))
})
