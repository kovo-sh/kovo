/**
 * Rung-1 (<5s, $0, loopback only): three Tier 2 review inputs.
 *   1. what the application answered a recorded persona that a reference of the probed record names is shown beside the
 *      actor's own identity reads, blinded alike, as a raw fact that restricts nothing;
 *   2. a conviction with a claim the span-claim check found not established goes back to its reviewer once, in the same
 *      conversation, with the exact finding; the corrected call passes the whole check again or abstains;
 *   3. the check is told to test whether a cited base class, mixin or decorator applies to the handler, and what the cited
 *      branch of a filter really withholds.
 * Whether the live model obeys the prompts is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { buildReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  shownDenialKeysOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  spanClaimSystemPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  served,
} from './helpers/post-loop-close.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const PEER = 'principal_c'
const RECORD = '/records/5'
const TENANTS = new Map([ACTOR, OWNER, PEER].map(handle => [handle, { tenantRef: 'tenant-a' }]))
const ROUTES = ['/records/{id}', '/me', '/session'].map(pathTemplate => ({
  ...{ origin: ORIGIN, method: 'GET', pathTemplate },
}))
const SECRET = 'operator-held-value-77'

interface Hit {
  readonly who: string
  readonly path: string
  readonly method?: string
  readonly body: unknown
}

const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: h.method ?? 'GET', path: h.path, status: 200 },
  ...{ actorPersona: h.who, actorTenant: 'tenant-a', responseHeaders: {} },
  ...{ responseBody: JSON.stringify(h.body), stateUniverse: { kind: 'canonical' } },
})

const ownedBy = (owner: object): Hit => ({
  ...{ who: ACTOR, path: RECORD, body: { id: 5, title: 'Plan', teams: [], ...owner } },
})
const READ = ownedBy({ user: { id: 1 } })

const IDS = new Map([
  [OWNER, 1],
  [ACTOR, 2],
  [PEER, 3],
])
const me = (who: string, over: object = {}): Hit => ({
  ...{ who, path: '/me' },
  body: { id: IDS.get(who), login: who, role: `${who}-rank`, teams: [`${who}-team`], ...over },
})
const EVERYONE = [OWNER, ACTOR, PEER].map(who => me(who))

/** What the reviewers are shown of `hits` beside `round` (its last exchange is the probe), through the production index. */
function shownOf(hits: readonly Hit[], round: readonly Hit[] = [READ]) {
  const probe = round.at(-1)!
  const lead = { origin: ORIGIN, method: probe.method ?? 'GET', pathTemplate: '/records/{id}' }
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: round.map((h, i) => factOf(h, `r${i}`, i + 1)),
    personas: [...TENANTS].map(([handle, { tenantRef }]) => ({
      ...{ handle, tenantRef, role: 'configured-rank-9' },
    })),
    claims: {
      ...{ probe: `r${round.length - 1}`, anonControls: [], transcript: null },
      controls: round.slice(0, -1).map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)]))
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const { responseHeaders, responseBody } = facts.get(`x${wireSeq}`)!
    const row = {
      ...{ origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path, status: 200 },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({ ...row, responseHeaders, responseBody })
    assert.ok(wire !== null)
    const position = { id: `x${wireSeq}`, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
    return { ...wire, ...position, ...row, status: 200 }
  })
  const observedDenials = siblingFactIndexOf({
    identities: new Map(),
    ...{ rows, routes: ROUTES, personas: TENANTS, flips: authorityFlipReader(rows) },
    readExchange: id => facts.get(id) ?? null,
  })(lead)
  const input = { lead, snapshot, observedDenials }
  const doc = defenseCaseDocOf({
    ...input,
    secrets: [{ value: SECRET, placeholder: '[REDACTED:operator]' }],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  const files = priorExchangeBodiesOf(doc)
  return {
    ...{ doc, files, text: projectDefenseCaseFile(doc), span: spanClaimProbeOf(doc)! },
    keys: shownDenialKeysOf(input),
  }
}

const flat = (text: string): string => text.replace(/\s+/g, ' ')

describe('1. identity reads of the persona a reference of the probed record names', () => {
  test('TP: its role and groups reach both readers, blinded like the actor own ones', () => {
    const own = me(OWNER, { password: 'short-key-value', memo: SECRET })
    const { doc, files, span, text } = shownOf([own, me(ACTOR), me(PEER)])
    const [read, ...more] = doc.ownerIdentity
    assert.ok(read !== undefined && more.length === 0)
    assert.deepEqual([read.operation, read.status, read.response.kind], ['GET /me', 200, 'full'])
    assert.deepEqual(read.references, [{ name: 'user', value: '1' }])
    assert.match(read.party.persona, /^P\d$/)
    assert.notDeepEqual(read.party, doc.actor)
    assert.equal(doc.actorIdentity.length, 1, 'the actor own read is still its own')
    assert.deepEqual(span.ownerIdentity, doc.ownerIdentity)
    assert.match(text, /^ {2}probed record reference: user="1" persona=P\d config_tenant=T\d$/m)

    const shown = `${text}\n${JSON.stringify(span)}\n${files.map(f => f.text).join('\n')}`
    for (const fact of [`${OWNER}-rank`, `${OWNER}-team`]) assert.ok(shown.includes(fact), fact)
    for (const withheld of ['short-key-value', SECRET, 'configured-rank-9', 'tenant-a'])
      assert.ok(!shown.includes(withheld), withheld)
    assert.ok(!shown.includes(`${PEER}-rank`), 'a persona no reference names is not shown')
    const { response: _raw, ...harness } = read
    assert.ok(!JSON.stringify(harness).includes(OWNER), 'the harness names no persona handle')
  })

  test('TP: a write shows the owner the record had before it, never the one it set', () => {
    const before: Hit = { ...READ, who: OWNER }
    const moved = { ...ownedBy({ user: { id: 3 } }), method: 'PATCH' }
    const { doc } = shownOf(EVERYONE, [before, moved])
    assert.ok(doc.preWriteOwner !== 'none')
    assert.deepEqual(
      doc.ownerIdentity.map(r => r.references),
      [[{ name: 'user', value: '1' }]],
    )
    assert.deepEqual(shownOf(EVERYONE, [moved]).doc.ownerIdentity, [], 'nothing before is recorded')
  })

  test('TP: each persona a reference names is shown apart, under the name that states it', () => {
    const { doc } = shownOf(EVERYONE, [ownedBy({ user: { id: 1 }, reviewerId: 3 })])
    assert.deepEqual(doc.ownerIdentity.map(r => r.references[0]?.name).toSorted(), [
      ...['reviewer', 'user'],
    ])
    assert.equal(new Set(doc.ownerIdentity.map(r => r.party.persona)).size, 2)
  })

  test('CLEAN: nothing is shown when no recorded persona is certain', () => {
    const cases: readonly (readonly [string, readonly Hit[], Hit?])[] = [
      ['nobody read its own record', []],
      ['only others did', [me(ACTOR), me(PEER)]],
      ['the record states no reference', EVERYONE, ownedBy({})],
      ['an unrecorded owner', EVERYONE, ownedBy({ user: { id: 9 } })],
      ['the actor owns it', EVERYONE, ownedBy({ user: { id: 2 } })],
      ['one answer for everyone', [ACTOR, OWNER].map(who => ({ ...me(OWNER), who }))],
      ['two personas state the id', [me(OWNER), me(ACTOR), me(PEER, { id: 1 })]],
      ['a listing', [{ ...me(OWNER), body: [me(OWNER).body] }]],
    ]
    for (const [name, hits, probe] of cases) {
      // The peer reads another route where two personas state one id, so neither record is a shared answer.
      const read = hits.map(h =>
        h.who === PEER && hits.length === 3 ? { ...h, path: '/session' } : h,
      )
      const { doc, text } = shownOf(read, probe === undefined ? undefined : [probe])
      assert.deepEqual(doc.ownerIdentity, [], name)
      assert.ok(!text.includes('owner identity reads'), name)
    }
  })

  test('CLEAN: an owner in view restricts nothing: the facts are raw and the no-group rule stands', () => {
    const text = flat(shownOf(EVERYONE).text)
    assert.ok(
      text.includes('is a recorded fact, never a restriction: only production code restricts'),
    )
    assert.ok(text.includes('a number can also be the id of another kind of record'))
    assert.doesNotMatch(text, /higher-ranked|unassigned|RESTRICTION_VIOLATED/)
    const standard = flat(defenseAttorneySystemPromptOf('access_control'))
    for (const rule of [
      'that such unassigned records are visible, serving one is INTENTIONALLY_OPEN_OR_UNSPECIFIED',
      'If none does, the shared rule above still acquits.',
    ])
      assert.ok(standard.includes(rule), rule)
  })

  test('a long answer is a file the case names, and a changed one moves the acquittal key', () => {
    const long = shownOf([me(OWNER, { bio: 'b'.repeat(400) })])
    const file = long.files.find(f => f.text.includes('b'.repeat(400)))
    assert.ok(file !== undefined && long.text.includes(`/kovo-shared/prior-exchanges/${file.name}`))
    const base = shownOf([me(OWNER)]).keys
    assert.equal(base.length, 1)
    assert.deepEqual(shownOf([me(OWNER), me(OWNER)]).keys, base)
    assert.notDeepEqual(shownOf([me(OWNER, { role: 'raised' })]).keys, base)
  })

  test('a run closed for real shows it to the reviewer and counts it', async t => {
    const s = await closeScan(t)
    const snapshot = JSON.parse(
      JSON.stringify(stripped()).replaceAll('/orgs/org-a/', '/orgs/7/'),
    ) as KernelInputSnapshotV1
    const org = kx('org', 4.5, 'GET', '/api/orgs/7', 'owner_a', 200, {
      ...{ id: 7, user: { id: 1 } },
    }) as KernelInputSnapshotV1['facts'][number]
    s.seal({
      ...{ ...snapshot, facts: [...snapshot.facts, org] },
      claims: { ...snapshot.claims, controls: [org.exchangeId] },
    })
    s.record(
      ['owner_a', 'member_a'].map((who, i) => ({
        ...{ who, status: 200, method: 'GET', path: '/api/me' },
        response: JSON.stringify({ id: i + 1, login: who, tier: `${who}-tier` }),
      })),
    )
    const session = s.open()
    let caseFile = ''
    await s.close(session, 'complete', async brief => {
      caseFile = brief.caseFile
      return ACQUITS
    })
    assert.equal(session.graph.trace.get('policy.review.owner_identity_reads'), 1)
    assert.ok(caseFile.includes('owner identity reads (') && caseFile.includes('owner_a-tier'))
  })
})

const argsOf = (invocation: typeof CONVICTS, patch: object = {}) => {
  assert.ok(invocation.kind === 'submitted')
  return { ...(invocation.args as Record<string, unknown>), ...patch }
}
const submits = (args: Record<string, unknown>) => ({
  ...{ text: '', calls: [{ name: 'submit_verdict', arguments: args }] },
})
const reports = (
  ...contradictions: readonly { claim: string; opposingQuote: string; line: string }[]
) => ({
  text: '',
  calls: [
    {
      name: SPAN_CLAIM_TOOL_NAME,
      arguments: {
        ...{ contradictions, verdict: contradictions.length === 0 ? 'consistent' : 'contradicted' },
      },
    },
  ],
})
const unestablished = (claim: object) => ({
  text: '',
  calls: [
    {
      name: SPAN_CLAIM_TOOL_NAME,
      arguments: { contradictions: [], unestablished: [claim], verdict: 'not_established' },
    },
  ],
})
const WRONG = submits(argsOf(CONVICTS, { violationCase: 'The list handler has no role check.' }))
const RIGHT = submits(argsOf(CONVICTS, { violationCase: 'The rotate handler has no role check.' }))
const SLIP = { claim: 'the list handler has no role check', evidence: '2| req.user.role' }
const SENT_BACK = 'rejected (span_claim_not_established)'

/** One run closed for real over the provider transport; the loopback model answers with `replies` in order. */
async function reviewed(
  t: TestContext,
  replies: Parameters<typeof modelServer>[1],
  source?: readonly string[],
) {
  const s = await closeScan(t)
  if (source !== undefined) {
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  }
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const { events, last } = await served(s)
  const page = buildReviewPage(events, last.leads[0]!.reviewId!, String, null)
  assert.ok(page !== null)
  return {
    ...{ bodies, page },
    outcomes: settled?.detail['outcomes'],
    reason: s.abstained()[0]?.detail?.['detail'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
    sentBack: session.graph.trace.get('policy.review.span_claim.sent_back'),
  }
}

describe('2. a conviction with an unestablished claim goes back to its reviewer once', () => {
  test('TP: the exact finding comes back in the same conversation and the corrected call is judged', async t => {
    const r = await reviewed(t, [WRONG, unestablished(SLIP), RIGHT, reports()])
    assert.deepEqual([r.outcomes, r.persisted, r.sentBack], [{ judged: 1 }, 1, 1])
    assert.equal(r.bodies.length, 4)
    const [asked, , corrected, rechecked] = r.bodies as [string, string, string, string]
    assert.ok(!asked.includes(SENT_BACK) && corrected.includes(SENT_BACK))
    assert.ok(corrected.includes(`${SLIP.claim} -> ${SLIP.evidence}`), 'the exact finding')
    assert.ok(corrected.includes('CLAIM UNDER REVIEW'), 'the conversation it came from')
    // The whole check runs again, from scratch, on the corrected claims alone.
    assert.ok(rechecked.includes('The rotate handler has no role check.'))
    for (const earlier of ['The list handler has no role check.', SENT_BACK, SLIP.evidence])
      assert.ok(!rechecked.includes(earlier), earlier)

    // The run timeline: one verdict sent back with the finding, then the check of the corrected one alone.
    const { sentBack, factCheck } = r.page
    assert.ok(Array.isArray(sentBack) && sentBack.length === 1)
    assert.ok(sentBack[0].reason.includes(`${SLIP.claim} -> ${SLIP.evidence}`))
    assert.ok(factCheck !== null && factCheck.kind === 'recorded')
    assert.deepEqual(factCheck.outcome, { kind: 'consistent' })
    assert.deepEqual([factCheck.prompts.length, factCheck.answers.length], [1, 1])
  })

  test('CLEAN: a second unestablished claim abstains, and nothing is sent back again', async t => {
    const second = { claim: 'rotate has no check', evidence: '1| guarded' }
    const r = await reviewed(t, [WRONG, unestablished(SLIP), RIGHT, unestablished(second)])
    assert.deepEqual([r.outcomes, r.persisted], [{ 'abstain.span_claim_not_established': 1 }, 0])
    assert.deepEqual([r.bodies.length, r.sentBack], [4, 1])
    assert.equal(r.reason, `${second.claim} -> ${second.evidence}`)
  })

  test('CLEAN: the call repeated, or no other call, keeps the finding without a second draw', async t => {
    const silent = { text: 'I stand by it.', calls: [] }
    for (const [name, replies, requests] of [
      ['repeated', [WRONG, unestablished(SLIP), WRONG, reports()], 3],
      ['silent', [WRONG, unestablished(SLIP), silent, silent, reports()], 4],
    ] as const) {
      const r = await reviewed(t, replies)
      assert.deepEqual(
        [r.outcomes, r.persisted],
        [{ 'abstain.span_claim_not_established': 1 }, 0],
        name,
      )
      assert.equal(r.bodies.length, requests, name)
      assert.equal(r.reason, `${SLIP.claim} -> ${SLIP.evidence}`, name)
    }
  })

  test('CLEAN: an acquittal is final at once, first or after a call sent back', async t => {
    const acquits = submits(argsOf(ACQUITS))
    const first = await reviewed(t, [acquits, RIGHT, reports()])
    assert.deepEqual(
      [first.outcomes, first.bodies.length, first.sentBack],
      [...[{ 'abstain.label_intentionally_open': 1 }, 1, 0]],
    )
    const later = await reviewed(t, [WRONG, unestablished(SLIP), acquits, RIGHT, reports()])
    assert.deepEqual(
      [later.outcomes, later.bodies.length, later.sentBack],
      [...[{ 'abstain.label_intentionally_open': 1 }, 3, 1]],
    )
  })

  test('CLEAN: a check without a usable report sends nothing back', async t => {
    const unreadable = {
      text: '',
      calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'maybe' } }],
    }
    const r = await reviewed(t, [WRONG, unreadable, unreadable, unreadable, RIGHT, reports()])
    assert.deepEqual(
      [r.outcomes, r.bodies.length, r.sentBack],
      [...[{ 'abstain.span_claim_decode_failed': 1 }, 4, 0]],
    )
  })
})

describe('3. a cited restriction has to apply where the claim says it does', () => {
  const promptOf = (scope: 'access_control' | 'not_access_control') =>
    flat(spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope))

  test('the check is told both rules, and that a sibling-only restriction is no contradiction', () => {
    const prompt = promptOf('access_control')
    for (const rule of [
      'a base class, mixin, trait, decorator, wrapper or middleware applying to a handler',
      'shows that it does not inherit, carry or invoke it',
      'an option labelled "All" whose branch adds no condition is unfiltered',
      'A claim that a sibling has a restriction the executed handler lacks is not contradicted by the executed handler',
      'actorIdentity or ownerIdentity entry) shows',
    ])
      assert.ok(prompt.includes(rule), rule)
    assert.ok(
      !promptOf('not_access_control').includes('mixin'),
      'a defect claim cites no handler guard',
    )
  })

  const cases = [
    {
      name: 'a mixin the executed handler does not inherit',
      source: [
        'class RotateView extends PlainView { post(req, res) { return res.json(rotate(req)) } }',
        "class OwnerOnlyMixin { check(req) { if (req.user.role !== 'owner') throw new Denied() } }",
      ],
      claim: 'RotateView inherits the OwnerOnlyMixin check',
      line: 'src/keys.js:1',
      opposingQuote: 'class RotateView extends PlainView',
    },
    {
      name: 'an unfiltered "All" option read as a restricted one',
      source: [
        'export const rotate = (req, res) => res.json(rows(req.query.view))',
        "const rows = view => (view === 'All' ? keys : keys.filter(k => k.owner === view))",
      ],
      claim: 'the All option is limited to owners',
      line: 'src/keys.js:2',
      opposingQuote: "view === 'All' ? keys",
    },
  ]
  for (const { name, source, claim, opposingQuote, line } of cases)
    test(`CLEAN: ${name} is refuted from the cited lines and never judged`, async t => {
      const convicts = (violationCase: string) =>
        submits(
          argsOf(CONVICTS, {
            violationCase,
            citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
          }),
        )
      const replies = [
        convicts(claim),
        reports({ claim, opposingQuote, line }),
        convicts(claim),
        reports(),
      ]
      const r = await reviewed(t, replies, source)
      assert.deepEqual([r.outcomes, r.persisted], [{ 'abstain.span_claim_mismatch': 1 }, 0])
      assert.deepEqual([r.bodies.length, r.sentBack], [3, 1], 'the same call keeps its finding')
      const [, check] = r.bodies as [string, string]
      const wire = (text: string): string => JSON.stringify(text).slice(1, -1)
      for (const line of source) assert.ok(check.includes(wire(line)), 'the check reads the lines')
      assert.equal(r.reason, `${claim} -> ${line}: ${opposingQuote}`)
    })
})
