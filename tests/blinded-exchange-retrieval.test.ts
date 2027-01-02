/**
 * Rung 1 (<10s, `$0`, loopback only): a Tier 2 reviewer may read the recorded same-origin exchanges its case file leaves out.
 *   - blindness: only what the probe's own state may have seen is listed or read, under the case file's tokens and redaction;
 *   - a verdict repeated after a read is checked anew, and its check is shown what was read: a claim citing `r<n>` is held to
 *     its recorded bytes like one citing `x<n>`;
 *   - an undecided reviewer says where the fact it lacks would be found (`MissingFact`), and the abstain records it;
 *   - TP and CLEAN: the same live pass convicts on a restriction read there, and acquits on a grant read there.
 */
import {
  acquitsByPolicy,
  commitPolicyText,
  DISCLAIMS,
  TEXT_HELD,
  TEXT_REFUSED,
} from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { judgingRequestBytes } from '../src/server/orchestration/judging-money.ts'
import {
  DEFAULT_SHELL_INLINE_BYTES,
  MAX_SHELL_INLINE_BYTES,
} from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeFactCheckRead,
  executeFactCheckTool,
} from '../src/server/verify/policy-corroboration/fact-check-tools.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  NOTHING_OMITTED,
  omittedCatalogOf,
  omittedExchangeToolsOf,
  serveOmittedExchangeTool,
  type CaseOmittedExchange,
  type OmittedExchangeId,
  type OmittedExchangeTool,
} from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { packetOf } from '../src/server/verify/policy-corroboration/review-packet.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  withRetrievedExchanges,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { fitProbe } from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import { quotableTextsOf } from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import {
  decodeSubmitVerdict,
  exchangeCountsOf,
  submitVerdictRejectionText,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import { NOTHING_READ, offerOf } from './helpers/review-offer.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'

const LIST = 'list_recorded_exchanges'
const READ = 'read_recorded_exchange'

type Universe = NonNullable<KisFact['stateUniverse']>
const fork = (forkId: string): Universe => ({ kind: 'fork', forkId })
const [PROBED, FOREIGN] = [fork('fork-b'), fork('fork-a')]
const LIVE: Universe = { kind: 'canonical' }

const SECRET = 'vault-cookie-5b1e7c90aa'
const SCOPES = { memberScope: { limitedToUnits: true, units: ['unit-north'] } }
const gql = (operationName: string) => ({
  requestHeaders: { 'content-type': 'application/json', cookie: `sid=${SECRET}` },
  requestBody: {
    operationName,
    query: `query ${operationName} { memberScope { limitedToUnits units } }`,
    variables: {},
  },
})

const fact = (
  exchangeId: string,
  seq: number,
  who: string,
  call: readonly [method: string, path: string],
  status: number,
  { body = {}, ...over }: Partial<KisFact> & { readonly body?: unknown } = {},
): KisFact => ({
  ...{
    exchangeId,
    seq,
    origin: ORIGIN,
    method: call[0],
    path: call[1],
    requestHeaders: {},
    status,
  },
  ...{ actorPersona: who, actorTenant: 'org-a', actorRole: 'ROLE_SENTINEL', isAnonymous: false },
  ...{ stateUniverse: PROBED, responseBody: JSON.stringify(body), responseJson: body },
  ...over,
})

const PROBE = fact('hx-probe', 20, 'member_a', ['POST', '/records/item-42/grant'], 200, {
  body: { grant: { id: 'grant-7' } },
})
const SETUP = fact('hx-setup', 10, 'member_b', ['POST', '/records'], 201, {
  body: { id: 'item-42' },
})
/** Nothing in these ties them to the probe. */
const READABLE = [
  fact('hx-secret-admin-1', 5, 'member_a', ['POST', '/graphql'], 200, {
    ...gql('memberScopeList'),
    ...{ stateUniverse: LIVE, body: { ...SCOPES, session: SECRET } },
  }),
  fact('hx-other-2', 15, 'auditor_z', ['GET', '/units'], 403, { body: { error: 'forbidden' } }),
]
const UNREADABLE = [
  fact('hx-foreign-fork', 6, 'member_a', ['GET', '/foreign-fork'], 403, {
    ...{ stateUniverse: FOREIGN, body: { note: 'FOREIGN_FORK_SENTINEL' } },
  }),
  fact('hx-foreign-origin', 7, 'member_a', ['GET', '/foreign-origin'], 200, {
    ...{ origin: 'http://elsewhere.test', body: { note: 'FOREIGN_ORIGIN_SENTINEL' } },
  }),
]

const capsule = (runWide: readonly KisFact[]): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'REASON_SENTINEL', failedStage: 'STAGE_SENTINEL', policyPremise: null },
    ...{ facts: [SETUP, PROBE, ...runWide], personas: [], canaries: [] },
    claims: {
      ...{ probe: 'hx-probe', anchor: 'hx-setup', anonControls: [], controls: [] },
      ...{ transcript: ['hx-setup', 'hx-probe'] },
      priorRunGrants: runWide.map(f => f.exchangeId),
    },
    verdict: {
      ...{ confirmed: false, reasonCode: 'REASON_SENTINEL', rejectedBy: 'REJECT_SENTINEL' },
      reason: 'VERDICT_SENTINEL',
    },
  }) as KernelInputSnapshotV1

const docOf = (runWide: readonly KisFact[] = [...READABLE, ...UNREADABLE]): DefenseCaseDoc =>
  defenseCaseDocOf({
    lead: { method: 'POST', pathTemplate: '/records/{id}/grant' },
    snapshot: capsule(runWide),
    secrets: [{ value: SECRET, placeholder: '[redacted]' }],
    draw: hostDrawOf({ kind: 'seeded', seed: 7 }),
    observedDenials: [],
  })

/** Serves one call; `read` lists the exchanges it reported as read. */
function serve(
  doc: Pick<DefenseCaseDoc, 'omittedExchanges'>,
  name: OmittedExchangeTool['name'],
  args: unknown,
) {
  const read: OmittedExchangeId[] = []
  const raw = typeof args === 'string' ? args : JSON.stringify(args)
  return { text: serveOmittedExchangeTool(name, raw, doc, id => void read.push(id)), read }
}

const withText = (text: string, over: Partial<CaseOmittedExchange> = {}): CaseOmittedExchange => ({
  ...docOf().omittedExchanges[0]!,
  response: { kind: 'full', text },
  ...over,
})

describe('1. what is left out is read under the blinding of the case file', () => {
  test('only the probe origin and no foreign fork: each is counted, listed and named r1..rM', () => {
    const facts = reviewerFactsOf(capsule([...READABLE, ...UNREADABLE]))
    assert.deepEqual(
      facts.omittedFacts.map(f => [f.exchangeId, f.opId]),
      [
        ['hx-secret-admin-1', 'gql:query:memberScope'],
        ['hx-other-2', null],
      ],
    )
    const doc = docOf()
    assert.deepEqual(
      doc.omittedExchanges.map(r => [r.exchangeId, r.fork, r.afterStep, r.target]),
      [
        ['r1', 'live_target', 0, '/graphql#gql:query:memberScope'],
        ['r2', 'fork_1', 1, '/units'],
      ],
    )
    const { text, read } = serve(doc, LIST, {})
    assert.match(text, /^showing 1-2 of 2 matching \(2 omitted same-origin exchanges total\):\n/)
    assert.match(
      text,
      / r1 seq=5 after_step=#0 fork=live_target persona=P\d config_tenant=T1 POST /,
    )
    assert.deepEqual(read, [], 'a listed exchange is not a read one')
  })

  test('no secret, host id, role, judgment or foreign exchange reaches a reader', () => {
    const doc = docOf()
    const shown = [
      projectDefenseCaseFile(doc),
      JSON.stringify(doc),
      serve(doc, LIST, {}).text,
      ...['r1', 'r2'].map(exchangeId => serve(doc, READ, { exchangeId }).text),
    ].join('\n')
    assert.ok(shown.includes('unit-north'), 'the recorded answer itself is shown')
    const hidden = [SECRET, 'SENTINEL', 'hx-', 'member_a', 'auditor_z', 'org-a', 'fork-a']
    for (const word of [...hidden, 'fork-b', 'foreign', 'elsewhere', 'cookie'])
      assert.ok(!shown.includes(word), word)
  })

  test('the case file keeps every other byte, and counts them in one line', () => {
    const [bare, doc] = [docOf([]), docOf()]
    const [before, line, ...more] = projectDefenseCaseFile(doc).split('\n\nomitted same-origin ')
    assert.equal(before, projectDefenseCaseFile(bare))
    assert.match(line!, /^recorded exchanges: 2 not shown above \(/)
    assert.deepEqual([more.length, line!.includes('\n')], [0, false])
    assert.deepEqual(omittedExchangeToolsOf(bare), [], 'nothing left out offers no tool')
    assert.deepEqual(
      omittedExchangeToolsOf(doc).map(tool => tool.name),
      [LIST, READ],
    )
  })

  test('a persona seen only there gets its own neutral token', () => {
    const doc = docOf()
    const shown = new Set(doc.exchanges.map(r => r.party.persona))
    const [mine, other] = doc.omittedExchanges.map(r => r.party.persona)
    assert.ok(shown.has(mine!) && !shown.has(other!))
    assert.match(other!, /^P\d$/)
  })

  test('the brief is named by their bytes, and its first request is priced with the tools', () => {
    const named = (text: string) =>
      packetOf({ leadId: 'lead', ...omittedCatalogOf([withText(text)]) }).packetSha256
    assert.notEqual(named('a'), named('b'))
    assert.equal(named('a'), named('a'))
    const request = {
      ...{ system: '', caseFile: '' },
      verdictTool: { name: 'submit_verdict', description: '', parameters: {} },
    } as const
    const { omittedExchanges } = docOf()
    assert.ok(
      judgingRequestBytes({ ...request, omittedExchanges }) >
        judgingRequestBytes({ ...request, ...NOTHING_OMITTED }),
    )
  })
})

describe('2. both tools fail closed and page what they return', () => {
  const doc = docOf()
  for (const [name, args, why] of [
    [READ, { exchangeId: 'r3' }, /no omitted exchange is named "r3"; they are r1 to r2$/],
    [READ, { exchangeId: 'r0' }, /no omitted exchange/],
    [READ, { exchangeId: 'x1' }, /no omitted exchange/],
    [READ, { exchangeId: 'hx-other-2' }, /no omitted exchange/],
    [READ, {}, /exchangeId is missing/],
    [READ, { exchangeId: 'r1', side: 'all' }, /side must be one of both, request, response/],
    [READ, { exchangeId: 'r1', maxChars: 0 }, /maxChars must be an integer from 1/],
    [READ, '{"exchangeId":', /arguments are not JSON/],
    [LIST, { role: 'admin' }, /unknown argument role/],
    [LIST, { party: 7 }, /party must be a non-empty string/],
    [LIST, [], /arguments are not an object/],
  ] as const)
    test(`${name} ${JSON.stringify(args)} reads nothing and says why`, () => {
      const { text, read } = serve(doc, name, args)
      assert.match(text, new RegExp(`^${name} read nothing: `))
      assert.match(text, why)
      assert.deepEqual(read, [])
    })

  test('the filters select by method, target, party and status', () => {
    const party = doc.omittedExchanges[1]!.party.persona
    for (const [filter, id] of [
      [{ method: 'post' }, 'r1'],
      [{ pathContains: 'memberScope' }, 'r1'],
      [{ party }, 'r2'],
      [{ status: 403 }, 'r2'],
      [{ offset: 1 }, 'r2'],
      [{ limit: 1 }, 'r1'],
    ] as const) {
      const [, ...rows] = serve(doc, LIST, filter).text.split('\n')
      assert.deepEqual(
        rows.map(row => row.trim().split(' ')[0]),
        [id],
        JSON.stringify(filter),
      )
    }
    assert.match(serve(doc, LIST, { status: 500 }).text, /^showing none of 0 matching/)
  })

  test('a long list is paged by one inline reply, and every row is reached', () => {
    const many = omittedCatalogOf(
      Array.from({ length: 400 }, (_, i) => withText('', { exchangeId: `r${i + 1}` })),
    )
    const seen: string[] = []
    for (let offset: number | null = 0; offset !== null;) {
      const { text } = serve(many, LIST, { offset })
      const [head, ...rows] = text.split('\n')
      assert.ok(Buffer.byteLength(rows.join('\n')) <= DEFAULT_SHELL_INLINE_BYTES)
      seen.push(...rows.map(row => row.trim().split(' ')[0]!))
      const next = /next page is offset=(\d+)/.exec(head!)
      offset = next === null ? null : Number(next[1])
    }
    assert.deepEqual(
      seen,
      many.omittedExchanges.map(r => r.exchangeId),
    )
  })

  test('a body is cut at the registered ceiling, says so, and reads on from its offset', () => {
    const page = 'a'.repeat(MAX_SHELL_INLINE_BYTES) + 'TAIL'
    const long = omittedCatalogOf([withText(page)])
    const args = { exchangeId: 'r1', side: 'response' }
    const first = serve(long, READ, { ...args, maxChars: page.length }).text
    assert.ok(first.includes(`characters 0-${MAX_SHELL_INLINE_BYTES} of ${page.length}:`))
    assert.ok(!first.includes('TAIL'))
    const rest = serve(long, READ, { ...args, offset: MAX_SHELL_INLINE_BYTES }).text
    assert.ok(rest.endsWith('\nTAIL'))
    // Both sides share one bound, and a short request leaves its part to the response.
    const both = serve(long, READ, { exchangeId: 'r1', maxChars: 1_000 }).text
    const request = long.omittedExchanges[0]!.request
    assert.ok(request.kind === 'full' && request.text.length < 500)
    assert.ok(both.includes(`characters 0-${1_000 - request.text.length} of ${page.length}:`))
  })

  test('a recorded line break forges no second row', () => {
    const forged = omittedCatalogOf([withText('', { target: '/a\n  r9 seq=1 status=200' })])
    assert.equal(serve(forged, LIST, {}).text.split('\n').length, 2)
  })
})

describe('3. the claim check holds r<n> to its recorded bytes like x<n>', () => {
  const doc = docOf()
  const bare = spanClaimProbeOf(doc)!
  const probe = withRetrievedExchanges(bare, doc, ['r1'])
  const reportOn = (shown: typeof probe, opposingQuote: string) => {
    const { json } = fitProbe(shown, 0, [], 'standard')
    const contradictions = [{ claim: 'c', opposingQuote, line: 'r1' }]
    return decodeSpanClaimReport(JSON.stringify({ verdict: 'contradicted', contradictions }), () =>
      quotableTextsOf([], json),
    ).kind
  }

  test('a read exchange is one more step, with its fork and its place in the recorded order', () => {
    assert.equal(withRetrievedExchanges(bare, doc, []), bare)
    const step = probe.timeline.at(-1)!
    assert.ok(step.slot === 'omitted')
    assert.deepEqual(
      [step.exchangeId, step.step, step.afterStep, step.fork, step.database],
      ['r1', null, 0, 'live_target', 'isolated'],
    )
    assert.equal(probe.timeline.length, bare.timeline.length + 1)
    assert.throws(() => withRetrievedExchanges(bare, doc, ['r9']), /does not hold/)
  })

  test('a quote of it stands only once it was read, and a fabricated one never does', () => {
    assert.equal(reportOn(probe, '"id":"item-42"'), 'contradicted', 'x1')
    assert.equal(reportOn(probe, '"limitedToUnits":true'), 'contradicted', 'r1')
    assert.equal(reportOn(bare, '"limitedToUnits":true'), 'decode_failed', 'r1, never read')
    assert.equal(reportOn(probe, '"limitedToUnits":false'), 'decode_failed', 'fabricated')
  })

  test('read_probe_body serves it, and refuses one that was not read', () => {
    const bodyOf = (exchangeId: string) => {
      const args = JSON.stringify({ exchangeId, side: 'response', offset: 0, maxChars: 4_000 })
      const decoded = decodeFactCheckRead('read_probe_body', args)
      assert.ok(decoded.kind === 'read')
      return executeFactCheckTool(decoded.call, { ...NOTHING_READ(), probe })
    }
    assert.ok(bodyOf('r1').text.includes('unit-north') && bodyOf('x1').text.includes('item-42'))
    const unread = bodyOf('r2')
    assert.ok(!unread.ok && unread.error.includes('records no exchange r2'))
  })

  test('a long one is shortened before the exchanges the claim rests on', () => {
    const long = omittedCatalogOf([withText('b'.repeat(2_000_000))])
    const fitted = fitProbe(withRetrievedExchanges(bare, long, ['r1']), 0, [], 'standard')
    assert.ok(fitted.kind === 'bodies_cut')
    assert.ok(fitted.json.includes('item-42'))
  })
})

const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
const argsOf = (patch: object) => {
  assert.ok(ACQUITS.kind === 'submitted')
  return { ...(ACQUITS.args as object), ...patch }
}

describe('4. an undecided reviewer says where its missing fact would be found', () => {
  const offer = { ...offerOf(LABELS), ...exchangeCountsOf(docOf()) }
  const decode = (missingFact: unknown, label = 'INSUFFICIENT_EVIDENCE') =>
    decodeSubmitVerdict(argsOf({ label, missingFact }), offer)

  test('the offer counts the exchanges shown and left out', () => {
    assert.deepEqual([offer.timelineCount, offer.omittedCount], [2, 2])
  })

  test('every kind decodes, and a left-out fact is none', () => {
    for (const [sent, fact] of [
      [
        { kind: 'unrecorded', detail: ' its role ' },
        { kind: 'unrecorded', detail: 'its role' },
      ],
      [{ kind: 'source_fact', detail: 'the policy service' }, null],
      [{ kind: 'recorded_exchange', detail: 'the cut part', exchangeId: 'x2' }, null],
      [{ kind: 'recorded_exchange', detail: 'the units', exchangeId: 'r2' }, null],
      [
        { kind: 'recorded_exchange', detail: 'the units' },
        { kind: 'recorded_exchange', detail: 'the units', exchangeId: null },
      ],
    ] as const) {
      const parse = decode(sent)
      assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
      assert.deepEqual(parse.reply.missingFact, fact ?? sent)
    }
    for (const none of [undefined, null]) {
      const parse = decode(none)
      assert.ok(parse.kind === 'parsed' && parse.reply.missingFact === null)
    }
  })

  test('anything else is sent back with the rule it breaks', () => {
    for (const [sent, why] of [
      ['its role', /string is no object/],
      [{ kind: 'unknown', detail: 'd' }, /unknown kind "unknown"/],
      [{ kind: 'unrecorded', detail: '  ' }, /detail is blank/],
      [{ kind: 'unrecorded' }, /detail is blank/],
      [{ kind: 'unrecorded', detail: 'd', exchangeId: 'x1' }, /stands beside kind unrecorded/],
      [{ kind: 'source_fact', detail: 'd', note: 'n' }, /unexpected key note/],
      ...['r3', 'r999', 'x3', 'x0', 'x01', 'r', 'hx-probe'].map(
        exchangeId =>
          [{ kind: 'recorded_exchange', detail: 'd', exchangeId }, /names no exchange/] as const,
      ),
    ] as const) {
      const parse = decode(sent)
      assert.ok(parse.kind === 'malformed', JSON.stringify(sent))
      assert.equal(parse.reason, 'missing_fact_malformed')
      assert.match(parse.detail, why)
      assert.match(submitVerdictRejectionText(parse, offer), /missingFact must be \{"kind"/)
    }
  })

  test('no other label is rejected for what it puts there', () => {
    const parse = decode('free text', 'INTENTIONALLY_OPEN_OR_UNSPECIFIED')
    assert.ok(parse.kind === 'parsed' && parse.reply.missingFact === null)
  })
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (patch: object) => call('submit_verdict', argsOf(patch))
const convicts = (violationCase: string) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), violationCase })
}
const LISTS = call(LIST, { pathContains: 'scope' })
const READS = call(READ, { exchangeId: 'r1' })
const CITES_R1 = convicts(
  'r1 states limitedToUnits true for this actor, and the handler has no check.',
)

/** A run closed for real, over the provider transport, whose capsule holds one exchange nothing ties to its probe. */
async function reviewed(t: TestContext, body: object, script: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  commitPolicyText(s)
  const base = stripped()
  const probe = base.facts.find(f => f.exchangeId === base.claims.probe)!
  const earlier: KisFact = {
    ...{ exchangeId: 'hx-earlier', seq: 0, origin: probe.origin, method: 'GET', path: '/scope' },
    ...{ requestHeaders: {}, status: 200, isAnonymous: false },
    ...{ actorPersona: probe.actorPersona, actorTenant: probe.actorTenant },
    ...{ responseBody: JSON.stringify(body), responseJson: body },
  }
  s.seal({
    ...base,
    facts: [...base.facts, earlier],
    claims: { ...base.claims, priorRunGrants: [earlier.exchangeId] },
  })
  const { bodies, profile } = await modelServer(t, script)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage
    .eventsAfter(s.runId, 0)
    .find(e => e.kind === 'policy.tier2_judged.settled')
  return {
    bodies,
    outcomes: settled?.detail['outcomes'],
    abstained: s.abstained().at(-1)?.detail,
  }
}

describe('5. the live pass: a reviewer reads what was left out', () => {
  test('TP: a conviction that cites the restriction it read is judged', async t => {
    const r = await reviewed(t, SCOPES, [LISTS, READS, CITES_R1])
    assert.deepEqual([r.outcomes, r.bodies.length], [{ judged: 1 }, 3])
    const [first, listed, read] = r.bodies
    assert.ok(first!.includes(LIST) && first!.includes(READ))
    assert.ok(!first!.includes('unit-north') && !listed!.includes('unit-north'))
    assert.ok(listed!.includes('showing 1-1 of 1 matching'))
    assert.ok(read!.includes('unit-north'))
  })

  const acquitsCitingR1 = call(
    'submit_verdict',
    acquitsByPolicy({ steelmanDefense: 'r1 states limitedToUnits true for this actor.' })
      .args as object,
  )
  const UNESTABLISHED = call(SPAN_CLAIM_TOOL_NAME, {
    verdict: 'not_established',
    unestablished: [{ claim: 'r1 limits this actor', evidence: 'no step named r1' }],
  })

  test('the check of an acquittal sees the exchange its reviewer read, and no other', async t => {
    const run = (script: Parameters<typeof reviewed>[2]) => reviewed(t, SCOPES, script)
    const read = await run([READS, acquitsCitingR1, call(SPAN_CLAIM_TOOL_NAME, DISCLAIMS)])
    assert.deepEqual([read.outcomes, read.bodies.length], [TEXT_HELD, 3])
    assert.ok(read.bodies[2]!.includes('unit-north') && read.bodies[2]!.includes('afterStep'))
    const unread = await run([acquitsCitingR1, UNESTABLISHED, acquitsCitingR1])
    assert.deepEqual([unread.outcomes, unread.bodies.length], [TEXT_REFUSED, 3])
    assert.ok(!unread.bodies[1]!.includes('unit-north'))
  })

  test('CLEAN: a legitimate grant read there acquits, with no finding', async t => {
    const grant = { settings: { membersMayRotate: true } }
    const acquits = submits({ steelmanDefense: 'r1 shows that members may rotate keys.' })
    const r = await reviewed(t, grant, [LISTS, READS, acquits])
    assert.deepEqual(r.outcomes, { 'abstain.label_intentionally_open': 1 })
    assert.ok(r.bodies[2]!.includes('membersMayRotate'))
    assert.deepEqual(
      [r.abstained?.['omittedExchangeCount'], r.abstained?.['retrievedExchangeIds']],
      [1, ['r1']],
    )
  })

  test('an undecided review records the typed fact, what was left out and what was read', async t => {
    const missingFact = {
      kind: 'unrecorded',
      detail: 'No exchange states the units of this actor.',
    }
    const hedge = submits({ label: 'INSUFFICIENT_EVIDENCE', missingFact, citations: [] })
    const r = await reviewed(t, {}, [READS, hedge])
    assert.deepEqual(r.outcomes, { 'abstain.label_insufficient_evidence': 1 })
    assert.deepEqual(r.abstained?.['missingFact'], missingFact)
    assert.deepEqual(r.abstained?.['retrievedExchangeIds'], ['r1'])
  })
})
