/**
 * Rung 1 (<5s, `$0`, loopback only): the four findings of the span-claim check, and what each one still allows.
 *   - `contradicted` (a listed contradiction that quotes the evidence, whatever the verdict), `not_established`: back to the reviewer
 *     once, then the whole check again;
 *   - `decode_failed`: the check alone is asked again, at most twice.
 * Only `consistent` convicts. The check also reads which fork each recorded exchange ran on.
 * Whether the live model picks the right verdict is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import { spanClaimEndOf } from '../scripts/lib/tier2-span-claim-end.mts'
import { factCheckSchema } from '../src/server/observability/post-loop-verdict-records.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type {
  AttorneyInvocation,
  AttorneyPort,
  VerdictCorrection,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { forkLabelsOf } from '../src/server/verify/policy-corroboration/case-fork-label.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimPromptOf,
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { Tier2Assessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import { assertNever } from '../src/shared/run-status.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import {
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  verdict,
} from './helpers/post-loop-close.ts'
import { withEnv } from './helpers/with-env.ts'

type Kind = SpanClaimFinding['kind']

const ENTRY = { claim: 'the list handler has no role check', evidence: '2| req.user.role' }
const LINE = `${ENTRY.claim} -> ${ENTRY.evidence}`
const REFUTED = { claim: ENTRY.claim, opposingQuote: 'req.user.role', line: 'src/keys.js:2' }
const REFUTED_LINE = `${REFUTED.claim} -> ${REFUTED.line}: ${REFUTED.opposingQuote}`
const CONSISTENT = { verdict: 'consistent' }
const CONTRADICTED = { verdict: 'contradicted', contradictions: [REFUTED] }
/** Off the union: the schema cannot state it, but a model may still send it. */
const SELF_INCONSISTENT = { verdict: 'consistent', contradictions: [REFUTED] }
const NOT_ESTABLISHED = { verdict: 'not_established', unestablished: [ENTRY] }
const UNKNOWN_VERDICT = { verdict: 'maybe' }

const decoded = (report: unknown) =>
  decodeSpanClaimReport(typeof report === 'string' ? report : JSON.stringify(report), () => [
    'if (req.user.role) next()',
  ])

/** The whole policy, restated: a fifth finding does not compile here. */
function allowedBy(kind: Kind): { readonly checks: number; readonly sentBack: number } {
  switch (kind) {
    case 'consistent':
      return { checks: 1, sentBack: 0 }
    case 'contradicted':
    case 'not_established':
      return { checks: 2, sentBack: 1 }
    case 'decode_failed':
      return { checks: 3, sentBack: 0 }
    default:
      return assertNever(kind, 'SpanClaimFinding')
  }
}

describe('1. one report decodes to one finding', () => {
  test('each verdict, with its detail', () => {
    assert.deepEqual(decoded(CONSISTENT), { kind: 'consistent' })
    assert.deepEqual(decoded({ ...CONSISTENT, unestablished: [] }), { kind: 'consistent' })
    assert.deepEqual(decoded(CONTRADICTED), { kind: 'contradicted', detail: REFUTED_LINE })
    assert.deepEqual(decoded(NOT_ESTABLISHED), { kind: 'not_established', detail: LINE })
  })

  test('a listed contradiction is contradicted under any verdict, and its text is kept', () => {
    for (const verdict of ['consistent', 'not_established', 'contradicted', 'maybe', null])
      for (const [contradictions, detail] of [
        [[REFUTED], REFUTED_LINE],
        [[REFUTED, REFUTED], `${REFUTED_LINE}; ${REFUTED_LINE}`],
      ] as const)
        assert.deepEqual(decoded({ contradictions, verdict }), { kind: 'contradicted', detail })
    // One that lists none names no evidence at all: it is asked again, never sent to the reviewer.
    for (const empty of [
      { contradictions: [], verdict: 'contradicted' },
      { verdict: 'contradicted' },
    ])
      assert.equal(decoded(empty).kind, 'decode_failed')
  })

  test('CLEAN: a contradiction that quotes the evidence stands, whatever is listed beside it', () => {
    const unheld = { ...REFUTED, claim: 'other', opposingQuote: 'members may rotate' }
    for (const verdict of ['consistent', 'not_established', 'contradicted', 'maybe', null])
      for (const beside of [unheld, 'x', ENTRY, { ...REFUTED, extra: 1 }])
        for (const contradictions of [
          [REFUTED, beside],
          [beside, REFUTED],
        ])
          assert.deepEqual(
            decoded({ contradictions, verdict }),
            { kind: 'contradicted', detail: REFUTED_LINE },
            JSON.stringify(contradictions),
          )
  })

  test('decode_failed: only entries that are not full, or quote no evidence, under any verdict', () => {
    for (const verdict of ['consistent', 'not_established', 'contradicted', 'maybe', null])
      for (const contradictions of [
        ['x'],
        [ENTRY],
        REFUTED,
        [{ ...REFUTED, opposingQuote: 'members may rotate' }],
        [ENTRY, { ...REFUTED, opposingQuote: 'members may rotate' }],
        [{ ...REFUTED, opposingQuote: '' }],
      ])
        assert.equal(decoded({ contradictions, verdict }).kind, 'decode_failed')
  })

  test('decode_failed: no JSON object, an extra key, a malformed list, an unknown verdict', () => {
    for (const report of [
      '{"contradictions": [], "verdict": "consis',
      '[]',
      { ...CONSISTENT, note: 'x' },
      { contradictions: 'none', verdict: 'consistent' },
      { contradictions: [] },
      { contradictions: {}, verdict: 'consistent' },
      { ...NOT_ESTABLISHED, unestablished: ['x'] },
      UNKNOWN_VERDICT,
    ])
      assert.equal(decoded(report).kind, 'decode_failed', JSON.stringify(report))
  })

  test('CLEAN: a quoted contradiction outranks every other fault of the call, so it is never asked again', () => {
    for (const [report, kind] of [
      [{ ...CONTRADICTED, note: 'x' }, 'contradicted'],
      [{ ...CONTRADICTED, unestablished: [ENTRY] }, 'contradicted'],
      [{ ...SELF_INCONSISTENT, note: 'x' }, 'contradicted'],
      [{ ...NOT_ESTABLISHED, contradictions: [REFUTED] }, 'contradicted'],
      [{ ...UNKNOWN_VERDICT, contradictions: [REFUTED] }, 'contradicted'],
      [{ contradictions: [REFUTED] }, 'contradicted'],
    ] as const)
      assert.equal(decoded(report).kind, kind, JSON.stringify(report))
  })

  test('CLEAN: a consistent report that lists an unestablished claim never convicts', () => {
    const report = { ...CONSISTENT, unestablished: [ENTRY] }
    assert.deepEqual(decoded(report), { kind: 'not_established', detail: LINE })
  })

  test('the run timeline stores every finding, and still reads one of an older run', () => {
    for (const report of [CONSISTENT, CONTRADICTED, SELF_INCONSISTENT, NOT_ESTABLISHED, 'x'])
      assert.deepEqual(factCheckSchema.parse(decoded(report)), decoded(report))
    for (const kind of ['unverifiable', 'self_inconsistent'])
      assert.equal(factCheckSchema.parse({ kind, detail: 'd' }).kind, kind)
  })

  test('the stratified eval convicts on consistent alone', () => {
    const settled = { tier: 'judged' } as Tier2Assessment
    const answers = [CONSISTENT, CONTRADICTED, NOT_ESTABLISHED, SELF_INCONSISTENT, 'x'].map(
      report => spanClaimEndOf(decoded(report), settled).answer,
    )
    assert.deepEqual(answers, ['convicted', 'acquitted', 'acquitted', 'acquitted', 'unanswered'])
  })
})

const reply = (name: string, args: Record<string, unknown>) => ({
  ...{ text: '', calls: [{ name, arguments: args }] },
})
const submits = (invocation: AttorneyInvocation) => {
  assert.ok(invocation.kind === 'submitted')
  return reply('submit_verdict', invocation.args as Record<string, unknown>)
}
const convicts = (violationCase: string): AttorneyInvocation => {
  assert.ok(CONVICTS.kind === 'submitted')
  return verdict({ ...(CONVICTS.args as object), violationCase })
}
const FIRST = convicts('The list handler has no role check.')
const CORRECTED = convicts('The rotate handler has no role check.')
const LATER = convicts('Rotation is open to every member.')
const checked = (report: Record<string, unknown>) => reply(SPAN_CLAIM_TOOL_NAME, report)

const endOf = (s: Awaited<ReturnType<typeof closeScan>>, trace: { get(name: string): number }) => {
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const count = (name: string): number => trace.get(`policy.review.${name}`) ?? 0
  return {
    outcomes: settled?.detail['outcomes'],
    abstained: s.storage
      .eventsAfter(s.runId, 0)
      .filter(e => e.kind === TIER2_JUDGED_EVENT.leadAbstained)
      .map(({ detail }) => [detail['reason'], detail['detail']]),
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
    sentBack: count('span_claim.sent_back'),
    retried: count('insufficient.retried'),
    count,
  }
}

/** One run closed for real over the provider transport; the loopback model answers with `replies` in order. */
async function reviewed(t: TestContext, replies: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const { count, ...end } = endOf(s, session.graph.trace as { get(name: string): number })
  return { ...end, bodies, count }
}

const REAL_CLOSE = '2. what each finding still allows, over the real close and provider transport'
/**
 * Every run owns its data dir, store, repo, loopback server and session, so one goes on while another waits for its
 * `git` children. The two opt-ins each run sets are held for the whole group: a run that ends first restores the same
 * values the others still need.
 */
const SIDE_BY_SIDE = { concurrency: true }

describe(REAL_CLOSE, SIDE_BY_SIDE, () => {
  let env: Disposable
  before(() => {
    env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  })
  after(() => env[Symbol.dispose]())

  test('consistent: final after one check call', async t => {
    const r = await reviewed(t, [
      ...[submits(FIRST), checked(CONSISTENT), submits(CORRECTED), checked(CONSISTENT)],
    ])
    const { checks, sentBack } = allowedBy('consistent')
    assert.deepEqual([r.outcomes, r.sentBack, r.retried], [{ judged: 1 }, sentBack, 0])
    assert.deepEqual([r.bodies.length, r.persisted], [1 + checks, 1])
    assert.equal(r.count('span_claim.consistent'), 1)
  })

  const SENT_BACK = [
    ['not_established', NOT_ESTABLISHED, 'span_claim_not_established'],
    ['contradicted', CONTRADICTED, 'span_claim_mismatch'],
    // A contradiction listed beside any other verdict.
    ['contradicted', SELF_INCONSISTENT, 'span_claim_mismatch'],
    ['contradicted', { ...NOT_ESTABLISHED, contradictions: [REFUTED] }, 'span_claim_mismatch'],
    ['contradicted', { ...UNKNOWN_VERDICT, contradictions: [REFUTED] }, 'span_claim_mismatch'],
  ] as const
  /** The finding's text as a request body carries it. */
  const quoted = (report: unknown): string => {
    const finding = decoded(report)
    assert.ok(finding.kind !== 'consistent')
    return JSON.stringify(finding.detail).slice(1, -1)
  }
  for (const [kind, report, rejection] of SENT_BACK)
    test(`TP ${kind} (${JSON.stringify(report)}): sent back once, and the corrected call passes the whole check`, async t => {
      const r = await reviewed(t, [
        ...[submits(FIRST), checked(report), submits(CORRECTED), checked(CONSISTENT)],
      ])
      assert.deepEqual([r.outcomes, r.persisted, r.sentBack], [{ judged: 1 }, 1, 1])
      assert.equal(r.bodies.length, 2 + allowedBy(kind).checks)
      assert.equal(r.count(`span_claim.${kind}`), 1)
      const [, , corrected, rechecked] = r.bodies as [string, string, string, string]
      assert.ok(corrected.includes(`rejected (${rejection})`))
      assert.ok(corrected.includes(quoted(report)) && corrected.includes('CLAIM UNDER REVIEW'))
      assert.ok(rechecked.includes('CITED SPANS') && !rechecked.includes(quoted(report)))
    })

  for (const [kind, report] of SENT_BACK)
    test(`CLEAN ${kind} (${JSON.stringify(report)}): the re-check withholds on any other finding, with no second send-back`, async t => {
      for (const [again, reason, checks] of [
        [NOT_ESTABLISHED, 'span_claim_not_established', 2],
        [CONTRADICTED, 'span_claim_mismatch', 2],
        [SELF_INCONSISTENT, 'span_claim_mismatch', 2],
        // The check's own two retries, still nothing to the reviewer.
        [UNKNOWN_VERDICT, 'span_claim_decode_failed', 4],
      ] as const) {
        const rest = Array.from({ length: checks - 1 }, () => checked(again))
        const r = await reviewed(t, [
          ...[submits(FIRST), checked(report), submits(CORRECTED), ...rest],
          ...[submits(FIRST), checked(CONSISTENT)],
        ])
        const got = [r.outcomes, r.persisted, r.sentBack, r.retried, r.bodies.length]
        assert.deepEqual(got, [{ [`abstain.${reason}`]: 1 }, 0, 1, 0, 2 + checks], reason)
        const finding = decoded(again)
        assert.ok(finding.kind !== 'consistent')
        assert.deepEqual(
          r.abstained,
          [[reason, finding.detail]],
          'the lead keeps the exact finding',
        )
      }
    })

  test('decode_failed: at most two more check calls, never the reviewer', async t => {
    const kept = await reviewed(t, [
      ...[submits(FIRST), checked(UNKNOWN_VERDICT), checked(CONSISTENT)],
    ])
    assert.deepEqual([kept.outcomes, kept.sentBack, kept.bodies.length], [{ judged: 1 }, 0, 3])
    const lost = await reviewed(t, [
      ...[submits(FIRST), checked(UNKNOWN_VERDICT), checked(UNKNOWN_VERDICT)],
      checked(UNKNOWN_VERDICT),
      ...[checked(CONSISTENT), submits(CORRECTED), checked(CONSISTENT)],
    ])
    const { checks, sentBack } = allowedBy('decode_failed')
    assert.deepEqual(
      [lost.outcomes, lost.persisted, lost.sentBack, lost.retried, lost.bodies.length],
      [{ 'abstain.span_claim_decode_failed': 1 }, 0, sentBack, 0, 1 + checks],
    )
  })
})

test('CLEAN: nothing a conversation submits after a refuted conviction replaces it', async t => {
  for (const kind of ['contradicted', 'not_established'] as const)
    for (const later of [LATER, ACQUITS]) {
      const reason = kind === 'contradicted' ? 'span_claim_mismatch' : 'span_claim_not_established'
      const s = await closeScan(t)
      s.seal(stripped())
      const session = s.open()
      let conversations = 0
      let checks = 0
      // A port that keeps going although the conversation may end.
      const argue = async (
        _brief: unknown,
        _signal: AbortSignal,
        correctionOf?: VerdictCorrection,
      ): Promise<AttorneyInvocation> => {
        conversations += 1
        assert.ok(correctionOf !== undefined && FIRST.kind === 'submitted')
        const correction = await correctionOf(FIRST.args)
        assert.ok(correction?.includes(`rejected (${reason})`))
        assert.ok(CORRECTED.kind === 'submitted')
        assert.equal(await correctionOf(CORRECTED.args), null, 'never sent back twice')
        assert.ok(later.kind === 'submitted')
        assert.equal(await correctionOf(later.args), null)
        return later
      }
      const spanClaims: AttorneyPort['spanClaims'] = {
        verify: async () => {
          checks += 1
          return checks <= allowedBy(kind).checks ? { kind, detail: 'why' } : { kind: 'consistent' }
        },
      }
      await close(s, scripted(argue, spanClaims), { session })
      const r = endOf(s, session.graph.trace as { get(name: string): number })
      assert.deepEqual([r.outcomes, r.persisted], [{ [`abstain.${reason}`]: 1 }, 0])
      const allowed = allowedBy(kind)
      assert.deepEqual([conversations, checks, r.sentBack], [1, allowed.checks, allowed.sentBack])
    }
})

describe('3. every recorded exchange names the fork it ran on', () => {
  const FORK_ID = 'member-lab-fork-7'
  const fork = (forkId: string): StateUniverse => ({ kind: 'fork', forkId })
  const LIVE: StateUniverse = { kind: 'canonical' }

  /** The probe ran on one fork, the exchange before it on another, and every other exchange on the live target. */
  function shown() {
    const base = stripped()
    const probeAt = base.facts.findIndex(f => f.exchangeId === base.claims.probe)
    const otherAt = probeAt === 0 ? 1 : probeAt - 1
    const universeAt = (i: number): StateUniverse =>
      i === probeAt ? fork(FORK_ID) : i === otherAt ? fork('fork-b') : LIVE
    const snapshot = {
      ...base,
      facts: base.facts.map((f, i) => ({ ...f, stateUniverse: universeAt(i) })),
    }
    const probe = snapshot.facts[probeAt]!
    const side = (persona: string, status: number, universe: StateUniverse) => ({
      persona: { handle: persona, tenantRef: 'tenant-a' },
      path: '/api/orgs/org-a/keys-area',
      ...{ status, universe },
    })
    const doc = defenseCaseDocOf({
      lead: { method: probe.method, pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
      snapshot,
      observedDenials: [
        {
          ...{ kind: 'object_denial', method: 'GET', routeTemplate: '/api/orgs/{orgId}/keys-area' },
          refused: side(probe.actorPersona!, 403, fork(FORK_ID)),
          served: side('someone-else', 200, LIVE),
        },
      ],
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    })
    return { doc, probe: spanClaimProbeOf(doc)! }
  }

  test('TP: the same fork gets one label, another fork another, and the host fork id is never shown', () => {
    const { doc, probe } = shown()
    assert.match(probe.fork, /^fork_\d+$/)
    const own = probe.timeline.find(s => s.slot === 'probe')!
    assert.equal(own.fork, probe.fork)
    const labels = new Set(probe.timeline.map(s => s.fork))
    assert.equal([...labels].filter(l => l.startsWith('fork_')).length, 2, 'two forks, two labels')
    assert.equal(labels.has('live_target'), probe.timeline.length > 2)

    const message = spanClaimPromptOf(
      {
        ...{ review: { kind: 'sealed_effect', probe }, citedSpans: [] },
        ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'none' },
        ...{ executedBranchData: 'tenant_private_or_state_change' },
        ...{ executedBranchPolicy: 'restricted_or_bypassed' },
        ...{ restrictionBasis: 'same_entity_read_restricted' },
        ...{ requirementBasis: 'executable_production_code', effectDataClass: 'metadata' },
        readImpact: 'settled_by_wire',
      },
      'standard',
    ).user
    // The top-level probe and every step carry one.
    assert.ok(message.split('"fork": ').length > probe.timeline.length + 1)
    for (const text of [message, projectDefenseCaseFile(doc)])
      assert.ok(!text.includes(FORK_ID), 'a host id can carry a label')
    assert.ok(!projectDefenseCaseFile(doc).includes('fork_'), 'the case file is unchanged')
  })

  test('both sides of a denial are labelled like the timeline', () => {
    const { probe } = shown()
    const denials = [...probe.probedObjectDenials, ...probe.probedObjectNotFound]
    assert.equal(denials.length, 1)
    for (const { refused, served } of denials) {
      assert.equal(refused.fork, probe.fork)
      assert.ok(served !== 'none' && served.fork === 'live_target')
    }
  })

  test('labels: numbered as first asked; an empty or missing fork id attests nothing', () => {
    const labelOf = forkLabelsOf()
    assert.deepEqual(
      [LIVE, fork('b'), fork('a'), fork('b'), fork(''), { kind: 'unattested' } as const].map(
        labelOf,
      ),
      ['live_target', 'fork_1', 'fork_2', 'fork_1', 'unattested', 'unattested'],
    )
  })

  test('the check is told how to read a fork, and when a claim is only not established', () => {
    const flat = (text: string): string => text.replace(/\s+/g, ' ')
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    assert.ok(prompt.includes('Exchanges on different forks are separate'))
    assert.ok(prompt.includes('Report not_established, never contradicted, when nothing refutes'))
    assert.ok(prompt.includes('any contradiction makes the verdict contradicted'))
  })
})
