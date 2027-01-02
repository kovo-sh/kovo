/**
 * Rung 1 (<5s, `$0`): the four findings of the span-claim check, one per decoded report, and which fork each recorded
 * exchange ran on. What each finding allows an acquittal is `sp-gap1-w1-t2-policy-disclaimer.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { factCheckSchema } from '../src/server/observability/post-loop-verdict-records.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { forkLabelsOf } from '../src/server/verify/policy-corroboration/case-fork-label.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  POLICY_DISCLAIMER_SYSTEM_PROMPT,
  policyDisclaimerPromptOf,
} from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  decodeSpanClaimReport,
  spanClaimProbeOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { stripped } from './helpers/close-scan.ts'
import { disclaimerInputOf } from './helpers/disclaimer-review.ts'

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
})

describe('2. every recorded exchange names the fork it ran on', () => {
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

    const message = policyDisclaimerPromptOf(
      disclaimerInputOf({ review: { kind: 'sealed_effect', probe } }),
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

  test('the check is told how to read a fork', () => {
    const flat = (text: string): string => text.replace(/\s+/g, ' ')
    const prompt = flat(POLICY_DISCLAIMER_SYSTEM_PROMPT)
    assert.ok(prompt.includes('Exchanges on different forks are separate'))
  })
})
