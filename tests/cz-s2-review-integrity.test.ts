/**
 * Hermetic, `$0`: three rules the host holds a Tier 2 review to, whatever its models say.
 *   1. A conviction on a read carries a verified quote of the restricted data it disclosed. A navigation menu has none.
 *   2. A conviction on a write to the actor's own record names a verified defect, so no export calls it cross-user access.
 *   3. Two cases are one resource by the declared routes their probes ran on, so an opaque id hides no sibling.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildJudgedLeadExportRecord } from '../src/server/app/export/leads-export.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { repoPath } from './helpers/branded-seams.ts'
import type { CaseBody } from '../src/server/verify/policy-corroboration/blindness.ts'
import { routedCaseLeadOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  OWN_RECORD_DEFECT_QUESTION,
  writtenRecordOwnerOf,
} from '../src/server/verify/policy-corroboration/own-record-defect.ts'
import {
  READ_IMPACT_QUESTION,
  readImpactOf,
} from '../src/server/verify/policy-corroboration/read-impact.ts'
import {
  caseRouteOf,
  sameResourceSiblingsOf,
} from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import {
  spanClaimPromptOf,
  type ConvictionClaims,
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
  type SubmitVerdictRejection,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { LiveEffectWitness } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type LabelPermutation,
  type SettleInput,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  BARE_PROBE,
  bothRoles,
  LIVE_EFFECT,
  NOTHING_READ,
  offerOf,
  WRITE_PREMISE,
} from './helpers/review-offer.ts'

const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
const READ_PREMISE: ReviewPremise = {
  ...WRITE_PREMISE,
  operation: { kind: 'decoded', effect: 'read' },
}
const SAME_OPERATION = 'same_entity_same_operation_restricted'
const READ_SCOPE = 'same_entity_read_restricted'
const CITE = { path: 'src/items.ts', startLine: 1, endLine: 2 }
const ARGS = {
  violationCase: 'The sibling checks the role; this handler does not.',
  steelmanDefense: 'It may be meant for every member.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: READ_SCOPE,
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles(CITE),
}
const SOURCE = 'res.json({ callbackUrl: hook.callbackUrl })\nitem.assign(req.body)'
const OWNED = { exchangeId: 'x1', references: [], actor: 'is_owner' } as const

const settle = ({
  args = {},
  spanClaim = { kind: 'consistent' },
  response = { kind: 'none' },
  premise = READ_PREMISE,
  owner = 'none',
}: {
  readonly args?: object
  readonly spanClaim?: SpanClaimFinding
  readonly response?: CaseBody
  readonly premise?: ReviewPremise
  readonly owner?: SettleInput['preWriteOwner']
}) => {
  // The offer of no owned record: the mint alone is under test here, so the decoder lets every call through.
  const parse = decodeSubmitVerdict({ ...ARGS, ...args }, offerOf(LABELS, premise))
  assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
  const span = {
    ...{ ...CITE, spanId: 's', path: repoPath(CITE.path), commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: SOURCE },
  }
  return settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise },
    ...{ thinWire: LIVE_EFFECT, preWriteOwner: owner, probeResponse: response },
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: ARGS.citations.map(() => ({ kind: 'verified', span, executableText: SOURCE })),
      spanClaim,
    },
  })
}
const reasonOf = (settled: ReturnType<typeof settle>): string =>
  settled.tier === 'judged' ? 'judged' : settled.reason
const quoting = (disclosedDataQuote: string): SpanClaimFinding => ({
  ...{ kind: 'consistent', disclosedDataQuote },
})

const MENU =
  '{"menu":[{"label":"Dashboard","route":"/home"},{"label":"Reports","route":"/reports"}]}'
const HOOK = '{"id":4,"callbackUrl":"https://hooks.example.test/in/9f2c"}'

/** A live check whose model files `reports` in order; `asked` is every user message it was sent. */
async function checked(claims: Partial<ConvictionClaims>, reports: readonly object[]) {
  const asked: string[] = []
  const llm: SwarmLlmPort = {
    ...{ model: 'scripted', calls: () => asked.length, spendUsd: () => 0 },
    complete: async ({ messages }) => {
      asked.push(String(messages.at(-1)!.content))
      const report = JSON.stringify(reports[Math.min(asked.length, reports.length) - 1])
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
        toolCalls: [
          {
            ...{ id: `c${asked.length}`, type: 'function' as const },
            function: { name: 'report_span_check', arguments: report },
          },
        ],
        usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
      }
    },
  }
  const check = liveSpanClaimCheckOf(() => llm, judgedSpanClaimMessagesOf, NOTHING_READ)
  const finding = await check.verify(
    { kind: 'conviction', ...claimsOf(claims) },
    new AbortController().signal,
    UNWATCHED_FACT_CHECK,
  )
  return { finding, asked }
}

const claimsOf = (over: Partial<ConvictionClaims> = {}): ConvictionClaims => ({
  review: { kind: 'sealed_effect', probe: BARE_PROBE },
  violationCase: ARGS.violationCase,
  steelmanDefense: ARGS.steelmanDefense,
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: READ_SCOPE,
  requirementBasis: 'executable_production_code',
  effectDataClass: 'metadata',
  readImpact: 'quote_owed',
  citedSpans: [{ ...CITE, role: 'unguarded_path', text: SOURCE }],
  ...over,
})
const serving = (text: string): Pick<ConvictionClaims, 'review'> => ({
  review: {
    kind: 'sealed_effect',
    probe: { ...BARE_PROBE, response: { kind: 'full', text } },
  },
})

describe('1. a read convicts only on the data it disclosed', () => {
  test('CLEAN: a navigation menu whose check quotes no restricted data convicts nothing', () => {
    const response = { kind: 'full', text: MENU } as const
    assert.equal(reasonOf(settle({ response })), 'read_impact_unquoted')
    for (const quote of ['"phone":"555-0100"', 'Dashboard', '', '}'])
      assert.equal(
        reasonOf(settle({ response, spanClaim: quoting(quote) })),
        'read_impact_unquoted',
      )
  })

  test('CLEAN: what a cut or binary response did not record is no quote', () => {
    const spanClaim = quoting('hooks.example.test/in/9f2c')
    for (const response of [
      { kind: 'cut', text: HOOK.slice(0, 30) },
      { kind: 'binary', plantedValue: 'not_verified' },
      { kind: 'none' },
    ] as const)
      assert.equal(reasonOf(settle({ response, spanClaim })), 'read_impact_unquoted', response.kind)
  })

  test('TP: a callback URL, quoted from the response or from the line that returns it, convicts as metadata', () => {
    const fromWire = settle({
      response: { kind: 'full', text: HOOK },
      spanClaim: quoting('"callbackUrl":"https://hooks.example.test/in/9f2c"'),
    })
    const fromSource = settle({ spanClaim: quoting('callbackUrl: hook.callbackUrl') })
    for (const settled of [fromWire, fromSource]) {
      assert.ok(settled.tier === 'judged', reasonOf(settled))
      assert.equal(settled.effectDataClass, 'metadata', 'the data class is no filter')
    }
  })

  test('TP: a write, and a GET whose harm the host saw on the wire, owe no quote', () => {
    assert.equal(
      reasonOf(settle({ premise: WRITE_PREMISE, args: { restrictionBasis: SAME_OPERATION } })),
      'judged',
    )
    const owed = (kind: LiveEffectWitness['kind'], premise = READ_PREMISE) =>
      readImpactOf(premise, { kind })
    assert.equal(owed('disclosure'), 'quote_owed')
    assert.equal(owed('disclosure', WRITE_PREMISE), 'settled_by_wire')
    for (const kind of [
      ...(['state_delta', 'authority_gain', 'credential_takeover'] as const),
      ...(['minted_credential_reach', 'stored_sink_execution'] as const),
    ])
      assert.equal(owed(kind), 'settled_by_wire', kind)
  })

  test('the check is asked for it, and a report that leaves it out is asked again, never taken', async () => {
    const quote = { disclosedDataQuote: '"callbackUrl":"https://hooks.example.test/in/9f2c"' }
    const late = await checked(serving(HOOK), [
      { verdict: 'consistent' },
      { verdict: 'consistent', ...quote },
    ])
    assert.deepEqual(late.finding, { kind: 'consistent', ...quote })
    assert.equal(late.asked.length, 2)
    assert.ok(late.asked[0]!.includes(READ_IMPACT_QUESTION))
    const never = await checked(serving(MENU), [{ verdict: 'consistent' }])
    assert.equal(never.finding.kind, 'decode_failed')
    // A check that finds only interface metadata says so, and that goes back to the reviewer.
    const unestablished = [{ claim: 'executedBranchData', evidence: 'only menu labels' }]
    const open = await checked(serving(MENU), [{ verdict: 'not_established', unestablished }])
    assert.deepEqual([open.finding.kind, open.asked.length], ['not_established', 1])
  })

  test('a write is asked nothing new', () => {
    const { user } = spanClaimPromptOf(claimsOf({ readImpact: 'settled_by_wire' }), 'standard')
    assert.ok(!user.includes('READ IMPACT'))
  })
})

describe("2. a write to the actor's own record names its defect", () => {
  const FIELD = 'item.assign(req.body)'
  const own = (citedDefectClass?: string, citedDefectQuote?: string) =>
    settle({
      premise: WRITE_PREMISE,
      owner: OWNED,
      args: {
        restrictionBasis: SAME_OPERATION,
        ...(citedDefectClass === undefined ? {} : { citedDefectClass }),
      },
      spanClaim: {
        kind: 'consistent',
        ...(citedDefectQuote === undefined ? {} : { citedDefectQuote }),
      },
    })

  test('CLEAN: no class, an unquoted one and a cross-user one settle nothing', () => {
    for (const settled of [
      own(),
      own('mass_assignment'),
      own('mass_assignment', 'role = admin'),
      own('bola', FIELD),
      own('cross_tenant_data_access', FIELD),
    ])
      assert.equal(reasonOf(settled), 'own_record_defect_unverified')
  })

  test('TP: a quoted restricted-field write is exported as CWE-915, not as the CWE-639 of its lead', () => {
    const settled = own('mass_assignment', FIELD)
    assert.ok(settled.tier === 'judged', reasonOf(settled))
    const { verifiedCitedDefectClass = null } = settled
    const row = {
      ...{ citedSpans: [], grade: null, verifiedCitedDefectClass },
      standing: { kind: 'standing', vulnClass: 'bola' },
    } as unknown as Parameters<typeof buildJudgedLeadExportRecord>[0]
    assert.equal(buildJudgedLeadExportRecord(row).cwe, 'CWE-915')
    const fallback = { ...row, verifiedCitedDefectClass: null }
    assert.equal(buildJudgedLeadExportRecord(fallback).cwe, 'CWE-639', 'what the gate prevents')
  })

  test('TP: an owner whose role may not run the operation, and a record of another owner, still convict', () => {
    assert.equal(reasonOf(own('bfla', FIELD)), 'judged')
    for (const actor of ['is_not_owner', 'may_be_owner', 'unstated'] as const)
      assert.equal(
        reasonOf(
          settle({
            premise: WRITE_PREMISE,
            owner: { ...OWNED, actor },
            args: { restrictionBasis: SAME_OPERATION },
          }),
        ),
        'judged',
        actor,
      )
  })

  test('the reviewer is told while it can still answer, and only for such a write', () => {
    const offer = { ...offerOf(LABELS), writtenRecordOwner: writtenRecordOwnerOf(OWNED) }
    const call = { ...ARGS, restrictionBasis: SAME_OPERATION }
    for (const stated of [{}, { citedDefectClass: 'bola' }, { citedDefectClass: 'odd_defect' }]) {
      const parse = decodeSubmitVerdict({ ...call, ...stated }, offer)
      assert.ok(parse.kind === 'fact_rejected' && parse.fault === 'missing_defect_class')
      const text = submitVerdictRejectionText(parse as SubmitVerdictRejection, offer)
      assert.match(text, /citedDefectClass/)
    }
    const kindOf = (args: object, over = offer) => decodeSubmitVerdict(args, over).kind
    assert.equal(kindOf({ ...call, citedDefectClass: 'mass_assignment' }), 'parsed')
    assert.equal(kindOf({ ...call, label: 'INSUFFICIENT_EVIDENCE' }), 'parsed')
    assert.equal(kindOf(call, offerOf(LABELS) as typeof offer), 'parsed')
  })

  test('the check owes the line that shows it, and is asked again without one', async () => {
    const claims = {
      restrictionBasis: SAME_OPERATION,
      readImpact: 'settled_by_wire',
      citedDefectClass: 'mass_assignment',
      review: { kind: 'sealed_effect', probe: { ...BARE_PROBE, preWriteOwner: OWNED } },
    } as const
    const quoted = { verdict: 'consistent', citedDefectQuote: FIELD }
    const { finding, asked } = await checked(claims, [{ verdict: 'consistent' }, quoted])
    assert.deepEqual(finding, { kind: 'consistent', citedDefectQuote: FIELD })
    assert.equal(asked.length, 2)
    assert.ok(asked[0]!.includes(OWN_RECORD_DEFECT_QUESTION))
    // On another owner's record the class stays optional.
    const other = { ...claims, review: { kind: 'sealed_effect', probe: BARE_PROBE } } as const
    const optional = await checked(other, [{ verdict: 'consistent' }])
    assert.deepEqual([optional.finding, optional.asked.length], [{ kind: 'consistent' }, 1])
    assert.ok(!optional.asked[0]!.includes('OWN RECORD'))
  })
})

describe('3. siblings are paired by their declared routes', () => {
  const origin = 'http://app-a.test'
  const ROUTES = [
    ['PUT', '/api/v1/items/{id}'],
    ['POST', '/api/v1/items'],
    ['GET', '/api/v1/orgs/{id}/items'],
    ['GET', '/api/v1/orgs/{id}/users'],
  ].map(([method, pathTemplate]) => ({ origin, method: method!, pathTemplate: pathTemplate! }))

  /** The case of a probe on `path`, routed exactly as the intake routes it. */
  const caseOf = (method: string, path: string, routes = ROUTES) => {
    const lead = { origin, method, pathTemplate: path }
    const facts = [{ exchangeId: 'p', method, path }]
    const snapshot = { facts, claims: { probe: 'p' } } as unknown as Parameters<
      typeof routedCaseLeadOf
    >[1]
    return { lead, route: caseRouteOf(routedCaseLeadOf(lead, snapshot, routes)) }
  }
  const isPaired = (a: ReturnType<typeof caseOf>, b: ReturnType<typeof caseOf>): boolean =>
    sameResourceSiblingsOf([a, b]).get(a)!.includes(b)

  test('TP: an opaque-id update pairs with the create of its collection', () => {
    const create = caseOf('POST', '/api/v1/items')
    for (const id of ['AbCd12345', 'kTqWzXbn']) {
      const update = caseOf('PUT', `/api/v1/items/${id}`)
      assert.deepEqual(update.route, { kind: 'declared', template: '/api/v1/items/{id}' })
      assert.ok(isPaired(update, create) && isPaired(create, update), id)
    }
    // No id shape folds the second one: its recorded path alone reads as another collection.
    assert.ok(!isPaired(caseOf('PUT', '/api/v1/items/kTqWzXbn', []), create), 'undeclared')
  })

  test('CLEAN: two collections of one container do not pair', () => {
    const items = caseOf('GET', '/api/v1/orgs/AbCd12345/items')
    const users = caseOf('GET', '/api/v1/orgs/AbCd12345/users')
    assert.ok(!isPaired(items, users) && !isPaired(users, items))
  })

  test('a probe two declared routes fit keeps its recorded path', () => {
    const tied = [
      { origin, method: 'GET', pathTemplate: '/x/{a}/items' },
      { origin, method: 'GET', pathTemplate: '/x/{b}/items' },
      { origin, method: 'GET', pathTemplate: '/{c}/y/items' },
    ]
    const { route } = caseOf('GET', '/x/y/items', tied)
    assert.deepEqual(route, { kind: 'recorded', path: '/x/y/items' })
  })
})
