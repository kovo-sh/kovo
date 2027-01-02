/**
 * Hermetic, `$0`: three rules the host holds a Tier 2 review to, whatever its models say.
 *   1. A conviction on a read shows disclosed data: a cited executable line, or the recorded response, that says anything.
 *   2. A conviction on a write to the actor's own record names its defect, so no export calls it cross-user access.
 *   3. Two cases are one resource by the declared routes their probes ran on, so an opaque id hides no sibling.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildJudgedLeadExportRecord } from '../src/server/app/export/leads-export.ts'
import { repoPath } from './helpers/branded-seams.ts'
import type { CaseBody } from '../src/server/verify/policy-corroboration/blindness.ts'
import { routedCaseLeadOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { writtenRecordOwnerOf } from '../src/server/verify/policy-corroboration/own-record-defect.ts'
import { readImpactOf } from '../src/server/verify/policy-corroboration/read-impact.ts'
import {
  caseRouteOf,
  sameResourceSiblingsOf,
} from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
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
import { bothRoles, LIVE_EFFECT, offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'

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
  source = SOURCE,
  response = { kind: 'none' },
  premise = READ_PREMISE,
  owner = 'none',
}: {
  readonly args?: object
  readonly source?: string
  readonly response?: CaseBody
  readonly premise?: ReviewPremise
  readonly owner?: SettleInput['preWriteOwner']
}) => {
  // The offer of no owned record: the mint alone is under test here, so the decoder lets every call through.
  const parse = decodeSubmitVerdict({ ...ARGS, ...args }, offerOf(LABELS, premise))
  assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
  const span = {
    ...{ ...CITE, spanId: 's', path: repoPath(CITE.path), commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: source },
  }
  return settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise },
    ...{ thinWire: LIVE_EFFECT, preWriteOwner: owner, probeResponse: response },
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: ARGS.citations.map(() => ({ kind: 'verified', span, executableText: source })),
      spanClaim: { kind: 'not_asked', detail: 'convicted' },
    },
  })
}
const reasonOf = (settled: ReturnType<typeof settle>): string =>
  settled.tier === 'judged' ? 'judged' : settled.reason
const HOOK = '{"id":4,"callbackUrl":"https://hooks.example.test/in/9f2c"}'

describe('1. a read convicts only on the data it disclosed', () => {
  /** Resolved and executable, yet it says nothing: brackets and lone names stand in any source. */
  const BARE = '})\n}\nrows'

  test('CLEAN: a read whose cited lines and recorded response say nothing convicts nothing', () => {
    for (const response of [
      { kind: 'binary', plantedValue: 'not_verified' },
      { kind: 'none' },
      { kind: 'full', text: '{}' },
      { kind: 'cut', text: '[' },
    ] as const)
      assert.equal(
        reasonOf(settle({ response, source: BARE })),
        'read_impact_unquoted',
        JSON.stringify(response),
      )
  })

  test('TP: data in the response, or in the line that returns it, convicts as metadata', () => {
    const fromWire = settle({ response: { kind: 'full', text: HOOK }, source: BARE })
    const fromSource = settle({})
    for (const settled of [fromWire, fromSource]) {
      assert.ok(settled.tier === 'judged', reasonOf(settled))
      assert.equal(settled.effectDataClass, 'metadata', 'the data class is no filter')
    }
  })

  test('TP: a write, and a GET whose harm the host saw on the wire, owe no such evidence', () => {
    assert.equal(
      reasonOf(settle({ premise: WRITE_PREMISE, args: { restrictionBasis: SAME_OPERATION } })),
      'judged',
    )
    const owed = (kind: LiveEffectWitness['kind'], premise = READ_PREMISE) =>
      readImpactOf(premise, { kind })
    assert.equal(owed('disclosure'), 'evidence_owed')
    assert.equal(owed('disclosure', WRITE_PREMISE), 'settled_by_wire')
    for (const kind of [
      ...(['state_delta', 'authority_gain', 'credential_takeover'] as const),
      ...(['minted_credential_reach', 'stored_sink_execution'] as const),
    ])
      assert.equal(owed(kind), 'settled_by_wire', kind)
  })
})

describe("2. a write to the actor's own record names its defect", () => {
  const own = (citedDefectClass?: string, source = SOURCE) =>
    settle({
      source,
      premise: WRITE_PREMISE,
      owner: OWNED,
      args: {
        restrictionBasis: SAME_OPERATION,
        ...(citedDefectClass === undefined ? {} : { citedDefectClass }),
      },
    })

  test('CLEAN: no class, one beside no telling line and a cross-user one settle nothing', () => {
    for (const settled of [
      own(),
      own('mass_assignment', '})'),
      own('bola'),
      own('cross_tenant_data_access'),
    ])
      assert.equal(reasonOf(settled), 'own_record_defect_unverified')
  })

  test('TP: a restricted-field write is exported as CWE-915, not as the CWE-639 of its lead', () => {
    const settled = own('mass_assignment')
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
    assert.equal(reasonOf(own('bfla')), 'judged')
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
