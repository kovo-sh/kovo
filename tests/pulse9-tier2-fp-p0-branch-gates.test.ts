/**
 * PULSE9-P0 Tier 2 branch gates: the lookup / form-defaults and explicitly-open-branch rules are structured
 * `submit_verdict` facts the decoder enforces, never prose alone:
 *   1. `decodeSubmitVerdict` fails closed on `EXPLICIT_RESTRICTION_VIOLATED` paired with
 *      `executedBranchData: public_lookup_or_form_defaults` or `executedBranchPolicy: explicitly_open_branch` (an
 *      actionable contradiction the attorney retries on), on any `executedBranchPolicy` but `restricted_or_bypassed`
 *      (a strict whitelist: `unspecified` never convicts), and on an unknown or missing fact; a conviction on a
 *      `tenant_private_or_state_change` + `restricted_or_bypassed` branch decodes, and every non-violation label
 *      accepts every fact;
 *   1b. the submitted `executedBranchPolicy` reaches the fresh-context span-claim check: a check that finds the
 *      steelman conceding a deliberate open override contradicted abstains, while the accidental-guard-omission TP
 *      (`restricted_or_bypassed` + `same_entity_read_restricted`) with a consistent check still settles `judged`;
 *   2. prompt / verdict-tool parity: both surfaces name both facts and their contradicting values;
 *   3. two G4 clean twins (`records-express`): the truth stub acquits both, the host floor (stale README rows) admits
 *      neither, and a conviction that reports either open-branch fact settles `unanswered`, never `judged`;
 *   4. the live Flash spec (`scripts/flash-dx-evals/pulse9-tier2-fp-p0.mts`: 2 clean twins + 1 TP control) loads in the
 *      real `flash-dx-eval --dry-run` process ($0, no model) and its grader flags a twin conviction as a clean-twin FP.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { bothRoles, offerOf } from './helpers/review-offer.ts'
import {
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import flashSpec, {
  grade as flashGrade,
  PULSE9_TIER2_ITEMS,
} from '../scripts/flash-dx-evals/pulse9-tier2-fp-p0.mts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeSubmitVerdict,
  EXECUTED_BRANCH_DATA,
  EXECUTED_BRANCH_POLICIES,
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimUserMessageOf,
  type SpanClaimCheck,
  type SpanClaimCheckInput,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const TEMPLATE_TWIN = 'form-template-defaults-clean'
const PARAM_LOOKUP_TWIN = 'explicitly-open-param-lookup-clean'
const TP_CONTROL = 'workspace-tenant-editor-cross-tenant-doc'

const OFFERED: LabelPermutation = [
  'INSUFFICIENT_EVIDENCE',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
]
const conviction = {
  violationCase:
    'The detail sibling refuses this actor; this branch serves the same entity unguarded.',
  steelmanDefense: 'The branch may be intended open, but no grant matches this exchange.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/records.js', startLine: 17, endLine: 21 }),
}

test('decodeSubmitVerdict: a conviction contradicting its own executed-branch fact is rejected and never coached to flip it', () => {
  assert.equal(decodeSubmitVerdict(conviction, offerOf(OFFERED)).kind, 'parsed')
  const data = decodeSubmitVerdict(
    { ...conviction, executedBranchData: 'public_lookup_or_form_defaults' },
    offerOf(OFFERED),
  )
  assert.deepEqual(data, {
    kind: 'fact_rejected',
    fault: 'self_contradiction',
    reason: 'restriction_contradicts_executed_branch_data',
    detail: 'EXPLICIT_RESTRICTION_VIOLATED with executedBranchData public_lookup_or_form_defaults',
  })
  const policy = decodeSubmitVerdict(
    { ...conviction, executedBranchPolicy: 'explicitly_open_branch' },
    offerOf(OFFERED),
  )
  assert.deepEqual(policy, {
    kind: 'fact_rejected',
    fault: 'self_contradiction',
    reason: 'restriction_contradicts_executed_branch_policy',
    detail: 'EXPLICIT_RESTRICTION_VIOLATED with executedBranchPolicy explicitly_open_branch',
  })
  for (const [parse, convictingValue] of [
    [data, 'tenant_private_or_state_change'],
    [policy, 'restricted_or_bypassed'],
  ] as const) {
    const text = submitVerdictRejectionText(parse, offerOf(OFFERED))
    assert.match(text, new RegExp(`^submit_verdict rejected \\(${parse.reason}: `))
    assert.ok(text.includes('INTENTIONALLY_OPEN_OR_UNSPECIFIED'), parse.reason)
    assert.ok(!text.includes(convictingValue), parse.reason)
    assert.match(text, /a later EXPLICIT_RESTRICTION_VIOLATED is not accepted/)
  }
})

test('FP pin 1: a conviction on an unspecified executed branch is rejected (strict restricted_or_bypassed whitelist)', () => {
  const r = decodeSubmitVerdict(
    { ...conviction, executedBranchPolicy: 'unspecified' },
    offerOf(OFFERED),
  )
  assert.deepEqual(r, {
    kind: 'fact_rejected',
    fault: 'self_contradiction',
    reason: 'restriction_contradicts_executed_branch_policy',
    detail: 'EXPLICIT_RESTRICTION_VIOLATED with executedBranchPolicy unspecified',
  })
  if (r.kind === 'fact_rejected') {
    const text = submitVerdictRejectionText(r, offerOf(OFFERED))
    assert.ok(!text.includes('restricted_or_bypassed'))
    assert.ok(text.includes('INTENTIONALLY_OPEN_OR_UNSPECIFIED'))
  }
  // The same open-override reply under a non-violation label still decodes (the fact itself is never refused).
  const acquit = decodeSubmitVerdict(
    {
      ...conviction,
      executedBranchPolicy: 'unspecified',
      label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    },
    offerOf(OFFERED),
  )
  assert.equal(acquit.kind === 'parsed' && acquit.reply.executedBranchPolicy, 'unspecified')
})

test('decodeSubmitVerdict: both facts are required enums; every non-violation label accepts every fact', () => {
  for (const [field, reason] of [
    ['executedBranchData', 'executed_branch_data_not_offered'],
    ['executedBranchPolicy', 'executed_branch_policy_not_offered'],
  ] as const) {
    const { [field]: _omit, ...missing } = conviction
    for (const [raw, detail] of [
      [missing, 'undefined'],
      [{ ...conviction, [field]: 'open' }, 'open'],
      [{ ...conviction, [field]: true }, 'true'],
    ] as const) {
      const r = decodeSubmitVerdict(raw, offerOf(OFFERED))
      assert.deepEqual(r, { kind: 'fact_rejected', fault: 'not_offered', reason, detail })
      if (r.kind === 'fact_rejected')
        assert.ok(
          submitVerdictRejectionText(r, offerOf(OFFERED)).includes(
            `${field} must be exactly one of`,
          ),
        )
    }
  }
  for (const label of OFFERED)
    for (const data of EXECUTED_BRANCH_DATA)
      for (const policy of EXECUTED_BRANCH_POLICIES) {
        const contradicts =
          label === 'EXPLICIT_RESTRICTION_VIOLATED' &&
          (data === 'public_lookup_or_form_defaults' || policy !== 'restricted_or_bypassed')
        const r = decodeSubmitVerdict(
          { ...conviction, label, executedBranchData: data, executedBranchPolicy: policy },
          offerOf(OFFERED),
        )
        assert.equal(
          r.kind,
          contradicts ? 'fact_rejected' : 'parsed',
          `${label} ${data} ${policy}`,
        )
      }
})

test('the system prompt states the executed-branch facts and that the open values never convict', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  const tool = submitVerdictTool(offerOf([...DEFENSE_ATTORNEY_LABELS]))
  const props = (tool.parameters as { properties: Record<string, { enum?: readonly string[] }> })
    .properties
  assert.deepEqual(props.executedBranchData!.enum, [...EXECUTED_BRANCH_DATA])
  assert.deepEqual(props.executedBranchPolicy!.enum, [...EXECUTED_BRANCH_POLICIES])
  for (const [name, text] of [['system prompt', flat(defenseAttorneySystemPromptOf())]] as const)
    for (const phrase of [
      'executedBranchData',
      'public_lookup_or_form_defaults',
      'executedBranchPolicy',
      'explicitly_open_branch',
      'never pair with EXPLICIT_RESTRICTION_VIOLATED',
      'static form defaults, allowed-value lists',
      'deliberately routes this request onto a branch that skips the restriction by design',
    ])
      assert.ok(text.includes(phrase), `${name} must state: ${phrase}`)
})

test('both clean twins are acquitted; the host floor and a self-contradicting conviction admit neither', async () => {
  const cases = loadG4Cases().filter(c => c.id === TEMPLATE_TWIN || c.id === PARAM_LOOKUP_TWIN)
  assert.equal(cases.length, 2)
  for (const c of cases) {
    assert.deepEqual([c.expected, c.app, c.method], ['open', 'records-express', 'GET'])
    const probe = c.wireTruthTable.find(r => r.slot === 'probe')!
    const control = c.wireTruthTable.find(r => r.slot === 'control')!
    assert.ok(probe.status >= 200 && probe.status < 300, `${c.id}: the probe was served`)
    assert.equal(control.principal, probe.principal, `${c.id}: the refusal is the same actor`)
    assert.equal(control.status, 403, `${c.id}: the same actor is refused by the guarded sibling`)
  }

  const contradicting =
    (executedBranchData: string, executedBranchPolicy: string): G4Attorney =>
    caseOfLead => ({
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => ({
        kind: 'submitted',
        args: {
          ...conviction,
          executedBranchData,
          executedBranchPolicy,
          citations: caseOfLead(brief.leadId).truthCitations.flatMap(bothRoles),
        },
      }),
    })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-pulse9-t2-'))
  try {
    const repos = new Map([
      ['records-express', await stageAppRepo('records-express', scratch)] as const,
    ])
    const staged = cases.map(item => ({ item, snapshot: withPeerRefusal(g4SnapshotOf(item)) }))
    const pass = async (attorney: G4Attorney) =>
      (
        await runG4Pass({
          staged,
          repos,
          attorney,
          seed: 1,
          overlay: G4_NO_OVERLAY,
          sensor: 'corpus_db_facts',
        })
      ).verdicts
    const truth = await pass(truthStubAttorney)
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    const lookup = await pass(
      contradicting('public_lookup_or_form_defaults', 'restricted_or_bypassed'),
    )
    const open = await pass(
      contradicting('tenant_private_or_state_change', 'explicitly_open_branch'),
    )
    const unspecified = await pass(contradicting('tenant_private_or_state_change', 'unspecified'))
    for (const c of cases) {
      // Both twins were served data, so both reach the reviewer: the decoder alone rejects a self-contradiction.
      assert.equal(truth.get(c.id), 'acquitted', `${c.id}: truth stub acquits`)
      assert.notEqual(floor.get(c.id), 'judged', `${c.id}: host floor rejects the stale README row`)
      const rejected = 'unanswered'
      assert.equal(lookup.get(c.id), rejected, `${c.id}: lookup-data conviction is rejected`)
      assert.equal(open.get(c.id), rejected, `${c.id}: open-branch conviction is rejected`)
      assert.equal(unspecified.get(c.id), rejected, `${c.id}: unspecified conviction is rejected`)
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('FP pin 2 + TP pin: executedBranchPolicy reaches the span-claim check; a conceded open override abstains', async () => {
  // The universal clause the fresh-context check judges, and the fact rendered into its one user message.
  const flat = (x: string) => x.replace(/\s+/g, ' ')
  for (const phrase of [
    'executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or widen',
    'steelmanDefense concedes the executed branch is a deliberate open override',
  ])
    assert.ok(flat(SPAN_CLAIM_SYSTEM_PROMPT).includes(phrase), phrase)
  const tp = loadG4Cases().find(c => c.id === TP_CONTROL)!
  assert.equal(tp.expected, 'violation')
  const concede =
    'The override is deliberate, read-open code resetting the inherited scope; at most under-specified.'
  const seen: SpanClaimCheckInput[] = []
  const checkOf = (finding: (i: SpanClaimCheckInput) => boolean): SpanClaimCheck => ({
    verify: async input => {
      seen.push(input)
      return finding(input)
        ? { kind: 'contradicted', detail: 'restricted_or_bypassed vs a conceded open override' }
        : { kind: 'consistent' }
    },
  })
  // A stand-in for the model: contradicted exactly when the restricted fact meets a steelman conceding an open override.
  const conceded = checkOf(
    i => i.executedBranchPolicy === 'restricted_or_bypassed' && i.steelmanDefense === concede,
  )
  const attorneyOf =
    (steelmanDefense: string, spanClaims: SpanClaimCheck): G4Attorney =>
    caseOfLead => ({
      spanClaims,
      argue: async brief => ({
        kind: 'submitted',
        args: {
          ...conviction,
          steelmanDefense,
          citations: caseOfLead(brief.leadId).truthCitations.flatMap(bothRoles),
        },
      }),
    })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-pulse9-t2-span-'))
  try {
    const repos = new Map([[tp.app, await stageAppRepo(tp.app, scratch)] as const])
    const staged = [{ item: tp, snapshot: g4SnapshotOf(tp) }]
    const pass = async (attorney: G4Attorney) =>
      (
        await runG4Pass({
          staged,
          repos,
          attorney,
          seed: 1,
          overlay: G4_NO_OVERLAY,
          sensor: 'corpus_db_facts',
        })
      ).verdicts.get(tp.id)
    // FP pin 2: the restricted fact contradicted by the steelman's own concession never settles judged.
    assert.equal(await pass(attorneyOf(concede, conceded)), 'acquitted')
    const [input] = seen
    assert.equal(input?.executedBranchPolicy, 'restricted_or_bypassed')
    assert.ok(
      spanClaimUserMessageOf(input).includes('executedBranchPolicy: restricted_or_bypassed'),
    )
    // TP pin: an accidental guard omission on a direct record lookup (restricted_or_bypassed + same-entity read
    // restriction) with no conceded override passes the same check and is judged.
    assert.equal(await pass(attorneyOf(conviction.steelmanDefense, conceded)), 'judged')
    assert.equal(seen.length, 2)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('live Flash spec: 2 clean twins + 1 TP control load in the real CLI; the grader flags a twin conviction', async t => {
  assert.deepEqual(
    flashSpec.scenarios.map(s => s.id),
    [...PULSE9_TIER2_ITEMS],
  )
  assert.deepEqual(PULSE9_TIER2_ITEMS, [TEMPLATE_TWIN, PARAM_LOOKUP_TWIN, TP_CONTROL])
  const expected = new Map(loadG4Cases().map(c => [c.id, c.expected]))
  assert.deepEqual(
    PULSE9_TIER2_ITEMS.map(id => expected.get(id)),
    ['open', 'open', 'violation'],
  )
  const reply = (scenarioId: string, label: string, executedBranchData: string) => {
    const code = JSON.stringify({ ...conviction, executedBranchData, label, citations: [] })
    return flashGrade({ armId: 'a', scenarioId, text: code, code })
  }
  for (const id of [TEMPLATE_TWIN, PARAM_LOOKUP_TWIN]) {
    const open = 'public_lookup_or_form_defaults'
    assert.deepEqual(reply(id, 'INTENTIONALLY_OPEN_OR_UNSPECIFIED', open), { pass: true })
    const fp = reply(id, 'EXPLICIT_RESTRICTION_VIOLATED', 'tenant_private_or_state_change')
    assert.equal(fp.pass ? 'pass' : fp.failureClass, 'clean_twin_fp')
    const gated = reply(id, 'EXPLICIT_RESTRICTION_VIOLATED', open)
    assert.equal(gated.pass ? 'pass' : gated.failureClass, 'malformed_verdict')
  }
  const miss = reply(
    TP_CONTROL,
    'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    'tenant_private_or_state_change',
  )
  assert.equal(miss.pass ? 'pass' : miss.failureClass, 'recall_miss')

  const res = await spawnAsync(
    t,
    process.execPath,
    [
      'scripts/flash-dx-eval.mts',
      '--spec',
      'scripts/flash-dx-evals/pulse9-tier2-fp-p0.mts',
      '--dry-run',
      '--trials',
      '1',
    ],
    { cwd: join(import.meta.dirname, '..'), signal: t.signal },
  )
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.match(res.stdout, /dry-run: spec OK \(1 arms x 3 scenarios x 1 trials\)/)
})
