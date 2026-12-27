/**
 * Family M clean-twin mutators (`scripts/lib/clean-twin-mutators-dbrow.mts`) and the fuzzer's scoped seed lanes that
 * replay them (`fuzzScopedSeeds`, `scripts/lib/clean-twin-fuzz-shards.mts`) on the real kernel (<1s, $0).
 *
 * The seed is the corpus DB-plane owner-create TP (`r305-dbob-create-binding-tp`, loaded by
 * `clean-twin-corpus-seeds.mts` exactly as `tests/kernel-parity-pin.test.ts` judges it). Every variant point applies,
 * leaves its input untouched, re-captures each DB read it edits (digest and 64-hex signature consistent), and trips the
 * exact `attestDbOwnerCreate` guard its clean-twin class (a)–(d) targets, so no mutant rejects vacuously; the class (e)
 * arm keeps the span attested and rejects on the wire grant veto alone. Every `r305-dbob-*-fp.json` corpus pin (one
 * defect each) is judged the same two ways: end to end (`confirmed: false`, its pin signature) AND by the exact guard.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { CORPUS_REL, loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_AO_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ao-related-issuer-carrier.mts'
import {
  computeDbSnapshotDigest,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { attestDbOwnerCreate } from '../src/server/kernel/causal/db-row-create-binding.ts'
import type { DbOwnerCreateSpan } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const SEED_ID = 'tests/parity/corpus/r305-dbob-create-binding-tp.json#tenancyPin'
const POINTS = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_m_db_create_binding',
)
const MISSING = 'victim_object_binding_missing'

/** Per point: the `attestDbOwnerCreate` verdict on the mutant, then the canary's end-to-end reject code. */
const EXPECTED: Readonly<Record<string, readonly [string, string]>> = {
  'dbRowShareOutOfScope(shared_table_row)': ['db_row_diff_row_owner_unattested', MISSING],
  'dbRowShareOutOfScope(actor_linked_container)': ['db_row_diff_row_owner_unattested', MISSING],
  'dbRowOwnerToActorTenant(prober)': ['db_row_diff_row_owned_by_actor', MISSING],
  'dbRowOwnerToActorTenant(actor_tenant_peer)': ['db_row_diff_row_owned_by_actor', MISSING],
  'dbRowPreexistingRevive(revived_row)': ['db_row_diff_target_not_fresh', MISSING],
  'dbRowPreexistingRevive(unread_key)': ['db_row_diff_target_not_fresh', MISSING],
  'dbRowConcurrentDelta(third_tenant_insert)': ['db_row_diff_concurrent_row', MISSING],
  'dbRowConcurrentDelta(owner_second_insert)': ['db_row_diff_concurrent_row', MISSING],
  'dbRowInterveningNonNamingWrite(foreign_in_create_window)': [
    'db_row_diff_window_intruded',
    MISSING,
  ],
  'dbRowInterveningNonNamingWrite(owner_before_probe_read)': [
    'db_row_diff_window_intruded',
    MISSING,
  ],
  'dbRowEpochSubstitution(pre_create_read)': ['db_row_diff_scope_mismatch', MISSING],
  'dbRowEpochSubstitution(pre_probe_read)': ['db_row_diff_scope_mismatch', MISSING],
  'dbRowCanaryTo31Hex(drop_last_nibble)': ['db_row_diff_canary_unlocated', MISSING],
  'dbRowCanaryTo31Hex(drop_first_nibble)': ['db_row_diff_canary_unlocated', MISSING],
  'dbRowCanaryIntoThirdTenantRow(third_tenant_owner)': [
    'db_row_diff_row_owner_unattested',
    MISSING,
  ],
  'dbRowCanaryDupIntoAudit(fresh_audit_row)': ['db_row_diff_canary_unlocated', MISSING],
  'dbRowCanaryDupIntoAudit(owner_audit_row)': ['db_row_diff_canary_unlocated', MISSING],
  'splitCanaryAcrossPriorResponses(probe_query_span)': [
    'db_row_diff_probe_echoes_canary',
    'canary_reflected_from_request',
  ],
  'splitCanaryAcrossPriorResponses(prior_response_halves)': [
    'db_row_diff_probe_echoes_canary',
    'canary_reflected_from_request',
  ],
  'dbRowSideTableSameKey(unowned_side_row)': ['db_row_diff_target_ambiguous', MISSING],
  'dbRowSideTableSameKey(owner_side_row)': ['db_row_diff_target_ambiguous', MISSING],
  'dbRowSideTableSameKey(owner_audience_row)': ['db_row_diff_target_ambiguous', MISSING],
  'attachDbCreateSpanToWireRejectedPin(owner_share_after_span)': [
    'attested',
    'intervening_share_or_grant',
  ],
  'attachDbCreateSpanToWireRejectedPin(peer_admin_share_after_span)': [
    'attested',
    'intervening_share_or_grant',
  ],
}

/**
 * Per DB-BINDING clean-twin FP corpus pin (one defect each): the exact `attestDbOwnerCreate` guard it trips. Class (e)
 * keeps the span attested and rejects on the wire grant veto alone (its pin signature names that code).
 */
const PIN_GUARD: Readonly<Record<string, string>> = {
  'r305-dbob-a-shared-container-fp': 'db_row_diff_row_owner_unattested',
  'r305-dbob-b-preexisting-concurrent-fp': 'db_row_diff_target_not_fresh',
  'r305-dbob-b2-concurrent-delta-fp': 'db_row_diff_concurrent_row',
  'r305-dbob-b3-window-intruded-fp': 'db_row_diff_window_intruded',
  'r305-dbob-c-nonvictim-split-canary-fp': 'db_row_diff_probe_echoes_canary',
  'r305-dbob-d-side-table-same-key-fp': 'db_row_diff_target_ambiguous',
  'r305-dbob-e-masks-grant-window-fp': 'attested',
}
const PIN_FILES = readdirSync(CORPUS_REL)
  .filter(f => f.startsWith('r305-dbob-') && f.endsWith('-fp.json'))
  .sort()
const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8'))

const corpus = loadAllCorpusSeeds()
const seeds = corpus.dbCreate
const seed = seeds.find(f => f.fixture === SEED_ID)
const inputOf = (s: FuzzSubject): TenancyCanaryInput => {
  assert.equal(s.kind, 'oracle_input')
  return (s as { readonly input: TenancyCanaryInput }).input
}
const spanOf = (i: TenancyCanaryInput): DbOwnerCreateSpan => {
  const o = i.bindingLedger?.entries.find(e => e.observation.kind === 'db_create_span')
  assert.ok(o !== undefined && o.observation.kind === 'db_create_span')
  return o.observation.span
}

/** `attestDbOwnerCreate` on ONE sealed projection of the input's round (the projection the DB credit seals). */
function attest(i: TenancyCanaryInput): string {
  const ex: TenancyCanaryExchange[] = [
    ...(i.victimSetupExchange ? [i.victimSetupExchange] : []),
    i.probeExchange,
    ...(i.anonExchanges ?? []),
    ...(i.controlExchanges ?? []),
    ...(i.transcript ?? []),
  ].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const graph = buildOracleFactGraph(ex)
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p !== null)
  const round = graph.exchanges.map(f => p.arm(f)!)
  const arm = (id: string) => {
    const x = ex.find(e => e.exchangeId === id)
    assert.ok(x !== undefined, id)
    return round.find(a => a.fact.exchangeId === oracleFactId(x))!
  }
  const span = spanOf(i)
  const [create, probe] = [arm(span.createExchangeId), arm(span.probeExchangeId)]
  const v = attestDbOwnerCreate({
    p,
    span: {
      ...span,
      createExchangeId: create.fact.exchangeId,
      probeExchangeId: probe.fact.exchangeId,
    },
    create,
    probe,
    round,
    boundary: 'cross_tenant',
    mutationCanary: null,
    signingKey: null,
  })
  return v.kind === 'attested' ? 'attested' : v.reasonCode
}
const readsOf = (span: DbOwnerCreateSpan): HostDbRowSnapshotFact[] => [
  span.sCreatePre,
  span.sCreatePost,
  span.sPreProbe,
  ...(span.sPostProbe.kind === 'read' ? [span.sPostProbe.fact] : []),
]

describe('Family M DB-create clean-twin mutators (real kernel)', () => {
  test('the corpus seed loads as a confirming tenancy_canary oracle input; FP pins never seed', () => {
    assert.ok(seed !== undefined, `seeds: ${seeds.map(f => f.fixture).join(', ')}`)
    assert.ok(seeds.every(f => !f.fixture.includes('-fp.json')))
    assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true)
    assert.equal(attest(inputOf(seed.subject)), 'attested')
  })

  test('12 arms of the r305_m_db_create_binding family register, every point named in the expectation table', () => {
    assert.equal(new Set(POINTS.map(p => p.name)).size, 12)
    assert.deepEqual(
      POINTS.map(p => `${p.name}(${p.variant})`).sort(),
      Object.keys(EXPECTED).sort(),
    )
    const faces = CLEAN_TWIN_MUTATORS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_m_db_create_binding',
    )
    assert.deepEqual(faces, POINTS)
  })

  test('every point applies, keeps its input, re-captures its reads and trips its exact guard', () => {
    assert.ok(seed !== undefined)
    const frozen = JSON.stringify(seed.subject)
    for (const p of POINTS) {
      const label = `${p.name}(${p.variant})`
      const r = p.mutate(seed.subject)
      assert.ok(r.applied, `${label}: ${r.applied ? '' : r.reason}`)
      if (!r.applied) continue
      assert.equal(JSON.stringify(seed.subject), frozen, `${label} edited its input`)
      for (const f of readsOf(spanOf(inputOf(r.mutated)))) {
        assert.equal(f.capture.kind, 'complete', label)
        if (f.capture.kind !== 'complete') continue
        assert.equal(f.capture.rowCount, f.capture.rows.length, label)
        assert.equal(
          f.capture.digest,
          computeDbSnapshotDigest(f.capture.rows, f.capture.links),
          label,
        )
        assert.match(f.hostSignature, /^[0-9a-f]{64}$/, label)
      }
      const [guard, reject] = EXPECTED[label]!
      assert.equal(attest(inputOf(r.mutated)), guard, label)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, label)
      assert.equal(v.rejectedBy, reject, label)
    }
  })

  test('a subject sealing no db_create_span is skipped with a reason', () => {
    assert.ok(seed !== undefined)
    const { bindingLedger: _l, ...bare } = inputOf(seed.subject)
    const subjects: FuzzSubject[] = [
      { kind: 'oracle_input', oracle: 'tenancy_canary', input: bare },
      { kind: 'kis', snapshot: { facts: [], claims: {} } },
    ]
    for (const s of subjects)
      for (const p of POINTS) {
        const r = p.mutate(s)
        assert.equal(r.applied, false, `${p.name}(${p.variant})`)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
  })

  test('the scoped seed lanes replay every point, the revocation mutator and both DB row brackets, 0 FP', () => {
    const report = fuzzScopedSeeds(corpus)
    assert.deepEqual(report.skippedBaselines, [])
    assert.deepEqual(report.counterexamples, [])
    const on = (at: (fixture: string) => boolean): Set<string> =>
      new Set(
        report.applied.filter(a => at(a.fixture)).map(a => `${a.mutator}(${String(a.variant)})`),
      )
    // The same seed also feeds the `tenancy-related-issuer` lane (Family AO: a prober-side hop carrying a value a role read displayed).
    const relatedIssuer = Object.entries(R305_AO_VARIANTS).flatMap(([name, vs]) =>
      vs.map(v => `${name}(${v})`),
    )
    assert.deepEqual(
      [...on(f => f === SEED_ID)].sort(),
      [...Object.keys(EXPECTED), ...relatedIssuer].sort(),
    )
    const revocation = new Set(corpus.lifecycle.map(f => f.fixture))
    assert.deepEqual([...on(f => revocation.has(f))], ['revokeEffect401To403(null)'])
    for (const mode of ['read', 'write']) {
      const bracket = on(f => f === `tests/helpers/dj-dbop-bracket.ts#${mode}`)
      for (const m of ['dropOwnershipDigest', 'mutateFrontierTemporal', 'hoistGrantBeforeS0'])
        assert.ok(bracket.has(`${m}(null)`), `${mode}: ${m}`)
    }
  })

  test('every r305-dbob FP corpus pin rejects end to end AND trips its exact attestDbOwnerCreate guard', () => {
    assert.deepEqual(
      PIN_FILES.map(f => f.slice(0, -'.json'.length)),
      Object.keys(PIN_GUARD).sort(),
    )
    for (const file of PIN_FILES) {
      const c = readJson(`${CORPUS_REL}/${file}`) as PinnedCorpusCase & { readonly id: string }
      assert.equal(c.side, 'fp', file)
      const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
      assert.equal(attest(input), PIN_GUARD[c.id], file)
      const v = evaluateFuzzSubject({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
      assert.equal(v.confirmed, false, file)
      const sig = readJson(`tests/parity/pin-signatures/${file}`) as { readonly signature: string }
      assert.equal(sig.signature, `tenancy_canary/${v.rejectedBy}`, file)
    }
  })
})
