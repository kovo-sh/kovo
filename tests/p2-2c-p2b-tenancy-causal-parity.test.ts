/**
 * P2-2C P-2b-0: the tenancy causal-parity burn-down scorecard. Every tenancy-pinned parity corpus capsule
 * (`tests/parity/corpus/<id>.json` with a `tenancyPin` block) replays through the P-2a `tenancy_canary` causal effect
 * (`tests/helpers/tenancy-canary-causal-replay.ts`) and is scored against its recorded `expected.confirmed` verdict.
 * `P2B_PARITY_SUMMARY` prints the full breakdown (false confirms, TP parity, reject / unmapped buckets) so each later
 * slice (P-2b-1 .. P-2b-4) tracks exact FP / TP movement. All fixtures are synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import {
  replayTenancyCanaryCausal,
  type TenancyCausalReplay,
} from './helpers/tenancy-canary-causal-replay.ts'

/**
 * Measured false confirms of the causal effect over the corpus before P-2b-1 (a shrink-only migration burn-down
 * baseline, never a bloat ceiling): lower it in the same change that retires a gap; never raise it. This replay
 * measures 195 on 1,210 capsules (the unlanded `e6898f7fee` draft reported 181 on 1,208).
 */
const KNOWN_MIGRATION_FP_GAPS_BEFORE_P2B1 = 195
/** Measured TP parity before P-2b-1 (monotone: a later slice may only raise it). */
const KNOWN_TP_PARITY_BEFORE_P2B1 = 5

const bucketOf = (r: TenancyCausalReplay): string => {
  switch (r.kind) {
    case 'confirmed':
      return 'confirmed'
    case 'rejected':
      return `rejected:${r.reason}`
    case 'unmapped':
      return `unmapped:${r.unmapped.kind}${'mode' in r.unmapped ? `:${r.unmapped.mode}` : ''}`
    default: {
      const never: never = r
      throw new Error(`unhandled replay ${JSON.stringify(never)}`)
    }
  }
}

test('P-2b tenancy causal parity scorecard over every tenancy-pinned corpus capsule', () => {
  const corpus = loadInlineTenancyCorpus()
  assert.ok(corpus.length > 0, 'no tenancy-pinned corpus capsules found')
  let fpFalseConfirm = 0
  let tpConfirmed = 0
  let tpTotal = 0
  const fpBuckets = new Map<string, number>()
  const tpBuckets = new Map<string, number>()
  const falseConfirmIds: string[] = []
  for (const c of corpus) {
    const r = replayTenancyCanaryCausal(c)
    const bucket = bucketOf(r)
    const into = c.expected.confirmed ? tpBuckets : fpBuckets
    into.set(bucket, (into.get(bucket) ?? 0) + 1)
    if (c.expected.confirmed) {
      tpTotal += 1
      if (r.kind === 'confirmed') tpConfirmed += 1
    } else if (r.kind === 'confirmed') {
      fpFalseConfirm += 1
      falseConfirmIds.push(c.id)
    }
  }
  const sorted = (m: Map<string, number>) =>
    Object.fromEntries([...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])))
  console.log(
    'P2B_PARITY_SUMMARY',
    JSON.stringify(
      {
        cases: corpus.length,
        fp_false_confirm: fpFalseConfirm,
        tp_parity: `${tpConfirmed}/${tpTotal}`,
        fp_buckets: sorted(fpBuckets),
        tp_buckets: sorted(tpBuckets),
        false_confirm_ids: falseConfirmIds,
      },
      null,
      2,
    ),
  )
  // P-2b burn-down ratchet: 195 -> P-2b-1 (<=134) -> P-2b-2 (<=64) -> P-2b-3 (0); 2C-2 blocked until === 0
  assert.ok(
    fpFalseConfirm <= KNOWN_MIGRATION_FP_GAPS_BEFORE_P2B1,
    `causal false confirms grew: ${fpFalseConfirm} > ${KNOWN_MIGRATION_FP_GAPS_BEFORE_P2B1} (ids in P2B_PARITY_SUMMARY)`,
  )
  assert.ok(
    tpConfirmed >= KNOWN_TP_PARITY_BEFORE_P2B1,
    `causal TP parity regressed: ${tpConfirmed}/${tpTotal} < ${KNOWN_TP_PARITY_BEFORE_P2B1}`,
  )
})
