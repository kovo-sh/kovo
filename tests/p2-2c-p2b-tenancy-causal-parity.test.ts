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
 * Measured false confirms of the causal effect over the corpus after P-2b-1 (a shrink-only migration burn-down
 * baseline, never a bloat ceiling): lower it in the same change that retires a gap; never raise it. P-2b-0 measured
 * 195 on 1,210 capsules; P-2b-1 (the shared `evaluateGrantWindow` grant window) retires 72 of them (51 of the 61 v1
 * `intervening_share_or_grant` false confirms, plus 21 that v1 rejects for other reasons). P-2b-2 (the E7 visibility /
 * audience / entitlement / anonymous-control gates of `tenancy-visibility-gates.ts`) retires 94 more (every v1
 * `victim_anchor_public_or_shared`, `collection_audience_unscoped` and `missing_same_object_anon_control` false confirm,
 * plus 38 that v1 rejects for other reasons, a numeric-only id never addressing the anchor's object) on 1,218 capsules.
 */
const KNOWN_MIGRATION_FP_GAPS_AFTER_P2B2 = 29
/**
 * Measured TP parity after P-2b-1 (monotone from here: a later slice may only raise it). P-2b-0 measured 5. The grant
 * window fails closed on 2 of those by design, the same way the authz bridge does: `r305-c10v12-dotted-enum-code-tp`
 * (`grant_window_unattested_link`: the prober's own listing volunteers values the anchor also carries, and fresh tenants
 * are unattested) and `r305-vobm-a-mount-prefix-anchor-read-tp` (`grant_window_token_relay`: an HTML owner read has no
 * readable issued plane, so it may have issued any token). Recall loss is the price of 0 FP until the primitive gains
 * an attestation for each case.
 */
const KNOWN_TP_PARITY_AFTER_P2B1 = 3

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
  // P-2b burn-down ratchet: 195 -> P-2b-1 (123) -> P-2b-2 (29) -> P-2b-3 (0); 2C-2 blocked until === 0
  assert.ok(
    fpFalseConfirm <= KNOWN_MIGRATION_FP_GAPS_AFTER_P2B2,
    `causal false confirms grew: ${fpFalseConfirm} > ${KNOWN_MIGRATION_FP_GAPS_AFTER_P2B2} (ids in P2B_PARITY_SUMMARY)`,
  )
  assert.ok(
    tpConfirmed >= KNOWN_TP_PARITY_AFTER_P2B1,
    `causal TP parity regressed: ${tpConfirmed}/${tpTotal} < ${KNOWN_TP_PARITY_AFTER_P2B1}`,
  )
})
