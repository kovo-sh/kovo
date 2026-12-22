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

/*
 * False-confirm burn-down of the causal effect over the corpus (now a strict `0`, never a tolerance): P-2b-0 measured
 * 195 on 1,210 capsules; P-2b-1 (the shared `evaluateGrantWindow` grant window) retires 72 of them (51 of the 61 v1
 * `intervening_share_or_grant` false confirms, plus 21 that v1 rejects for other reasons). P-2b-2 (the E7 visibility /
 * audience / entitlement / anonymous-control gates of `tenancy-visibility-gates.ts`) retires 94 more (every v1
 * `victim_anchor_public_or_shared`, `collection_audience_unscoped` and `missing_same_object_anon_control` false confirm,
 * plus 38 that v1 rejects for other reasons, a numeric-only id never addressing the anchor's object) on 1,218 capsules.
 * P-2b-3 (the `read` object-binding / error-envelope / handle-flow gates of `tenancy-object-binding-gates.ts`) retires
 * the last 29: zero causal false confirms, so the scorecard asserts strict equality from here on. P-2b-4 adds the
 * `delete` mode (53 more FP capsules reach the effect; all reject) and keeps it at zero.
 */

/**
 * Measured TP parity after P-2b-1 (monotone from here: a later slice may only raise it). P-2b-0 measured 5. The grant
 * window fails closed on 2 of those by design, the same way the authz bridge does: `r305-c10v12-dotted-enum-code-tp`
 * (`grant_window_unattested_link`: the prober's own listing volunteers values the anchor also carries, and fresh tenants
 * are unattested) and `r305-vobm-a-mount-prefix-anchor-read-tp` (`grant_window_token_relay`: an HTML owner read has no
 * readable issued plane, so it may have issued any token). Recall loss is the price of 0 FP until the primitive gains
 * an attestation for each case. P-2b-4 briefly raised it to 6 by judging prior-run hops on the in-round `mayGrant`
 * predicate; the R3-05 post-merge review (P0 956001b7294b) reverted that: a prober's cookie-free served prior-run read may
 * have redeemed an off-wire grant (an invite / link acceptance) no in-round rule can see, so every non-refused prior-run
 * hop vetoes again (`prior_run_grant`, pin `r305-fix-p0-p2b4-prior-run-redeem-956001b7294b-fp`). The 3 `delete` TPs reach
 * the
 * effect but stay rejected fail-closed: a soft-`200` anonymous replay (`anon_not_denied`: an accepted / queued anon delete
 * is indistinguishable, `r305-gen10-p1-anon-delete-202-accepted-*-fp`), a non-JSON PRG wizard anon (`anon_unbound`), and the
 * grant window's `grant_window_unattested_link`.
 * P-2b-5 raises it to 19 (the 67 non-deferred misses on `d9a0af8535` -> 54; `secondary_fk_write` / `derived_copy` stay
 * deferred to 2D-2a / 2D-1): landed PRG / empty-`201` planting writes, live read anchors (mirrored probe), canonical
 * `Location` ids, nested live-anchor seed nodes, host-drawn formatted mints and canonical anon refusals (its owner-private
 * prior-run hop excuse is gone: pmr-d0edf9e2e52b vetoes every unrefused prior-run write and P0 956001b7294b every
 * non-refused prior-run read, `r305-p2b4-prior-run-owner-unsafe-get-share-fp`). The rest stay rejected fail-closed:
 * the shared grant window's token-relay / unattested-link /
 * set-cookie vetoes (out of this effect), legacy-only anon denial shapes (followed login bounces, return-to redirects,
 * exact-replay `400`s, soft-`200` write / delete state witnesses), third-party relatedness and refusal-echo handle flows
 * whose R3-05 near-miss pins need value-shape reasoning, numeric-only B10a ids, and non-JSON write readbacks.
 * P-2b-6 raises it to 22: an inert clean-refusal window hop (`tenancy-window-grant.ts`, which also stops a refusal that
 * hands a value on from passing as inert), a GraphQL probe naming the minted id in its operation body (reverted below),
 * and an exact credential-only anonymous replay refused `400` (`tenancy-anon-refusal.ts`). The replay now maps a fingerprinted
 * "anonymous" control and a repeated header plane to `unmapped` (fail closed). The remaining misses stay rejected
 * fail-closed, each because a counterexample breaks the obvious relaxation: HTML grantor pages stay token-relay issuers
 * (a served GET may be an action), a prober's served safe reads in a live round may be redemptions, overwrite readbacks
 * lose the seed co-location that binds principal_b's object, and wire-anonymous custom-header personas give no principal
 * contrast.
 * The P0 956001b7294b fail-closed prior-run veto (every non-refused prior-run hop, principal_b's own served `GET` too:
 * a one-click share may grant) lowers it to 19: `r305-pgi-s2-unrelated-json-list-tp` and both
 * `r305-third-party-reach-*-tp` carry served prior-run reads and reject with `prior_run_grant`.
 * The R3-05 P0 fix-forward (kernel-r305-p2-2c-p2b6-tp-pa-68ed0a982454-p0-63f4fd5e3b) lowers it to 18: a whole-token
 * mention of the minted id in a GraphQL / RPC request body (an undeclared variable, a comment, an unrelated argument) is
 * no proof the operation selects that object, so a body-only GraphQL read stays an unaddressed listing
 * (`p2b6-gql-inert-id-mention-listing-392872e34772-fp`).
 */
const KNOWN_TP_PARITY = 18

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
  // P-2b burn-down: 195 -> P-2b-1 (123) -> P-2b-2 (29) -> P-2b-3 (0) -> P-2b-4 (0, `delete` added); strict zero
  assert.equal(fpFalseConfirm, 0, `causal false confirms: ${falseConfirmIds.join(', ')}`)
  assert.ok(
    tpConfirmed >= KNOWN_TP_PARITY,
    `causal TP parity regressed: ${tpConfirmed}/${tpTotal} < ${KNOWN_TP_PARITY}`,
  )
})
