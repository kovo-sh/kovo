# C-ID-KEY: secondary-FK anchor admits `pk` and positional `<entity>_id` row ids

- Date: 2026-12-12
- Scope: `src/server/kernel/oracles/tenancy-secondary-fk.ts` (`evaluateSecondaryFkWrite` and its private relation
  walkers only; the exported `ID_KEY_RE` / `hasOwnId` / `findObjectById` shared with other tenancy oracles are
  unchanged). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. The host baseline harvester (`baselineIdKeyKind` in
  `src/server/verify/inline/live-tenancy-baseline-helpers.ts`) mints `victim_baseline_id` anchors from `pk` keys and
  from a row's positional `<x>_id` key. The kernel only recognised `ID_KEY_RE` keys, so it found no victim parent row
  for those mints and rejected `secondary_fk_write` with `victim_anchor_unverified` on Django/Rails-style listings (a
  false negative).

## Audit IDs

| ID                          | Surface                                             | Defect                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| JUDGE-C-ID-KEY-SECONDARY-FK | `tenancy-secondary-fk.ts` anchor row-id recognition | Kernel omitted `pk` and positional `<x>_id` row ids that the host mints, so valid anchors went unverified. | `isSelfIdKey` adds exact `pk` to the secondary-FK self-id keys. `altRowId` admits a `<x>_id` key as a collection row's own id only when the row has no self key and no nested keyed record, and exactly one candidate is left after dropping tenant-marker keys, keys of the FK being written (those keep the FK-ref baseline-disjointness gate), and values repeated on a sibling row. `tests/kernel-secondary-fk-pk-and-suffix-keys.test.ts`; corpus `r305-secondary-fk-shared-suffix-id-fp`. |

## Notes

- Fail-closed direction: the `<x>_id` rule applies only to collection rows in the victim anchor. Every downstream gate
  is unchanged: attacker parent-collection baseline, `baseline_object_in_attacker_collection`, publicness / share
  veto, intervening mutation, anti-reflection, and readback attach. In the relation walkers, `pk` only adds
  recognition the same way `id` already does. Skipping nested `pk` records while searching for the canary makes that
  walk stricter.
- Rows with two candidate `<x>_id` keys (for example `media_id` plus a principal `user_id`) stay rejected. That is an
  accepted false negative: no key-name wordlist is used to choose between them.
- No existing corpus case has an anchor row without an `ID_KEY_RE` key, so no existing verdict moves.
