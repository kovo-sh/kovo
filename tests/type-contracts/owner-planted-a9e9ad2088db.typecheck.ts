/**
 * The secrets an anonymous replay keeps never pass for the owner's planted values, checked by `tsc` only (never executed).
 * If they fit again, the `@ts-expect-error` goes unused and `tsc` fails with TS2578.
 */
import type { AnonControlPlan } from '../../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import type {
  ownerPlantedOf,
  showsOwnerPlanted,
} from '../../src/server/verify/coding-prove/choreography/owner-planted.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../../src/server/verify/coding-prove/prove-round-state.ts'

declare const planted: typeof ownerPlantedOf
declare const shows: typeof showsOwnerPlanted
declare const answer: RecordedProveExchange
declare const state: RoundState
declare const plan: AnonControlPlan

shows(answer, planted(state, plan))
// @ts-expect-error a kept secret may be the prober's own mint, which a page can repeat to anybody
shows(answer, plan.keepSecrets)
// @ts-expect-error nor does wrapping its text make it the owner's
shows(answer, [{ value: plan.keepSecrets[0]! }])
