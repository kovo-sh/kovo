/**
 * C84-W2 (M5): custody obligation -> legacy reject code, one bijective map per channel (pure k2 support leaf).
 *
 * A custody breach keeps the reject code its oracle emitted before the core was unified, so `rejectedBy` signatures,
 * the reject lattice and every corpus pin stay put. The map is checked at compile time: every obligation maps to one
 * code (total), no two obligations share a code (injective), and every legacy custody code is reached (surjective). A
 * k2 leaf cannot import a k3 oracle's reject union, so the codes are spelled here and the oracle's own `no(code, ...)`
 * call checks them against its union.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { CustodyObligation } from './custody-channels.ts'

/** `egress_exfil` reject codes a custody breach decides (a subset of `EgressExfilRejectCode`). */
type EgressCustodyRejectCode = 'egress_exfil_malformed_input' | 'egress_exfil_secret_public'

/** `true` only when no two keys of `M` share a value. */
type Injective<M extends Readonly<Record<string, string>>> = {
  [K in keyof M]: M[K] extends M[Exclude<keyof M, K>] ? false : true
}[keyof M]

/** `M` itself when it is a bijection from `O` onto `C`, else `never` (the argument then fails to type-check). */
type Bijection<M extends Readonly<Record<O, C>>, O extends string, C extends string> = [
  Exclude<keyof M, O>,
] extends [never]
  ? [C] extends [M[O]]
    ? false extends Injective<M>
      ? never
      : M
    : never
  : never

const bijection =
  <O extends string, C extends string>() =>
  <const M extends Readonly<Record<O, C>>>(map: M & Bijection<M, O, C>): M =>
    Object.freeze(map)

/** `egress_exfil`: an arm token held outside its own arm is malformed custody; a principal_b secret held outside is public. */
export const EGRESS_CUSTODY_REJECT_CODES = bijection<CustodyObligation, EgressCustodyRejectCode>()({
  token_exclusive: 'egress_exfil_malformed_input',
  secret_confined: 'egress_exfil_secret_public',
})
