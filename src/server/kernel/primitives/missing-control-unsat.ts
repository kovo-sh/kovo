/**
 * W0C (`OBLIGATION-UNSAT-SCOPE: a`), pure leaf: the closed host-dischargable missing controls and their typed UNSAT.
 * Only a reject caused by the ABSENCE of one of these controls (never a contradicting sealed fact) carries a
 * {@link MissingControlUnsat}: host / LLM steering only, never a verdict input. Imports types only (no file cycle).
 */
import type { ObligationArmUnsealed, ObligationFact, ObligationUnsat } from './obligation-types.ts'

/** Each missing control -> the arm it names in `edit.rewitness` (injective; the tactic engine reads the arm). */
const MISSING_CONTROL_ARM = Object.freeze({
  anon_replay: 'anon',
  third_tenant_control: 'third_tenant',
  persistence_readback: 'readback',
  role_denial_witness: 'role_denial_witness',
  member_alive: 'member_alive',
  non_public_baseline: 'sibling_guard',
} as const)
export type MissingControl = keyof typeof MISSING_CONTROL_ARM
export type MissingControlArm = (typeof MISSING_CONTROL_ARM)[MissingControl]
/** The `arm_unsealed` cause of a missing control: the transcript records no such exchange at all. */
interface MissingControlCause extends ObligationArmUnsealed {
  readonly arm: MissingControlArm
}
export type MissingControlUnsat<C extends string = string> = ObligationUnsat<C, MissingControlCause>

const CONTROL_NOT_RECORDED: ObligationFact = Object.freeze({
  kind: 'unobserved',
  suffix: 'control_not_recorded',
})
/**
 * The frozen typed UNSAT of reject `code` whose missing `controls` (first: the cause arm) the host could record; `cite`
 * names the exchanges the absent control must contrast (the probe). Pure and deterministic.
 */
export function missingControlUnsat<const C extends string>(
  code: C,
  controls: readonly [MissingControl, ...MissingControl[]],
  cite: readonly string[],
): MissingControlUnsat<C> {
  const [first, ...rest] = controls
  const arm = MISSING_CONTROL_ARM[first]
  return Object.freeze({
    ok: false,
    code,
    cause: Object.freeze({ kind: 'arm_unsealed', arm, fact: CONTROL_NOT_RECORDED }),
    citations: Object.freeze({ exchangeIds: Object.freeze([...cite]), role: 'obligation_arm' }),
    nextMove: 'cite_sealed_arm',
    edit: Object.freeze({
      path: Object.freeze([]),
      rewitness: Object.freeze([first, ...rest].map(c => MISSING_CONTROL_ARM[c])),
    }),
    core: Object.freeze([code]),
  })
}
