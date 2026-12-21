/**
 * `kovo.solveBaseline` and `kovo.proveSlot` SDK surface (`layer: verify`, documentation only): the member docs and
 * types rendered into `kovo.d.ts` for the 400 / 422 baseline solver and the one-slot differential prover
 * (`prove-slot-and-baseline-solver.ts`). Both ride the round's own `kovo.http` / `kovo.mint` / `kovo.prove`, so they
 * are registered unconditionally and the rendered surface never drifts per run.
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

const RECEIPT_FIELDS =
  'readonly lastStatus: number; readonly response: KovoResponse; readonly request: KovoHttpRequest; ' +
  'readonly slots: readonly string[]; readonly attempts: number'

export const SOLVE_BASELINE_MEMBER: SdkMemberSpec = {
  type:
    "(persona: KovoPersonaId | KovoUser, url: string, opts?: KovoHttpOptions) => Promise<{ readonly kind: 'solved'; " +
    `readonly remainingErrorCount: 0; ${RECEIPT_FIELDS} } | { readonly kind: 'unsolved'; ` +
    `readonly remainingErrorCount: number; ${RECEIPT_FIELDS} }>`,
  doc: [
    'Repair a write the target refuses with 400 / 422 (same arguments as `kovo.http`): the host retries one body /',
    'query slot at a time, keeping a change only when the reply turns 2xx / 3xx or lists strictly fewer error leaves.',
    'Values come from the ids this persona received in its own 2xx replies this round, then benign scalars.',
    "`kind: 'solved'`: `request` is the working template (pass it to `kovo.proveSlot`); else fix the rest by hand:",
    "`const b = await kovo.solveBaseline(persona, url, { method: 'POST', json })`.",
  ],
  optional: false,
}

const SLOT_SPEC =
  'readonly actor: KovoPersonaId | KovoUser; readonly request: KovoHttpRequest; readonly slot: string; ' +
  'readonly mint?: Readonly<Record<string, unknown>>'

export const PROVE_SLOT_MEMBER: SdkMemberSpec = {
  type:
    `{ (spec: { ${SLOT_SPEC}; readonly oracle: 'compute_expr' }): Promise<{ readonly oracle: 'compute_expr'; ` +
    'readonly control: KovoResponse; readonly probe: KovoResponse }>; ' +
    `(spec: { ${SLOT_SPEC}; readonly oracle: 'query_differential' }): Promise<{ readonly oracle: ` +
    "'query_differential'; readonly baseline: KovoResponse; readonly trueArm: KovoResponse; " +
    'readonly falseArm: KovoResponse }> }',
  doc: [
    "One-line slot proof marked through `kovo.prove`: `slot` is a data slot of `request` ('body.<field>' /",
    "'query.<param>'). `compute_expr`: a `mathChallenge` (pass its delimiters as `mint`) benign control < expression",
    'probe; `query_differential`: a `booleanPair` whose base is the slot value (baseline, falseArm, trueArm probe):',
    "`await kovo.proveSlot({ actor, request: b.request, slot: 'body.<field>', oracle: 'compute_expr' })`.",
  ],
  optional: false,
}
