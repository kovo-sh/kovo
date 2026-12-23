/**
 * `kovo.prove` SDK surface (`layer: verify`, documentation only): the universal proof marker's member doc and type
 * rendered into `kovo.d.ts` (`prove-prove-api.ts`; its `twins` host custody is `prove-twin-race.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

export const PROVE_MEMBER: SdkMemberSpec = {
  type: '(input: KovoProveInput) => Promise<KovoProveResult>',
  doc: [
    'Universal proof marker: plain `kovo-run` settles a script calling it (no flag, no oracle): mark the ONE `probe` (a thunk',
    'the host runs, or a recorded response) and optionally its `control`, owner `before`/`after` reads (thunk or',
    'recorded; host order `control < before < probe < after`) or one `observe` thunk for both, and the owner-canary',
    '`setup` (a recorded write, or a thunk the host runs first: `setup < control < before < probe`). The host settles',
    'through the one oracle its sealed facts (mints, witness, probe, twins) admit; 2+ confirming oracles fail closed',
    "(`ambiguous_multi_oracle`). Add `witness: { kind }` (or the bare kind: `witness: 'secondary_fk'`) only for a",
    'physical transducer or a clean-twin family (`handle_squat`, `field_scope`). Races / workflow steps: pass',
    "`twins: 'race' | 'race_mutual' | 'prerequisite'` with thunks only; the host re-runs them on one fresh target copy",
    'per twin (the `kovo.sync` burst twin first, then its serial twins) and stamps every settlement role itself.',
    'The script runs twice (fresh mints, live target, no reset in between): create the records it probes in the script.',
  ],
  optional: false,
}
