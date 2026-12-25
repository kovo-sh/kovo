/**
 * `kovo.prove` SDK surface (`layer: verify`, documentation only): the universal proof marker's member doc and type
 * rendered into `kovo.d.ts` (`prove-prove-api.ts`; its `twins` host custody is `prove-twin-race.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

/**
 * The minimal agent-facing surface beside the Web Platform (`user.fetch`, `URL`, `FormData`, `user.newPage()`): the
 * host-custodied members every proof is written with, as the session prompt lists them. The remaining members of
 * `SDK_SURFACE_SPEC` stay typed in `kovo.d.ts` for the oracles whose contract names them.
 */
export const KOVO_CORE_MEMBERS = [
  ...(['origin', 'origins', 'personas', 'users', 'user', 'jar', 'mint'] as const),
  ...(['prove', 'sync', 'fork', 'settle'] as const),
] as const

/** Members that reach a plane `user.fetch` / `user.newPage()` cannot (listed by name beside the core). */
export const KOVO_CHANNEL_MEMBERS = ['browser', 'crossSite', 'ws', 'targetLogs'] as const

export const PROVE_MEMBER: SdkMemberSpec = {
  type: '(input: KovoProveInput) => Promise<KovoProveResult>',
  doc: [
    'Universal proof marker: plain `kovo-run` settles a script calling it (no flag, no oracle): mark the ONE `probe` (a thunk',
    'the host runs, or a recorded response) and optionally its `control`, owner `before`/`after` reads (thunk or',
    'recorded; host order `control < before < probe < after`) or one `observe` thunk for both, and the owner-canary',
    '`setup` (a recorded write, or a thunk the host runs first: `setup < control < before < probe`). The host settles',
    'through the one oracle its sealed facts (mints, witness, probe, twins) admit; 2+ confirming oracles fail closed',
    '(`ambiguous_multi_oracle`). `params` are the settlement params (an object, or `id => ({ objectId: id, .. })` of the',
    '`setup` thunk value); `roles` binds other settlement slots to already recorded responses.',
    "Add `witness: { kind }` (or the bare kind: `witness: 'secondary_fk'`) only for a",
    'physical transducer or a clean-twin family (`handle_squat`, `field_scope`). Races / workflow steps:',
    'make `setup` a thunk and `probe: s => kovo.sync([...])`: the host runs a serial twin, then the burst, each on its own',
    '`setup` state, and reads the raced record around both (or your `observe`). To race on lab copies pass',
    "`twins: 'race' | 'race_mutual' | 'prerequisite'` with thunks only; the host re-runs them on one fresh target copy",
    'per twin (the `kovo.sync` burst twin first, then its serial twins) and stamps every settlement role itself.',
    'The script runs twice (fresh mints; a fresh target copy each, or the live target with no reset): create the records it probes in the script.',
  ],
  optional: false,
}
