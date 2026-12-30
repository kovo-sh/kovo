/**
 * The proof members of the SDK surface (`layer: verify`, documentation only): the core / channel member lists the session
 * prompt prints and the phase blocks' docs and types rendered into `kovo.d.ts` (`prove-fork-blocks.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

/**
 * The minimal agent-facing surface beside the Web Platform (`user.fetch`, `URL`, `FormData`, `user.newPage()`): the
 * host-custodied members every proof is written with, as the session prompt lists them. The remaining members of
 * `SDK_SURFACE_SPEC` stay typed in `kovo.d.ts` for the oracles whose contract names them.
 */
export const KOVO_CORE_MEMBERS = [
  ...(['origin', 'origins', 'personas', 'users', 'user', 'jar', 'mint'] as const),
  ...(['setup', 'control', 'probe', 'sync', 'fork', 'settle'] as const),
] as const

/** Members that reach a plane `user.fetch` / `user.newPage()` cannot (listed by name beside the core). */
export const KOVO_CHANNEL_MEMBERS = ['crossSite', 'ws', 'targetLogs'] as const

/** The phase blocks (`prove-fork-blocks.ts`): the one way to mark a proof, one awaited call per phase. */
export const PHASE_BLOCK_MEMBERS: Readonly<Record<'setup' | 'control' | 'probe', SdkMemberSpec>> = {
  setup: {
    type: '<T>(fn: () => Promise<T> | T) => Promise<T>',
    doc: [
      'Runs first and returns what `fn` returned. A `kovo.sync` probe re-runs it for each twin, so assign ids to an outer',
      '`let` inside `fn`, or take them as the argument of the `kovo.control` / `kovo.probe` thunks. Call it again for each',
      'further step before the probe (after `kovo.control` too): later thunks receive what the last one returned.',
    ],
    optional: false,
  },
  control: {
    type:
      '{ (fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse | null>; ' +
      '(name: KovoControlRole, fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse> }',
    doc: [
      'The benign twin of the probe, run before it: one request, or (browser execution) one `newPage()` visit. Never send',
      'the `browserExecNonce` here. Omit it when the probe calls `kovo.sync`: the host runs the serial twin itself.',
      'Reads after its one write are allowed: it stays that write, and its response is the write response.',
      "`kovo.control('<slot>', fn)` fills that one settlement slot instead, wherever its oracle orders it: `'commit'`",
      "before `kovo.setup`, `'baseline'` before the probe, `'recheck'` or an `'after*'` slot after `kovo.probe`. Call it",
      'again with the same name, one request each, for a slot that takes several (a burst, one arm per run).',
      'Cross-site: open the anonymous `kovo.crossSite` page here and the owner page in `kovo.probe`, each block with its own',
      '`observe`; this call then resolves to `null` and the response is `control` of the probe result.',
    ],
    optional: false,
  },
  probe: {
    type: '(fn: (setup: any) => unknown, opts?: KovoProbeOptions) => Promise<KovoProveResult>',
    doc: [
      'The ONE judged phase; a script calling it is a proof (plain `kovo-run`). `fn` sends one request, or',
      '`kovo.sync([...])` for a race, or plants the `browserExecNonce` and opens the viewer page. `observe` is read right',
      'before and after it; pass `before` / `after` instead to read only one side, or each side differently.',
      'Returns `{ probe, control, before, after }`, each a response or `null` (that arm did not run), never a response',
      'itself: `const { probe } = await kovo.probe(fn); probe.status; await probe.json()`.',
      'Before its write, `fn` may GET the anti-CSRF token that write then sends; any other preparation goes in `kovo.setup`.',
      'The host settles through the one oracle its sealed facts (mints, `witness`, probe) admit; 2+ confirming oracles fail',
      "closed (`ambiguous_multi_oracle`). Add `witness: '<kind>'` only for a physical transducer or a clean-twin family",
      '(`handle_squat`, `field_scope`). A race runs on fresh target copies where the lab can fork, and reads the raced record',
      'around each twin (or your `observe`).',
      'The script runs twice (fresh mints; a fresh target copy each, or the live target with no reset): create the records',
      'it probes in the script.',
    ],
    optional: false,
  },
}
