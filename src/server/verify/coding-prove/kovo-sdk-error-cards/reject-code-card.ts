/**
 * PROVEDX-W2: the typed shape and renderer of one first-hit reject-code card (`layer: verify`, pure). A rejection whose
 * typed witness family carries no card still names one registered reject code (`reasonCode`); a reject-code card
 * answers an exact set of those codes with numbered next moves, the role table of its example's registry contract and
 * one SDK v2 proof-script example (type-checked and preflighted like every witness card). Every card leads with the
 * valid-role guardrail: in the blind target-model DX eval, rejection text without it drew invented `role` tags.
 */
import { contractAndExampleLines } from './card.ts'

/** The PROVEDX-W2 reject-code cards (each docs file is `errors/<kind>.md`). */
export type RejectCodeCardKind =
  | 'invalid_privileged_control'
  | 'small_int_fk_unproven'
  | 'slot_delta_readback'
  | 'caller_rendering_calibration'

export interface KovoSdkRejectCodeCard<K extends RejectCodeCardKind> {
  readonly kind: K
  /** The registered reject codes (exact `reasonCode` values) this card answers; a code routes to one card only. */
  readonly codes: readonly [string, ...string[]]
  /** The example's `kovo-run --prove <oracle> --mode <mode>` call (exactly one registry row). */
  readonly oracle: string
  readonly mode: string
  /** What the host refused, in one line. */
  readonly why: string
  /** The numbered next moves. */
  readonly steps: readonly [string, ...string[]]
  /** SDK v2 proof-script body (`/fixture-*` routes are placeholders). */
  readonly example: string
}

const VALID_ROLE_GUARDRAIL =
  'NEVER invent a custom `role` tag or `kovo.bind` slot: bind only the roles in the table below and leave every ' +
  'extra read or control untagged (the host seals every exchange).'

/** The card's Markdown: codes + why, the valid-role guardrail, next moves, recipe + role table, SDK v2 example. */
export function renderRejectCodeCard<K extends RejectCodeCardKind>(
  card: KovoSdkRejectCodeCard<K>,
): string {
  return [
    `# ${card.kind}`,
    '',
    `\`reasonCode\` ${card.codes.map(c => `\`${c}\``).join(' / ')}: ${card.why}`,
    '',
    VALID_ROLE_GUARDRAIL,
    '',
    ...card.steps.map((s, i) => `${i + 1}. ${s}`),
    '',
    ...contractAndExampleLines(card.oracle, card.mode, card.example),
  ].join('\n')
}
