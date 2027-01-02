/**
 * A confirmation without all its ruled-out explanations does not compile (type-only; never executed, never a
 * `node --test` file). Every `@ts-expect-error` pins one hole; each sits beside a positive control.
 */
import type {
  confirm,
  Confirmed,
  ControlAnswer,
  rule,
  RuledOut,
} from '../../src/server/kernel/causal/ruled-out.ts'
import type { EgressExfilVerdict } from '../../src/server/kernel/oracles/egress-exfil.ts'

declare const makeConfirmed: typeof confirm
declare const decide: typeof rule
declare const isPublic: RuledOut<'public_to_sender'>
declare const isShared: RuledOut<'shared_by_owner'>

type Both = 'public_to_sender' | 'shared_by_owner'
const evidence = { kind: 'example' } as const
type Example<E extends string> = Confirmed<E, typeof evidence>

export const whole: Example<Both> = makeConfirmed(
  { public_to_sender: isPublic, shared_by_owner: isShared },
  evidence,
)
// @ts-expect-error one of the two explanations was not ruled out
export const missing: Example<Both> = makeConfirmed({ public_to_sender: isPublic }, evidence)
export const swapped: Example<Both> = makeConfirmed(
  // @ts-expect-error a proof stands only for its own explanation
  { public_to_sender: isShared, shared_by_owner: isShared },
  evidence,
)

// @ts-expect-error only `rule()` makes a RuledOut
export const handMade: RuledOut<'public_to_sender'> = { by: 'control' }
// @ts-expect-error a copy is no proof
export const copied: RuledOut<'public_to_sender'> = { ...isPublic }

export const ruling = decide(
  'public_to_sender',
  { kind: 'lost', why: 'body_cut' },
  () => 'excludes',
)
export const proof: RuledOut<'public_to_sender'> | null =
  ruling.kind === 'ruled_out' ? ruling.proof : null

// @ts-expect-error an undecided explanation has no proof to pass on
export const unread = ruling.proof

// @ts-expect-error a lost control says why, from a closed list
export const vague: ControlAnswer<string> = { kind: 'lost', why: 'something else' }

const egress = {
  kind: 'egress_exfil',
  probeExchangeId: 'p',
  controlExchangeId: 'c',
  victimSecretSha256: '00',
} as const
export const confirmedEgress: EgressExfilVerdict = makeConfirmed(
  { public_to_sender: isPublic },
  egress,
)
// @ts-expect-error an oracle cannot write `confirmed: true` by itself
export const literal: EgressExfilVerdict = { ...egress, confirmed: true }
