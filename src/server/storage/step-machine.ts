/**
 * What a follow-up of the operator can be (a row of `chain_steps`), what can happen to it, and what follows.
 * `RunsRepository` owns the stored state (`interlock/owner.ts`).
 */
import type { ChainStepStatus } from '../../step-status.ts'
import { type AnyOf, events, ignore, machine, states } from '../interlock/machine.ts'
import { hiddenText, type HiddenText } from '../core/redact/hidden-text.ts'
import { assertNever } from '../run-status.ts'

export const Step = states('storage.step.Step', {
  /** The model gets it with the next chat turn of the running scan. */
  Waiting: {},
  Answered: {},
  /** The model could not be reached. */
  Unanswered: {},
  Canceled: {},
  /** Its host left the approved scope. */
  Revoked: {},
})
export type Step = AnyOf<typeof Step>

export const OnStep = events('storage.step.OnStep', {
  Answer: {},
  Fail: {},
  Cancel: {},
  ReviseGoal: {},
  RevokeScope: {},
  RunEnded: {},
})
export type OnStep = AnyOf<typeof OnStep>

export const NoStep = {
  Ended: 'This follow-up is already closed.',
  RunEnded: 'This run has ended, so the model cannot get a follow-up.',
  OutOfScope: 'The host of this follow-up is not in the approved scope. Approve it first.',
  NoModel: 'The model cannot get a follow-up: no model profile is ready. Add one in Settings.',
} as const
export type NoStep = (typeof NoStep)[keyof typeof NoStep]

/** What the operator reads under a follow-up that closes before the model has answered it. */
export const UNANSWERED_BECAUSE: Readonly<
  Record<Exclude<OnStep['kind'], 'Answer' | 'Fail'>, HiddenText>
> = {
  Cancel: hiddenText`You canceled this follow-up. The model does not answer it.`,
  ReviseGoal:
    hiddenText`The goal changed before the model answered this follow-up. Send it again if you still need it.`,
  RevokeScope: hiddenText`The host of this follow-up left the approved scope before the model answered it.`,
  RunEnded: hiddenText`The run ended before the model answered this follow-up.`,
}

const over = {
  Answer: NoStep.Ended,
  Fail: NoStep.Ended,
  Cancel: ignore,
  ReviseGoal: ignore,
  RevokeScope: ignore,
  RunEnded: ignore,
} as const

export const step = machine<typeof Step, typeof OnStep, NoStep>(Step, OnStep, {
  Waiting: {
    restarted: ignore, // its message is stored too, so the resumed scan asks the model
    on: {
      Answer: () => Step.Answered(),
      Fail: () => Step.Unanswered(),
      Cancel: () => Step.Canceled(),
      ReviseGoal: () => Step.Canceled(),
      RevokeScope: () => Step.Revoked(),
      RunEnded: () => Step.Canceled(),
    },
  },
  // What the model was told about a host that has left the scope no longer counts.
  Answered: { restarted: ignore, on: { ...over, RevokeScope: () => Step.Revoked() } },
  Unanswered: { restarted: ignore, on: { ...over, RevokeScope: () => Step.Revoked() } },
  Canceled: { restarted: ignore, on: over },
  Revoked: { restarted: ignore, on: over },
})

// The column of the step's row
export const stepStatusOf = (s: Step): ChainStepStatus => {
  switch (s.kind) {
    case 'Waiting':
      return 'ready'
    case 'Answered':
      return 'complete'
    case 'Unanswered':
      return 'model_failure'
    case 'Canceled':
      return 'canceled'
    case 'Revoked':
      return 'tainted'
    default:
      return assertNever(s, 'Unhandled step state')
  }
}
const KINDS: Readonly<Record<ChainStepStatus, Step['kind']>> = {
  ready: 'Waiting',
  complete: 'Answered',
  model_failure: 'Unanswered',
  canceled: 'Canceled',
  tainted: 'Revoked',
}
export const loadStep = (row: Readonly<Record<string, unknown>>): unknown => ({
  kind: Reflect.get(KINDS, String(row['status'])),
  status: row['status'], // only for the message about a status we do not know
})
