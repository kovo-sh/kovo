/**
 * A step is a follow-up of the operator: a message that the model is to answer. These are the words stored for it, each with
 * the text a person reads. What moves a step from one to the next is in `src/server/storage/step-machine.ts`. Browser-safe.
 */
export const STEP_STATUS = {
  ready: 'Waits for the model',
  complete: 'Answered',
  model_failure: 'Model not reached',
  canceled: 'Canceled',
  tainted: 'Host left the scope',
} as const

export type ChainStepStatus = keyof typeof STEP_STATUS

/** Whether the model still has to answer, so the operator can cancel it. */
export const isOpenStep = (step: { readonly status: ChainStepStatus }): boolean =>
  step.status === 'ready'
