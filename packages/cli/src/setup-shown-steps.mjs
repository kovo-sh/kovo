// @ts-check
// The steps of `kovo setup` as a person sees them. They only go forward: a step that was shown as passed is not shown again, and
// none is shown after a later one. Work of an earlier step that has to be done again (the server restarts on the image this Kovo pins,
// the lab comes back after an update) is told in the line under the step that runs. `kovo lab boot` shows its one step the same way.
import { JOB_STARTING } from './background-job.mjs'
import { SETUP_STEPS } from './setup-state.mjs'
import { shortTitle } from './terminal-progress.mjs'

/** @typedef {import('./setup-state.mjs').SetupStep} SetupStep */

/**
 * What each step does and how long that usually takes, for setup's own display and for the overview (`setup-overview.mjs`).
 * `more`: what setup's own display adds to the time. How long `model_key` takes is up to the user.
 * @type {Readonly<Record<SetupStep, { title: string, usual: string, more: string }>>}
 */
export const STEP_TITLES = Object.freeze({
  preflight: { title: 'Checking this computer', usual: 'about 5 seconds', more: '' },
  runtime: { title: 'Preparing the sandbox', usual: 'a few seconds to several minutes', more: '' },
  start: { title: 'Starting Kovo', usual: 'about 5 minutes the first time', more: ', mostly loading the images; faster later' },
  model_key: { title: 'Connecting OpenRouter', usual: '', more: '' },
  app: { title: 'Choosing the app', usual: 'about a minute', more: ', plus time to clone if needed' },
  lab_boot: { title: 'Starting the app in the lab', usual: 'typically a few minutes', more: '' },
  ready: { title: 'Finishing setup', usual: 'a few seconds', more: '' },
})

/**
 * @param {{ lines: Pick<ReturnType<typeof import('./terminal-progress.mjs').stepLines>, 'begin' | 'progress' | 'hasJob' | 'jobTook'
 *   | 'end'>, headOf: (step: SetupStep) => string, keyTitle: () => string, plainLine: (head: string, title: string) => string,
 *   isOpen: (step: SetupStep) => boolean, now: () => number }} port `headOf`: what stands before the title; `keyTitle`: the title of
 *   `model_key`; `plainLine`: a step where lines are plain; `isOpen`: setup has not passed this step yet
 */
export function shownSteps({ lines, headOf, keyTitle, plainLine, isOpen, now }) {
  /** @type {SetupStep | null} */
  let running = null
  /** The place of the last step that was shown. */
  let furthest = -1
  /** The earlier step whose work is done again under the running one. @type {{ step: SetupStep, text: string } | null} */
  let again = null

  /** @param {SetupStep} step */
  const titleOf = step => {
    const { title, usual, more } = STEP_TITLES[step]
    return step === 'model_key' ? keyTitle() : `${title} (${usual}${more})`
  }

  /** @param {SetupStep} step */
  const begin = step => {
    const [head, title] = [headOf(step), titleOf(step)]
    running = step
    furthest = SETUP_STEPS.indexOf(step)
    lines.begin({ head, title, line: plainLine(head, title) })
  }

  const doneAgain = () => {
    if (again === null) return
    again = null
    lines.progress(null, null, now())
  }

  /** The step that runs is over. @param {import('./terminal-progress.mjs').StepEnd} how */
  const end = how => {
    lines.end(how)
    running = null
    again = null
  }

  return {
    end,
    /** Setup works on `step` now. @param {SetupStep} step @returns {boolean} this is new to the user */
    show(step) {
      if (running === step) {
        doneAgain()
        return false
      }
      if (again?.step === step) return false
      if (SETUP_STEPS.indexOf(step) > furthest) {
        again = null
        begin(step)
        return true
      }
      if (running === null) begin(SETUP_STEPS.slice(furthest + 1).find(isOpen) ?? 'ready')
      const title = shortTitle(titleOf(step))
      again = { step, text: step === 'model_key' ? title : `${title} again` }
      // Setup may only look whether Kovo still runs: its job says when it does start.
      lines.progress(step === 'start' ? null : again.text, null, now())
      return true
    },
    /** `step` is over, if it is the one that runs or is done again. @param {SetupStep} step */
    over(step) {
      if (running === step) end('done')
      else if (again?.step === step) doneAgain()
    },
    /**
     * The background job of the step has ended, and worked for `ms`. That of an earlier step is not what the running one is about.
     * @param {number} ms
     */
    jobTook(ms) {
      if (again === null) lines.jobTook(ms)
    },
    /** What the background job of the step reports. @param {{ progress: any, startedAt: number }} job */
    job({ progress, startedAt }) {
      lines.hasJob()
      const starting = progress.label === JOB_STARTING.label && progress.step === JOB_STARTING.step
      // A job that has not published progress yet has nothing to show under its own step.
      if (starting && again === null) return
      const now = 'database' in progress ? `${progress.label}; ${progress.database}` : progress.label
      const label = again === null ? now : starting ? again.text : `${again.text}: ${now}`
      lines.progress(label, 'amount' in progress ? progress.amount : null, startedAt)
    },
  }
}
