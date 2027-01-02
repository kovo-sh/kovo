/**
 * When a lab stands still for its private copies (`layer: runtime`): what the gate says of it while it freezes the lab, as messages
 * of the run. The run's events keep them (`run-fork-launch-log.ts`), for the overview of the scan and for its report.
 */
import { channel } from 'node:diagnostics_channel'

/** One message when the lab of a run begins to stand still: `{ runId }`. */
export const LAB_STANDS_STILL = 'lab.fork.lab_stands_still'
const standsStill = channel(LAB_STANDS_STILL)
/** One message for each of those once that is over: `{ runId, stoodMs }`. `stoodMs` is null when Kovo does not know that the lab goes on. */
export const LAB_STOOD_STILL = 'lab.fork.lab_stood_still'
const stoodStill = channel(LAB_STOOD_STILL)

/** One freeze, as its caller hears of it. */
export class LabStandstill {
  readonly #runId: string
  #heard = 0
  #since: number | null = null
  /** The gate went away over the freeze, and no other one has answered since. */
  #isGateAway = false

  constructor(runId: string) {
    this.#runId = runId
  }

  /** The gate's interim answers to a `freeze` (`src/domain/lab-copies.ts`): its turn, the lab stands still, the lab goes on. */
  interim(): void {
    this.#heard += 1
    if (this.#heard === 2) {
      this.#since = performance.now()
      standsStill.publish({ runId: this.#runId })
    }
    if (this.#heard === 3) this.over()
  }

  gateAway(): void {
    this.#isGateAway = true
  }

  /** A gate that runs again has let the lab go on before it takes a request. */
  gateBack(): void {
    this.#isGateAway = false
  }

  /** No more comes. While the gate is away, the lab may stand still yet. */
  over(): void {
    if (this.#since === null) return
    const stoodMs = this.#isGateAway ? null : Math.round(performance.now() - this.#since)
    this.#since = null
    stoodStill.publish({ runId: this.#runId, stoodMs })
  }

  /** What the run hears when the gate does not come back: nothing lets a lab go on that it had paused. */
  get endedOver(): string {
    const ended =
      'The helper that makes private copies of a lab ended while it worked on this lab, and did not start again.'
    const still = ' The lab stands still since then: `kovo setup` lets it go on.'
    return this.#since === null ? ended : `${ended}${still}`
  }
}
