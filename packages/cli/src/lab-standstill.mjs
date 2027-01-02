// @ts-check
// A lab that still stands still because the lab copy gate went away in the middle of a copy. Docker starts a gate again that ended by
// itself, and that one lets the lab go on; one that somebody ended (`docker kill`) stays off. Then every `kovo setup` lets the lab go
// on, whichever app is chosen, and `kovo status` and `kovo doctor` name it. While a gate runs, a paused lab is its work.
import { mayHaveGate } from './lab-copy-gate.mjs'
import { gateId, letLabsGoOn, pausedContainers } from './lab-copy-leftovers.mjs'
import { lastLine } from './lab-network.mjs'
import { recordedLabs } from './lab-record.mjs'
import { labFolder } from './lab-stop.mjs'
import { STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { whyNotStarted } from './stack-engine.mjs'

/**
 * @typedef {Pick<import('./lab-network.mjs').LabEngine, 'docker' | 'kovoProject'>} Engine
 * @typedef {{ now: () => number }} Ctx
 * @typedef {{ kind: 'none' } | { kind: 'still', labs: string[] } | { kind: 'unknown', reason: string }} Standing `labs`: compose projects
 */

/** Docker is asked nothing while this Kovo never had a gate. @param {() => Engine} engineOf @param {string} home @returns {Promise<Standing>} */
async function standing(engineOf, home) {
  const ours = mayHaveGate(home) ? recordedLabs(home) : []
  if (ours.length === 0) return { kind: 'none' }
  const { docker, kovoProject } = engineOf()
  // The gate first: what is paused after it was seen to be gone, no gate works on.
  const gate = await gateId(docker, kovoProject)
  if (gate.code !== 0) return { kind: 'unknown', reason: lastLine(gate) }
  if (gate.stdout.trim() !== '') return { kind: 'none' }
  const { listed, paused } = await pausedContainers(docker, ours)
  if (listed.code !== 0) return { kind: 'unknown', reason: lastLine(listed) }
  const labs = [...new Set(paused.map(({ lab }) => lab))]
  return labs.length === 0 ? { kind: 'none' } : { kind: 'still', labs }
}

/** @param {Ctx} ctx @param {string} home @param {string} project */
const nameOf = (ctx, home, project) => `the lab of ${labFolder(ctx, home, project) ?? project}`

/**
 * The labs that stand still with nobody at work on them, each with what lets it go on. It changes nothing.
 * @param {Ctx} ctx @param {() => Engine} engineOf @param {string} home @returns {Promise<{ what: string, next: string }[]>}
 */
export async function labsStandingStill(ctx, engineOf, home) {
  const found = await standing(engineOf, home)
    .catch(error => ({ kind: /** @type {const} */ ('unknown'), reason: whyNotStarted(error) }))
  const next = `\`${STEP_COMMAND_RESUME}\` lets it go on.`
  switch (found.kind) {
    case 'none':
      return []
    case 'unknown':
      return [{ what: `Kovo could not check whether a lab stands still: ${found.reason}`, next: 'Run `kovo doctor` to look at Docker.' }]
    case 'still':
      return found.labs.map(lab => ({
        what: `${nameOf(ctx, home, lab)} stands still: its containers are paused, and the helper that pauses a lab to copy its data is gone`,
        next,
      }))
  }
}

/**
 * Let those labs go on. @param {Ctx} ctx @param {() => Engine} engineOf @param {string} home
 * @returns {Promise<string[]>} what there is to say of it
 */
export async function endStandstill(ctx, engineOf, home) {
  const found = await standing(engineOf, home)
  if (found.kind === 'none') return []
  if (found.kind === 'unknown') return [`Kovo could not check whether a lab stands still: ${found.reason}.`]
  const names = found.labs.map(lab => nameOf(ctx, home, lab)).join(', ')
  const done = await letLabsGoOn(engineOf().docker, found.labs)
  return [
    done.kind === 'done'
      ? `Kovo let ${names} go on. It stood still since the helper that copies its data was gone.`
      : `Kovo could not let ${names} go on, which stands still: ${done.reason}. \`docker unpause <container>\` does it by hand.`,
  ]
}
