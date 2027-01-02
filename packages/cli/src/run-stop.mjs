// @ts-check
// A scan runs in Kovo's server, so it goes on, and spends money, when the command that waits for it ends. The words that say so, and
// the last words of a command that a tool or a person cuts off.
import { IN_BACKGROUND } from './agent-wait.mjs'
import { kovoCommand } from './user-command.mjs'

/** @param {string} runId */
export const stopCommand = runId => kovoCommand(['runs', 'stop', runId, '--json'])

/** For the agent. @param {string} runId */
export const stopText = runId =>
  `When the user says stop, run \`${stopCommand(runId)}\` at once: ending the wait does not end the scan, which goes on spending.`

/** @typedef {(status: string, message: string, data?: object, fixes?: { text: string, command: string }[]) => number} Emit */

/**
 * What a wait for scans says when it is cut off.
 * @param {{ err: (line: string) => void }} ctx @param {Emit | null} emit null: a person reads it @param {string[]} runIds that go on
 * @returns {number | null} what the command ends with; null: as the signal ends it
 */
export function tellCutOff(ctx, emit, runIds) {
  if (runIds.length === 0) return null
  if (emit === null) {
    for (const id of runIds) ctx.err(`The scan ${id} goes on, and spends money. To stop it: ${stopCommand(id).replace(/ --json$/, '')}`)
    return null
  }
  const message = `This wait was interrupted, but no scan was. ${runIds.map(stopText).join(' ')}`
  return emit('interrupted', message, { runId: runIds[0] }, runIds.flatMap(id => [
    { text: 'When the user said stop', command: stopCommand(id) },
    { text: `Else wait for the scan again${IN_BACKGROUND}`, command: kovoCommand(['wait', id, '--json']) },
  ]))
}

const SIGNALS = /** @type {const} */ (['SIGINT', 'SIGTERM'])

/**
 * Do `work`. A signal that ends this command meanwhile is answered first.
 * @template T @param {() => number | null} tell prints the answer, and gives the exit code; null: the signal ends this process, as it
 *   does without a listener @param {() => Promise<T>} work @returns {Promise<T>}
 */
export async function orTellCutOff(tell, work) {
  const off = () => {
    for (const signal of SIGNALS) process.off(signal, onSignal)
  }
  const onSignal = (/** @type {NodeJS.Signals} */ signal) => {
    off()
    const code = tell()
    if (code !== null) process.exit(code)
    process.kill(process.pid, signal)
  }
  for (const signal of SIGNALS) process.on(signal, onSignal)
  try {
    return await work()
  } finally {
    off()
  }
}
