// @ts-check
// The key of the AI model after the way back from an update (`stack-back.mjs`): the database that comes back names the file of each key it
// had, and a key that was replaced since has none any more. Everything that the way back says and does about that is here.
//
// Whose key the one of setup is, its own notes say: the id of the model it was saved for, which stays the same through an update.
import { leaveNotesToEarlier, loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./server-worked.mjs').ModelKeys} ModelKeys
 * @typedef {{ text: string, fixes: { text: string, command: string }[] }} Told `text`: '' when there is nothing to say
 */

const AGAIN = 'give Kovo the key of your AI model again'
const DASHBOARD = 'in the dashboard, under Settings > Providers'

/**
 * Is the key that setup saved there for the version before? Not when its notes do not say whose it is.
 * @param {string} home @param {ModelKeys} keys
 */
function isOwnThere(home, { modelsWithKey = [] }) {
  try {
    const { model_key: step } = loadSetupState(home, 0).steps
    return step.status === 'done' && modelsWithKey.some(id => id === step.details.profileId)
  } catch (error) {
    // Notes that cannot be read: each version says that itself.
    if (error instanceof CliError) return false
    throw error
  }
}

/** For the question before the way back. @param {string} home @param {ModelKeys} keys of the copy */
export function keyQuestion(home, keys) {
  if (keys.modelKey !== 'missing') return ''
  const where = isOwnThere(home, keys) ? ` It is not the one that setup saved, so give it ${DASHBOARD}.` : ''
  return ` You will have to ${AGAIN}: the version before will not find it.${where}`
}

/**
 * Leave setup's notes to the version before, with the key step open when the key it saved is gone; and what the answer says. Once more
 * does the same.
 * @param {{ platform: string }} ctx @param {string} home @param {ModelKeys} keys of the database that was put back @returns {Told}
 */
export function leaveKeyToEarlier(ctx, home, keys) {
  const isGone = keys.modelKey === 'missing'
  const isOwn = isGone && isOwnThere(home, keys)
  const isAsked = leaveNotesToEarlier(home, isGone && !isOwn)
  if (!isGone) return { text: '', fixes: [] }
  if (isOwn) return { text: `Then ${AGAIN}: ${DASHBOARD}. The one that setup saved is still there.`, fixes: [] }
  if (!isAsked) return { text: `Then ${AGAIN}: ${DASHBOARD}.`, fixes: [] }
  const setup = kovoCommand(['setup'], ctx)
  // With the step open, nothing tells any more whose key setup had saved.
  const other = keys.modelsWithKey?.length ? ` If it is the one of a model that you added yourself, give it ${DASHBOARD}.` : ''
  return {
    text: `Then ${AGAIN}: once that version runs, \`${setup}\` asks for it.${other}`,
    fixes: [{ text: `Then ${AGAIN}`, command: setup }],
  }
}
