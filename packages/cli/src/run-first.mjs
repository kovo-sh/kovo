// @ts-check
// The first scan of a project costs money that nobody has agreed to yet. So an agent gets one yes-or-no question for the user, and
// nothing starts before the yes. `--yes` in the next command is that yes: an amount alone is not.
import { kovoCommand } from './user-command.mjs'

/**
 * Whether `kovo scan` has to ask. Not in a build, and not for a person who types it (no `--json`).
 * @param {{ env: Record<string, string | undefined> }} ctx @param {Record<string, unknown>} flags
 * @param {any} project `projectData` of the app
 */
export const asksForYes = (ctx, flags, project) =>
  Boolean(flags.json) && !ctx.env.CI && !flags.yes && (project?.runs ?? []).length === 0

/**
 * The same scan with the user's yes. The session token is a secret, so it is not in the line.
 * @param {{ platform: string }} ctx @param {Record<string, unknown>} flags as they were typed @param {string} usd
 */
function withYes(ctx, flags, usd) {
  const { json: _json, token: _token, budget: _budget, 'budget-usd': _usd, wait, ...typed } = flags
  const args = Object.entries(typed).flatMap(([name, value]) =>
    [value].flat().flatMap(one => (one === undefined ? [] : one === true ? [`--${name}`] : [`--${name}`, String(one)])))
  return kovoCommand(['scan', ...args, '--budget-usd', usd, '--yes', ...(wait === false ? ['--no-wait'] : []), '--json'], ctx)
}

/**
 * The answer in place of the first scan.
 * @param {{ platform: string }} ctx @param {Record<string, unknown>} flags as they were typed
 * @param {number} usd the most it spends @param {string} provider who is paid
 */
export function firstScanQuestion(ctx, flags, usd, provider) {
  const token = flags.token === undefined ? '' : ', with your --token again, which Kovo does not print'
  const cents = usd.toFixed(2)
  const sum = Number.isInteger(usd) || Number(cents) !== usd ? usd : cents
  return {
    message: 'No scan has started. Show the user the question in data.question word for word, offer only yes and no, and name no other ' +
      'budget yourself. If the user has named another amount before, first run the same scan with `--budget-usd <amount>`: the ' +
      'question then has it. On a no, run nothing: no scan starts, and the user can ask for it later.',
    data: {
      question: `Kovo is ready for the first scan of this app. It spends at most $${sum} on ${provider}. It runs for up to ` +
        '25 minutes, and then Kovo checks what it found, which can take as long again. Shall I start it?',
    },
    fixes: [
      { text: `If the user says yes${token}`, command: withYes(ctx, flags, String(usd)) },
      { text: `Only if the user answers with another amount (in USD)${token}`, command: withYes(ctx, flags, '<amount>') },
    ],
  }
}
