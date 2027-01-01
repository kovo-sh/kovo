// @ts-check
// The first scan of a project costs money that nobody has agreed to yet. So an agent that names no budget gets a question for the user,
// and nothing starts before their answer. The budget in the next command is that answer.
import { BUDGET_PRESETS } from './scan-target.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * Whether `kovo scan` has to ask. Not in a build, not for a person who types it (no `--json`), and not for a live app: the question
 * about that one names its own budget (`confirmationQuestion`).
 * @param {{ env: Record<string, string | undefined> }} ctx @param {Record<string, unknown>} flags
 * @param {{ isLive: boolean, project: any }} scan `project`: its `projectData`, null when Kovo has no project for the app yet
 */
export function asksForBudget(ctx, flags, { isLive, project }) {
  if (!flags.json || ctx.env.CI || isLive) return false
  if (flags.budget !== undefined || flags['budget-usd'] !== undefined) return false
  return (project?.runs ?? []).length === 0
}

/** @param {string} provider who is paid */
const question = provider =>
  `Kovo is ready for the first scan of this app. It spends at most $${BUDGET_PRESETS.standard} on ${provider}. It runs for up to ` +
  '25 minutes, and then Kovo checks what it found, which can take as long again. Shall I start it? ' +
  `You can also say quick (at most $${BUDGET_PRESETS.quick}) or deep (at most $${BUDGET_PRESETS.deep}).`

/**
 * The same scan with a budget. The session token is a secret, so it is not in the line.
 * @param {{ platform: string }} ctx @param {Record<string, unknown>} flags as they were typed @param {string} preset
 */
function withBudget(ctx, flags, preset) {
  const { json: _json, token: _token, wait, ...typed } = flags
  const args = Object.entries(typed).flatMap(([name, value]) =>
    [value].flat().flatMap(one => (one === undefined ? [] : one === true ? [`--${name}`] : [`--${name}`, String(one)])))
  return kovoCommand(['scan', ...args, '--budget', preset, ...(wait === false ? ['--no-wait'] : []), '--json'], ctx)
}

/**
 * The answer in place of the first scan.
 * @param {{ platform: string }} ctx @param {Record<string, unknown>} flags as they were typed @param {string} provider who is paid
 */
export function budgetAnswer(ctx, flags, provider) {
  const token = flags.token === undefined ? '' : ', with your --token again, which Kovo does not print'
  const on = (/** @type {string} */ said, /** @type {keyof typeof BUDGET_PRESETS} */ preset) =>
    ({ text: `If the user says ${said} (at most $${BUDGET_PRESETS[preset]})${token}`, command: withBudget(ctx, flags, preset) })
  return {
    message: 'No scan has started. Show the user the question in data.question word for word, also when they have named a budget before, ' +
      'and start nothing without a yes.',
    data: { question: question(provider) },
    fixes: [on('yes', 'standard'), on('quick', 'quick'), on('deep', 'deep')],
  }
}
