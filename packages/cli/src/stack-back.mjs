// The way back from an update (`kovo upgrade --back`), and what every start of a new server says about it.
//
// The server saves a copy of its database before it changes the database to a new form (`PRAGMA user_version`), and only it knows
// the forms: `src/server/storage/store-before-migration.ts`, which this file runs in a container of its image. What the server
// cannot know is which Kovo ran before. `formerServers` in `kovo-cli.json` has that: for each form the last server that used it.
import { refuseWhileScanning } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import { earlierKovo } from './install-behind.mjs'
import { checkHealth, resolveHome } from './rpc.mjs'
import { ask, confirm } from './setup-host.mjs'
import { withJsonFlag } from './setup-state.mjs'
import { compose, dockerFailure, requireStack, resolveStackConfig } from './stack-engine.mjs'
import { SERVICES, renderPinFile, stackPaths, writeAtomic, writeState } from './stack-files.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, readState } from './util.mjs'

/** The server's name in the Compose file; Compose knows its image. */
const [SERVER] = SERVICES
const PROGRAM = 'src/server/storage/store-before-migration.ts'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {{ from: number | null, byForm: Record<string, ServerPin> }} FormerServers `from`: the form the database had before an
 *   update whose server has not become healthy yet; null when none is under way
 * @typedef {{ kind: 'failed', reason: string }} Failed
 * @typedef {{ kind: 'none' }
 *   | { kind: 'database', form: number, copy: { form: number, madeAt: number } | null, refusal: string | null }} Look
 * @typedef {{ kind: 'back', form: number, kept: string } | { kind: 'nothing_to_put_back' }} Back
 */

/**
 * Run the server's own program on its database, beside a server that may be running.
 * @template {'look' | 'back'} A
 * @param {A} action @returns {Promise<(A extends 'look' ? Look : Back) | Failed>}
 */
async function onDatabase(ctx, config, action) {
  const res = await compose(ctx, config, ['run', '--rm', '--no-deps', '-T', SERVER, 'node', PROGRAM, action])
  if (res.code !== 0) return { kind: 'failed', reason: dockerFailure("Kovo's look at its database", res).message }
  try {
    return JSON.parse(String(res.stdout).trim().split('\n').at(-1) ?? '')
  } catch {
    return { kind: 'failed', reason: "Kovo's look at its database gave no answer." }
  }
}

/** @param {string} home @returns {FormerServers} */
const formerServers = home => readState(home).formerServers ?? { from: null, byForm: {} }

/**
 * Before the server of another version starts: refuse one that would not open the database, or has no room for the copy, while the
 * server from before is still untouched; and remember that one. The pin file names the new image already, and the state does not yet.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {(line: string) => void} say
 */
export async function beforeNewServer(ctx, config, say) {
  const { home } = config
  const before = readState(home)
  const ranAs = before.server?.pinned ?? null
  if (before.tag === undefined || JSON.stringify(ranAs) === JSON.stringify(config.pin)) return
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') return say(`[kovo] Kovo could not look at its database before the update: ${look.reason}`)
  if (look.kind === 'none') return
  if (look.refusal !== null) {
    if (before.kovoImage && before.workerImage) writeAtomic(stackPaths(home).pin, renderPinFile(before))
    throw new CliError(look.refusal, { hint: 'Kovo changed nothing, and the server from before was left as it was.' })
  }
  if (formerServers(home).from !== null && (await checkHealth(ctx, { url: config.url, origin: config.origin })).ok) newServerWorks(home)
  const { from, byForm } = formerServers(home)
  // A server that never worked is none to go back to.
  const known = from !== null || ranAs === null ? byForm : { ...byForm, [look.form]: ranAs }
  writeState(home, { formerServers: { from: from ?? look.form, byForm: known } })
}

/** The new server is healthy: a start that fails later is no failed update. @param {string} home */
export function newServerWorks(home) {
  const former = formerServers(home)
  if (former.from !== null) writeState(home, { formerServers: { ...former, from: null } })
}

/**
 * How to get the Kovo that used the database in this form, as a sentence and its commands.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {{ dir?: string }} flags @param {number} form
 * @returns {{ text: string, fixes: { text: string, command: string }[] }}
 */
function installEarlier(ctx, config, flags, form) {
  const start = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  const pin = formerServers(config.home).byForm[form]
  if (pin === undefined) return { text: `Install the version you had before, then run \`${start}\`.`, fixes: [] }
  const { name, command, starts } = earlierKovo(ctx, pin)
  if (JSON.stringify(pin) === JSON.stringify(config.pin)) {
    return { text: `This is ${name}, which fits: start it with \`${start}\`.`, fixes: [{ text: 'Start Kovo', command: start }] }
  }
  const install = { text: `Install ${name}`, command: starts ? `${command}${start.slice('kovo up'.length)}` : command }
  const text = `To install ${name}, run \`${install.command}\``
  if (starts) return { text: `${text}, which starts it too.`, fixes: [install] }
  return { text: `${text}, then \`${start}\`.`, fixes: [install, { text: 'Then start it', command: start }] }
}

/**
 * The error of a server that did not become healthy. After an update it says what gets the user back.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {{ dir?: string, json?: boolean }} flags
 * @param {string} failure a clause without its period @param {string} hint @returns {Promise<CliError>}
 */
export async function unhealthyError(ctx, config, flags, failure, hint) {
  const { from } = formerServers(config.home)
  if (from === null) return new CliError(`${failure}.`, { hint })
  const look = await onDatabase(ctx, config, 'look')
  const back = kovoCommand(['upgrade', '--back', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  const next = (/** @type {string} */ message, /** @type {string} */ command) =>
    ({ code: 'next_step', message, command: flags.json ? withJsonFlag(command) : command })
  if (look.kind !== 'database') {
    const text = `To go back, install the version you had before; if that one cannot open the database, run \`${back}\` first.`
    return new CliError(`${failure}. ${text}`, { hint })
  }
  if (look.refusal !== null) return new CliError(`${failure}. ${look.refusal}`, { hint })
  if (look.form > from) {
    const text = `The update changed Kovo's database, so the version before cannot open it as it is. To go back, run \`${back}\`.`
    return new CliError(`${failure}. ${text}`, { hint, remediation: [next('Take the update back', back)] })
  }
  const { text, fixes } = installEarlier(ctx, config, flags, look.form)
  const remediation = fixes.map(fix => next(fix.text, fix.command))
  const unchanged = "The update did not change Kovo's database, so going back needs no more than the version before."
  return new CliError(`${failure}. ${unchanged} ${text}`, { hint, remediation })
}

/** @param {number} at milliseconds since 1970 */
const minute = at => `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

/**
 * `kovo upgrade --back`: put the copy from before the last update that changed the database in its place.
 * @param {object} ctx @param {{ dir?: string, url?: string, force?: boolean, yes?: boolean, json?: boolean }} flags
 * @param {import('./stack.mjs').Emit | null} emit with `--json` @param {{ interactive?: boolean, ask?: typeof ask }} [overrides] for tests
 * @returns {Promise<number>}
 */
export async function cmdBack(ctx, flags, emit, overrides = {}) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const say = emit === null ? ctx.err : () => {}
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') throw new CliError(look.reason)
  if (look.kind === 'none' || look.copy === null || look.copy.form >= look.form) {
    const { text, fixes } = look.kind === 'none' ? { text: '', fixes: [] } : installEarlier(ctx, config, flags, look.form)
    const earlier = fixes.length === 0 ? '' : ` The version before can open the database as it is. ${text}`
    throw new CliError(`There is no copy of an older database to go back to, so Kovo changed nothing.${earlier}`)
  }
  await refuseWhileScanning(ctx, config, flags, { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo', say })

  const lost = `This puts Kovo's database back as it was on ${minute(look.copy.madeAt)}, before the update. What was done in Kovo since ` +
    'then is lost to the older version: scans, findings, accounts, settings and model keys.'
  if (!flags.yes) {
    const same = [...(flags.force ? ['--force'] : []), ...(flags.dir ? ['--dir', flags.dir] : [])]
    const yes = kovoCommand(['upgrade', '--back', '--yes', ...same], ctx)
    if (emit !== null || !inTerminal(overrides)) {
      throw new CliError(`${lost} Kovo has changed nothing yet: it goes back only after a yes.`, {
        status: 'needs_human',
        hint: `Only after a yes: ${yes}`,
        remediation: [{ code: 'next_step', message: 'Only after the user said yes', command: yes }],
      })
    }
    if ((await confirm(overrides.ask ?? ask, `${lost} Go back?`, 'no')) !== 'yes') {
      ctx.out('Kovo changed nothing.')
      return 0
    }
  }

  say('[kovo] Stopping the Kovo server ...')
  const stopped = await compose(ctx, config, ['stop', SERVER])
  if (stopped.code !== 0) throw dockerFailure('`docker compose stop`', stopped)
  const back = await onDatabase(ctx, config, 'back')
  if (back.kind !== 'back') {
    const why = back.kind === 'failed' ? back.reason : 'The copy is gone.'
    throw new CliError(`Kovo did not go back: ${redactText(why, { max: Number.POSITIVE_INFINITY })} The server is stopped.`, {
      hint: 'To start this version again, run `kovo up`.',
    })
  }
  // The next start is a new server's for this database, whichever it is.
  writeState(home, { server: null, formerServers: { ...formerServers(home), from: null } })
  const { text, fixes } = installEarlier(ctx, config, flags, back.form)
  const message = "Kovo's database is as it was before the update, and the server is stopped. The newer database stays beside it as " +
    `${back.kept}, in Kovo's data. ${text} This version would update the database again, so do not start it before that.`
  if (emit !== null) return emit('ok', message, { kind: 'back', form: back.form, kept: back.kept }, fixes)
  ctx.out(message)
  return 0
}
