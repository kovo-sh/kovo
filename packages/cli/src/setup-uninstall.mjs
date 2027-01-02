import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { APPS_DIR } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { pendingKeyFile } from './openrouter-signin.mjs'
import { keptData } from './kept-data.mjs'
import { forgetLabFolders } from './lab-folders.mjs'
import { noteKeyWord } from './model-key-state.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { ask, confirm } from './setup-host.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { loadSetupState, resetKeepingAnswers } from './setup-state.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { cliRemoved, uninstallLocal } from './uninstall.mjs'
import { steadyProgress } from './uninstall-progress.mjs'
import { dataThatStays, staysText } from './uninstall-stays.mjs'
import { printedCommand } from './user-command.mjs'
import { assertNever, capital } from './util.mjs'

/**
 * @typedef {{ kind: 'folder', path: string, holds: string } | import('./uninstall-docker.mjs').KeptInDocker} Kept where data of
 *   Kovo's still is: `data.kept` of the answer, and what its text is made from. The data in a sandbox of Kovo's own is in
 *   `data.keptSandboxes`
 */

/** The packages Kovo's root script installed stay: other software may use them, so removing them is only an offer. */
function keptPackagesNote(packages) {
  if (packages.length === 0) return ''
  const offers = packages.map(({ name, remove }) => `${name}: ${remove}`).join('; ')
  return ` Optional: Kovo's setup installed system packages, which were kept. ${offers}.`
}

/** @param {import('./runtime/linux.mjs').KvmGroupChange} change */
function kvmGroupNote(change) {
  if (change.kind === 'none') return ''
  return ` Optional: ${change.user} is still in the kvm group, which Kovo's setup asked for. To undo that, ${change.remove}.`
}

/**
 * What Kovo's own folder holds. `inDocker`: what is left in the user's Docker, when Kovo ran there: then its database is not here.
 * @param {string} home @param {import('./uninstall-docker.mjs').DockerReport['kept']} inDocker @returns {Kept}
 */
function keptFolder(home, inDocker) {
  const apps = existsSync(join(home, APPS_DIR)) ? ' and the apps it cloned' : ''
  return { kind: 'folder', path: home, holds: inDocker === null ? "Kovo's settings and scan data" : `Kovo's settings${apps}` }
}

/** What the volumes in the user's Docker hold. */
const HOLDS = Object.freeze({ kovo: "Kovo's accounts and scans", labs: 'the data of the labs' })

/** One thing of the "still on this computer" list; none when {@link dockerNote} says it. @param {Kept} item @returns {string[]} */
function keptWords(item) {
  switch (item.kind) {
    case 'folder':
      return [`${item.path} (${item.holds}, for a later install)`]
    case 'volumes':
      if (item.names.length === 0) return ['in your Docker, containers and networks of the labs, which have no volumes']
      return [`in your Docker, the volume${item.names.length === 1 ? '' : 's'} ${item.names.join(', ')} (${HOLDS[item.of]})`]
    case 'look_for':
    case 'other_kovo':
      return []
    default:
      return assertNever(item, 'kept data')
  }
}

/**
 * How to delete what is left in the user's Docker, and what Kovo cannot say about it; '' when there is nothing.
 * @param {{ platform: string }} ctx @param {Kept[]} kept @param {boolean} removed whether the `kovo` command is gone
 */
function dockerNote(ctx, kept, removed) {
  const folder = kept.find(item => item.kind === 'folder')
  const ways = kept.flatMap(item => {
    if (item.kind !== 'volumes') return []
    const commands = item.remove.map(([program, ...args]) => `\`${printedCommand(program, args, ctx)}\``).join(', then ')
    return [`To delete ${HOLDS[item.of]} there: ${commands}`]
  })
  const purge = `or run \`kovo uninstall --purge\`${removed ? ' after a new install' : ''}, which deletes all of it`
  return [
    ...(ways.length > 0 && folder !== undefined ? [`Deleting ${folder.path} deletes nothing in your Docker`] : []),
    ...(ways.length > 0 ? [`${ways.join('. ')}; ${purge}`] : []),
    ...kept.flatMap(item => {
      if (item.kind === 'other_kovo')
        return [`Another Kovo, from ${item.folder}, uses your Docker too: what it uses there was left alone, and is not named here`]
      if (item.kind !== 'look_for') return []
      const labs = item.labs.length === 0 ? '' : `, and those of the labs, with ${item.labs.join(' or ')} in their names`
      return [`Kovo's data may still be in your Docker. Look there (\`docker volume ls\`) for the volumes ${item.volumes.join(' and ')}${labs}`]
    }),
  ].map(text => ` ${text}.`).join('')
}

/**
 * What is still on this computer although Kovo is gone, and why; '' when nothing is.
 * @param {{ wsl: 'kept' | 'none', labFolders: { path: string, env: boolean }[] }} more `wsl`: `kept` only when no other distro
 *   is registered, because `wsl --uninstall` would take that one along
 * @param {Kept[]} kept @param {import('./kept-data.mjs').KeptData[]} damaged
 */
function stillHereNote({ wsl, labFolders }, kept, damaged) {
  const things = [
    ...kept.flatMap(keptWords),
    ...damaged.map(({ path, what, remove }) => `${path} (${what}, which no later install uses; to delete it: \`${remove}\`)`),
    ...labFolders.map(({ path, env }) =>
      `${path} (the lab files of your app${env ? ', with the lab\'s secrets in its .env' : ''}: they are part of your ` +
        'project, so only you can decide to delete them)'),
    ...(wsl === 'none' ? [] : [
      'Windows Subsystem for Linux (WSL), which Kovo turned on (other software may use it by now; to turn it off later, if nothing ' +
        'does: `wsl --uninstall` removes it, and "Turn Windows features on or off" in the Start menu turns off its features, ' +
        '"Virtual Machine Platform" and, on Windows 10, "Windows Subsystem for Linux")',
    ]),
  ]
  return things.length === 0 ? '' : ` Still on this computer: ${things.join('; ')}.`
}

/**
 * What became of the sandbox an uninstall without `--purge` kept; '' when Kovo had none of its own.
 * @param {boolean} preserveRuntime @param {import('./uninstall.mjs').KeptSandbox[]} sandboxes
 */
function keptSandboxNote(preserveRuntime, sandboxes) {
  if (!preserveRuntime) return ''
  if (sandboxes.length === 0) return ' Its managed sandbox was stopped, and kept with your data.'
  const names = sandboxes.map(({ name }) => name).join(' and ')
  const [be, its] = sandboxes.length === 1 ? ['is', 'Its'] : ['are', 'Their']
  return ` Stopped and turned off: ${names}, which ${be} not started again when this computer starts. ${its} data was kept, and a ` +
    `later install uses it again: ${sandboxes.map(({ data }) => data).join(', ')}.`
}

/** What stays, looked at before anything stops. @param {object} ctx @param {string} home */
async function lookAtStays(ctx, home) {
  const progress = steadyProgress(line => ctx.err(`[kovo] ${line}`))
  progress.start("measuring Kovo's data")
  try {
    return await dataThatStays(ctx, home)
  } finally {
    progress.stop()
  }
}

/**
 * The person at the terminal reads what stays, and says once whether the data goes too.
 * @param {object} ctx @param {typeof ask} askPerson @param {import('./uninstall-stays.mjs').Stays} stays
 */
function askForData(ctx, askPerson, stays) {
  const more = stays.inDocker ? " More of it is in your Docker: Kovo's images, and the volumes of Kovo and of the labs." : ''
  ctx.err(`An uninstall keeps Kovo's data, and a later install uses it again. ${staysText(stays)}${more}`)
  const what = "Kovo's accounts and scans, the labs with their data, and Kovo's sandbox and images"
  return confirm(askPerson, `Delete the data now, too (${what})? Nothing brings it back.`, 'no')
}

/** @param {{ interactive?: boolean, ask?: typeof ask }} overrides for tests */
export async function cmdUninstall(host, flags, overrides = {}) {
  const terminal = !flags.json && inTerminal(overrides)
  const ctx = { ...host, terminal }
  return onboardingCommand(ctx, flags, 'uninstall', async emit => {
    const home = resolveHome(ctx)
    const stays = flags.purge ? null : await lookAtStays(ctx, home)
    const wish = terminal && stays !== null ? await askForData(ctx, overrides.ask ?? ask, stays) : 'no'
    if (wish === 'left') return emit('interrupted', 'Nothing was removed: Kovo is still installed.')
    const purge = Boolean(flags.purge) || wish === 'yes'
    const { result, unsureJobs, preserveRuntime, keptSandboxes, keptPackages, kvmGroup, docker, ...more } =
      await uninstallLocal(ctx, home, purge)
    // A blocked uninstall removed nothing, so there only what it could not see in Docker is worth a word.
    const folder = result.kind !== 'blocked' && !purge && existsSync(home) ? [keptFolder(home, docker.kept)] : []
    /** @type {Kept[]} */
    const kept = [...folder, ...(docker.kept ?? [])]
    const data = { ...result, kept, keptSandboxes, keptPackages, kvmGroup, keptImages: docker.keptImages, ...more }
    const dockerNotes = docker.notes.map(text => ` ${text}`).join('')
    const inDocker = dockerNote(ctx, kept, cliRemoved(result.steps, ctx.platform))
    // As long as the command is there, it deletes the data itself.
    const takes = purge || stays === null || !cliRemoved(result.steps, ctx.platform) ? '' : ` ${staysText(stays)}`
    const stillHere = `${stillHereNote(more, kept, await keptData(ctx))}${takes}${inDocker}`
    const byHand = result.steps.flatMap(({ result: step }) => (step.kind === 'left_to_user' ? [` ${step.detail}`] : [])).join('')
    const jobs = unsureJobs.map(text => ` ${capital(redactText(text))}.`).join('')
    const note = `${jobs}${byHand}${dockerNotes}${stillHere}${keptPackagesNote(keptPackages)}${kvmGroupNote(kvmGroup)}`
    // This answer names them. A purge has deleted the list with the rest.
    if (result.kind === 'uninstalled' || result.kind === 'needs_root') {
      forgetLabFolders(home)
      rmSync(pendingKeyFile(home), { force: true })
    }
    if (result.kind === 'uninstalled') {
      // A future reinstall must start the stopped stack again.
      // Only Linux has two sandboxes to choose from.
      if (!purge) {
        // Its state file can go, and a later setup still must not take just any key of the server for its own.
        if (!loadSetupState(home, ctx.now()).isFirst) noteKeyWord(home)
        resetKeepingAnswers(home, ctx.now(), ctx.platform === 'linux' && keptSandboxes.length > 0)
      }
      return emit('ok', `Kovo was uninstalled.${keptSandboxNote(preserveRuntime, keptSandboxes)}${note}`, data)
    }
    if (result.kind === 'needs_root') {
      const message =
        'Kovo was removed. Removing a few system files it added needs administrator rights: run the command below.'
      return emit('needs_human', `${message}${note}`, data, normalizeRemediation(result.remediation))
    }
    const unlimited = { max: Number.POSITIVE_INFINITY }
    const also = `${jobs}${inDocker}`
    const failures = result.kind === 'blocked' ? '' : result.failed.map(({ result: { detail } }) => ` ${detail}`).join('')
    return emit(
      'error',
      result.kind === 'blocked'
        ? `${redactText(result.reason, unlimited)}${also === '' || /[.!?]$/.test(result.reason) ? '' : '.'}${also}`
        : `Kovo is not completely uninstalled.${redactText(failures, unlimited)}${note}`,
      data,
      normalizeRemediation(result.remediation),
    )
  })
}
