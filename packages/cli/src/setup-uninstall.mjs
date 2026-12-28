import { existsSync, rmSync } from 'node:fs'
import { redactText } from './fix-prompt.mjs'
import { pendingKeyFile } from './openrouter-signin.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { reset } from './setup-state.mjs'
import { uninstallLocal } from './uninstall.mjs'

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
 * What is still on this computer although Kovo is gone, and why; '' when nothing is.
 * @param {{ wsl: 'kept' | 'none', labFolders: { path: string, env: boolean }[] }} kept
 * @param {string | null} dataFolder Kovo's own folder when it was kept
 */
function stillHereNote({ wsl, labFolders }, dataFolder) {
  const things = [
    ...(dataFolder === null ? [] : [`${dataFolder} (Kovo's settings and scan data, for a later install)`]),
    ...labFolders.map(({ path, env }) =>
      `${path} (the lab files of your app${env ? ', with the lab\'s secrets in its .env' : ''}: they are part of your ` +
        'project, so only you can decide to delete them)'),
    ...(wsl === 'none' ? [] : [
      'Windows Subsystem for Linux (WSL), which Kovo turned on (other software may use it by now; if nothing does, ' +
        '`wsl --uninstall` removes it)',
    ]),
  ]
  return things.length === 0 ? '' : ` Still on this computer: ${things.join('; ')}.`
}

export async function cmdUninstall(ctx, flags) {
  return onboardingCommand(ctx, flags, 'uninstall', async emit => {
    const home = resolveHome(ctx)
    const { result, preserveRuntime, keptPackages, kvmGroup, docker, ...kept } = await uninstallLocal(ctx, home, Boolean(flags.purge))
    const data = { ...result, keptPackages, kvmGroup, keptImages: docker.keptImages, ...kept }
    const dataFolder = !flags.purge && existsSync(home) ? home : null
    const dockerNotes = docker.notes.map(text => ` ${text}`).join('')
    const note = `${dockerNotes}${stillHereNote(kept, dataFolder)}${keptPackagesNote(keptPackages)}${kvmGroupNote(kvmGroup)}`
    if (result.kind === 'uninstalled') {
      // A future reinstall must start the stopped stack again.
      if (!flags.purge) {
        reset(home, ctx.now())
        rmSync(pendingKeyFile(home), { force: true })
      }
      const message = preserveRuntime
        ? 'Kovo was uninstalled. Its managed sandbox was kept with your data.'
        : 'Kovo was uninstalled.'
      return emit('ok', `${message}${note}`, data)
    }
    if (result.kind === 'needs_root') {
      const message =
        'Kovo was removed. Removing a few system files it added needs administrator rights: run the command below.'
      return emit('needs_human', `${message}${note}`, data, normalizeRemediation(result.remediation))
    }
    const unlimited = { max: Number.POSITIVE_INFINITY }
    const failures = result.kind === 'blocked' ? '' : result.failed.map(({ result: { detail } }) => ` ${detail}`).join('')
    return emit(
      'error',
      result.kind === 'blocked'
        ? redactText(result.reason, unlimited)
        : `Kovo is not completely uninstalled.${redactText(failures, unlimited)}${note}`,
      data,
      normalizeRemediation(result.remediation),
    )
  })
}
