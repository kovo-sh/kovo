import { existsSync, rmSync } from 'node:fs'
import { redactText } from './fix-prompt.mjs'
import { pendingKeyFile } from './openrouter-signin.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { reset, resetKeepingSandbox } from './setup-state.mjs'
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
 * @param {{ wsl: 'kept' | 'none', labFolders: { path: string, env: boolean }[] }} kept `wsl`: `kept` only when no other distro
 *   is registered, because `wsl --uninstall` would take that one along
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
        '`wsl --uninstall` removes it' +
        // Only a purge leaves the note (`runtime/windows.mjs`): without one Kovo's folder still has it.
        `${dataFolder === null ? '; Kovo left a note of this in your Windows registry, for a later uninstall' : ''})`,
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

export async function cmdUninstall(ctx, flags) {
  return onboardingCommand(ctx, flags, 'uninstall', async emit => {
    const home = resolveHome(ctx)
    const { result, preserveRuntime, keptSandboxes, keptPackages, kvmGroup, docker, ...kept } =
      await uninstallLocal(ctx, home, Boolean(flags.purge))
    const data = { ...result, keptSandboxes, keptPackages, kvmGroup, keptImages: docker.keptImages, ...kept }
    const dataFolder = !flags.purge && existsSync(home) ? home : null
    const dockerNotes = docker.notes.map(text => ` ${text}`).join('')
    const note = `${dockerNotes}${stillHereNote(kept, dataFolder)}${keptPackagesNote(keptPackages)}${kvmGroupNote(kvmGroup)}`
    if (result.kind === 'uninstalled') {
      // A future reinstall must start the stopped stack again.
      if (!flags.purge) {
        // Only Linux has two sandboxes to choose from.
        if (ctx.platform === 'linux' && keptSandboxes.length > 0) resetKeepingSandbox(home, ctx.now())
        else reset(home, ctx.now())
        rmSync(pendingKeyFile(home), { force: true })
      }
      return emit('ok', `Kovo was uninstalled.${keptSandboxNote(preserveRuntime, keptSandboxes)}${note}`, data)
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
