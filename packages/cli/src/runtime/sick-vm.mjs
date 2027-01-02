// Kovo's own VM (QEMU on Linux, Colima on macOS) that runs although Docker or ssh in it is dead: each runtime shuts it down and
// starts it again by itself, once per command, unless that would interrupt a scan that still can go on. This module has that
// decision and what both tell the user.
import { join } from 'node:path'
import { appendSetupLog } from '../setup-log.mjs'
import { kovoCommand } from '../user-command.mjs'

/**
 * @typedef {{ kind: 'none' } | { kind: 'restarted', notice: string }} Restart did this command restart a sick VM? `notice`:
 *   whole sentences for the user
 * @typedef {import('./linux.mjs').ScanUse} ScanUse
 */

/** @type {Restart} */
export const NOT_RESTARTED = Object.freeze({ kind: 'none' })

/** What the restart of a sick VM did, for the user; null when the runtime restarted none. @param {object} runtime a ready one */
export const restartNotice = runtime =>
  ('restart' in runtime && runtime.restart.kind === 'restarted' ? /** @type {string} */ (runtime.restart.notice) : null)

/** Sentences for the user as one text; undefined without any. @param {(string | null | undefined)[]} notices */
export const joinNotices = notices => notices.filter(Boolean).join(' ') || undefined

/**
 * May Kovo restart its VM although something in it does not work? A scan needs Docker, not Kovo's own way into the VM: while
 * Docker answers, a scan that runs goes on, so it is not interrupted, nor is one Kovo cannot rule out. When nobody says whether Docker
 * answers, a server that names a scan is itself at work in the VM.
 * @param {{ why: string, dockerAnswers: boolean | null, scans: ScanUse }} vm `why`: what does not work; `dockerAnswers`: null when
 *   nobody says
 * @returns {{ reason: string, remediation: { title: string, command: string } } | null} null: restart it
 */
export function holdRestart({ why, dockerAnswers, scans }) {
  if (dockerAnswers === false || (dockerAnswers === null && scans.kind !== 'unfinished')) return null
  const what = `Kovo's VM runs, but something in it does not work: ${why.replace(/\.$/, '')}. ` +
    `${dockerAnswers === null ? "Kovo's server" : 'Docker'} in the VM still answers`
  const command = 'kovo setup --json'
  switch (scans.kind) {
    case 'none':
      return null
    case 'unfinished': {
      const stops = scans.ids.map(id => `\`${kovoCommand(['runs', 'stop', id])}\``).join(', ')
      const one = scans.ids.length === 1
      return {
        reason: `${what}, and ${one ? 'a scan has' : 'scans have'} not finished (${scans.ids.join(', ')}), so Kovo did not restart the VM. ` +
          `When ${one ? 'it has' : 'they have'} finished, or you stopped ${one ? 'it' : 'them'} (${stops}), run \`${command}\`: ` +
          'Kovo then restarts the VM.',
        remediation: { title: 'When no scan is running any more, run setup: it restarts the VM', command },
      }
    }
    case 'unknown':
      return {
        reason: `${what}, but Kovo could not check whether a scan is running (${scans.reason.replace(/\.$/, '')}), so Kovo did not restart ` +
          `the VM. When no scan is running, restart this computer, then run \`${command}\`.`,
        remediation: { title: 'When no scan is running, restart this computer, then run setup', command },
      }
    default:
      throw new Error(`unhandled scan use: ${JSON.stringify(scans)}`)
  }
}

/** @param {ScanUse} scans asked before the VM stopped */
function scansText(scans) {
  switch (scans.kind) {
    case 'none':
      return ''
    case 'unfinished': {
      const [what, each] = scans.ids.length === 1 ? ['a scan', 'it'] : ['scans', 'each']
      const commands = scans.ids.map(id => `\`${kovoCommand(['runs', 'inspect', id])}\``).join(', ')
      return ` This interrupted ${what} that had not finished: ${scans.ids.join(', ')}. To see how far ${each} got: ${commands}.`
    }
    case 'unknown':
      return ` Kovo could not check whether a scan was running (${scans.reason}); if one was, this interrupted it.`
    default:
      throw new Error(`unhandled scan use: ${JSON.stringify(scans)}`)
  }
}

/**
 * The restart in words for the user, also kept in `~/.kovo/logs/setup.log`: a later step can fail before anybody reads it.
 * @param {string} homedir
 * @param {{ why: string, killed: boolean, scans: ScanUse }} restart `why`: what did not work, without a period at its end;
 *   `killed`: the VM did not shut down when it was asked to
 * @returns {Extract<Restart, { kind: 'restarted' }>}
 */
export function restarted(homedir, { why, killed, scans }) {
  const lost = killed ? ' It did not shut down by itself, so Kovo ended it: what was written in the last seconds may be lost.' : ''
  const notice = `Kovo restarted its VM, because it was running but did not work: ${why.replace(/\.$/, '')}.${lost}${scansText(scans)}`
  appendSetupLog(join(homedir, '.kovo'), `step=runtime vm=restarted notice=${JSON.stringify(notice)}`)
  return { kind: 'restarted', notice }
}
