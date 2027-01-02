// Kovo's systemd setting that lets user sessions limit their containers, and which other systemd file overrides it.
import { readOrNull, run } from './linux-host.mjs'

/** A drop-in for every user's systemd manager; `Delegate=` lists of several files add up. */
export const DELEGATE_FILE = '/etc/systemd/system/user@.service.d/kovo-delegate.conf'
/** What resets the controllers earlier `Delegate=` lines gave: nothing, or what systemd reads as false. */
const DELEGATE_RESETS = Object.freeze(['', '0', 'no', 'n', 'false', 'f', 'off'])

/**
 * The file that takes away what Kovo's setting gives, among the files systemd has loaded for `unit`, in the order it applies
 * them. systemd.resource-control(5): lists of controllers add up, and only an empty `Delegate=` or a false one resets them. A
 * file of the same name for this one user replaces Kovo's.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} unit
 * @returns {Promise<{ winner: string | null, others: string[] }>} `others`: every loaded file but Kovo's
 */
export async function delegateFiles(ctx, unit) {
  const shown = await run(ctx, 'systemctl', ['show', unit, '--property=FragmentPath', '--property=DropInPaths'])
  const value = name => new RegExp(`^${name}=(.*)$`, 'm').exec(shown.stdout)?.[1].split(' ').filter(Boolean) ?? []
  const files = [...value('FragmentPath'), ...value('DropInPaths')]
  const others = files.filter(file => file !== DELEGATE_FILE)
  const at = files.indexOf(DELEGATE_FILE)
  if (at === -1) return { winner: files.find(file => file.endsWith(DELEGATE_FILE.slice(DELEGATE_FILE.lastIndexOf('/')))) ?? null, others }
  let winner = null
  for (const file of files.slice(at + 1)) {
    const settings = [...((await readOrNull(ctx, file)) ?? '').matchAll(/^[ \t]*Delegate[ \t]*=[ \t]*(.*?)[ \t]*$/gm)]
    if (settings.some(([, given]) => DELEGATE_RESETS.includes(given.toLowerCase()))) winner = file
  }
  return { winner, others }
}
