/** How the shared machine reaches the workers: over ssh and rsync, without a password. Needs Node alone. */

export const DEFAULT_WORKERS =
  'kovo-worker-0,kovo-worker-1,kovo-worker-2,kovo-worker-3,kovo-worker-4,kovo-worker-5'
export const DEFAULT_REMOTE_REPO = '~/guardian'

/**
 * No password prompt, and no wait without end for a machine that went away: either would hang the timer's run. A shared
 * connection started here would outlive its command and keep our pipes open.
 */
export const SSH_OPTIONS = [
  ...['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=30'],
  ...['-o', 'ControlMaster=no'],
]
export const RSYNC_SHELL = ['-e', `ssh ${SSH_OPTIONS.join(' ')}`]

/** Whether `name` can name a machine, for ssh and as its inbox folder. */
export const isMachineName = (name: string): boolean => /^\w[\w.-]*$/.test(name)

/** Whether `path` reads the same to a remote shell, to rsync and to the program started there. */
export const isRemotePath = (path: string): boolean =>
  /^(?:~\/|\/)?\.?\w[\w./-]*$/.test(path) && !path.split('/').includes('..')
/** rsync starts a relative path at the home folder. */
export const rsyncPath = (path: string): string => path.replace(/^~\//, '')

export const listed = (text: string): string[] =>
  text.split(',').map(part => part.trim()).filter(Boolean)

/** Reads `<host>=<path>` entries; the last one for a host counts. Throws on a malformed one. */
export function parseWorkerRepos(entries: readonly string[]): Readonly<Record<string, string>> {
  // Without a prototype, a worker named like one of its members has no entry either.
  const repos: Record<string, string> = Object.create(null)
  for (const entry of entries) {
    const [, host = '', path = ''] = /^([^=]*)=(.*)$/s.exec(entry) ?? []
    if (!isMachineName(host) || !isRemotePath(path))
      throw new Error(
        `--worker-repo must be <machine name>=<plain path>, not ${JSON.stringify(entry)}.`,
      )
    repos[host] = path
  }
  return repos
}
