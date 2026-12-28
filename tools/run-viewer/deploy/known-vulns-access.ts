/** Decides, at every update, who may read the answer keys on the devbox: writes the list of addresses, or takes it away. */
import { execFile } from 'node:child_process'
import { rmSync } from 'node:fs'
import { isIP } from 'node:net'
import { promisify } from 'node:util'
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import {
  allowListText,
  checkWorkerReachability,
  extractAllowedIpsFromTailscaleStatus,
  ownTailscaleIps,
  READER_TAGS,
  type WorkerConnection,
} from '../server/known-vulns-guard.ts'

const exec = promisify(execFile)
const CONNECT_SECONDS = '5'
/** Only for a machine or a program that hangs. */
const HANG_MS = 30_000
/** curl: the connection was refused, or it timed out. */
const NEVER_CONNECTED: ReadonlySet<unknown> = new Set([7, 28])

/**
 * Asks `worker` itself to open a connection. The time curl needed to connect is zero when it never did. It is given the
 * viewer's addresses and told to use no proxy: a name that worker cannot look up would say nothing about its connection.
 */
async function connectOverSsh(
  worker: string,
  url: string,
  ips: readonly string[],
): Promise<WorkerConnection> {
  const { hostname, port } = new URL(url)
  const at = ips.map(ip => (ip.includes(':') ? `[${ip}]` : ip)).join(',')
  const resolve = ['--resolve', `'${hostname}:${port || '443'}:${at}'`, '--noproxy', "'*'"]
  const quiet = ['curl', '-sk', '-o', '/dev/null']
  const curl = [...quiet, ...resolve, '--connect-timeout', CONNECT_SECONDS, '-m', '10']
  const ssh = ['-o', 'BatchMode=yes', '-o', `ConnectTimeout=${CONNECT_SECONDS}`, '--', worker]
  const args = [...ssh, ...curl, '-w', "'%{time_connect}'", `'${url}'`]
  const done = await exec('ssh', args, { timeout: HANG_MS }).then(
    ({ stdout }) => ({ code: 0 as unknown, stdout }),
    (error: { code?: unknown; stdout?: string }) => ({
      code: error.code,
      stdout: error.stdout ?? '',
    }),
  )
  if (Number(done.stdout) > 0 || done.code === 0) return 'connected'
  return NEVER_CONNECTED.has(done.code) ? 'no_connection' : 'unknown'
}

/** Null: the list was written. Else why there is none, which closes the known vulnerabilities to everyone. */
export async function refreshKnownVulnsAccess({
  file,
  workers,
  url,
}: {
  readonly file: string
  readonly workers: readonly string[]
  readonly url: string
}): Promise<string | null> {
  let why: string | null
  try {
    const { stdout } = await exec('tailscale', ['status', '--json'], {
      ...{ timeout: HANG_MS, maxBuffer: Infinity },
    })
    const own = ownTailscaleIps(stdout)
    if (own.length === 0 || !own.every(ip => isIP(ip) !== 0))
      throw new Error('Tailscale does not say which addresses this machine has.')
    why = await checkWorkerReachability(workers, worker => connectOverSsh(worker, url, own))
    if (why === null) {
      const ips = extractAllowedIpsFromTailscaleStatus(stdout, READER_TAGS)
      if (ips.length > 0) {
        writeFileAtomic(file, allowListText(ips), 0o600)
        return null
      }
      why = 'No machine on the private network has a tag that may read them.'
    }
  } catch (error) {
    why = `The list of allowed addresses could not be made: ${error instanceof Error ? error.message : String(error)}`
  }
  rmSync(file, { force: true })
  return why
}
