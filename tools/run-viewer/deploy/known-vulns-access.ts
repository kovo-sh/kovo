#!/usr/bin/env node
/**
 * Decides who may read the answer keys on the devbox: writes the list of addresses, or takes it away. The updater does so
 * at every update. Run directly, it does the same once, prints the outcome as JSON, and exits 0 when the list was written,
 * 1 when the page is closed to everyone, 2 on wrong usage.
 */
import { execFile } from 'node:child_process'
import { rmSync } from 'node:fs'
import { isIP } from 'node:net'
import { resolve } from 'node:path'
import { parseArgs, promisify } from 'node:util'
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

/** Null when one of them is no host name; ssh would read such a one as an option. */
export function parseWorkers(text: string): readonly string[] | null {
  const workers = text.split(',').filter(Boolean)
  return workers.every(worker => /^[\w@.][\w@.-]*$/.test(worker)) ? workers : null
}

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
  const toViewer = ['--resolve', `'${hostname}:${port || '443'}:${at}'`, '--noproxy', "'*'"]
  const quiet = ['curl', '-sk', '-o', '/dev/null']
  const curl = [...quiet, ...toViewer, '--connect-timeout', CONNECT_SECONDS, '-m', '10']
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
  // Only curl's own zero says that it ran there and never connected; ssh failing, or any other output, says nothing.
  const curlSaysZero = /^0(?:\.0+)?$/.test(done.stdout.trim())
  return NEVER_CONNECTED.has(done.code) && curlSaysZero ? 'no_connection' : 'unknown'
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

const USAGE = `Usage: node tools/run-viewer/deploy/known-vulns-access.ts --file <path> --workers <h1,h2,...> --url <https://...>
  --file     the list of addresses, as the viewer's --allowed-client-ips-file
  --workers  every machine that runs scans, as ssh knows it
  --url      where people open the viewer`

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  try {
    return parseArgs({ options: { file: string, workers: string, url: string } }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

async function main(): Promise<number> {
  const args = readArgs()
  if (!args.file) usageError('--file is required.')
  const workers = parseWorkers(args.workers ?? '')
  if (workers === null || workers.length === 0) usageError('--workers must be host names.')
  const address = URL.parse(args.url ?? '')
  if (address?.protocol !== 'https:') usageError('--url must be an https address.')
  const file = resolve(args.file)
  // Only the origin: a worker's shell reads the address.
  const error = await refreshKnownVulnsAccess({ file, workers, url: `${address.origin}/` })
  console.log(JSON.stringify(error === null ? { ok: true, file } : { ok: false, file, error }))
  return error === null ? 0 : 1
}

if (import.meta.main) process.exitCode = await main()
