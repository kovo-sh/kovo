/**
 * Keeps the answer keys away from scans: where the keys may lie, which callers may read them, and whether a machine that
 * runs scans can reach the viewer at all. Every doubt is a no.
 */
import { readFileSync, realpathSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { isIP } from 'node:net'
import { isAbsolute, relative, resolve, sep } from 'node:path'
import {
  listOf,
  literal,
  nothingElseIn,
  nullable,
  object,
  recordOf,
  text,
} from '../json-shape.ts'

/** The Tailscale tags of the machines people read runs on. A machine that runs scans carries none of them. */
export const READER_TAGS: readonly string[] =
  'tag:employee tag:admin-laptop tag:dyad-dev-laptop tag:admin-phone'.split(' ')

/** Machines that run scans, builds or bots. One of these tags keeps a machine out, whatever other tags it has. */
export const DENIED_TAGS = [
  'tag:kovo-worker',
  'tag:devbox',
  'tag:kovo-ci',
  'tag:gha-dyad',
  'tag:dyad-untrusted-bot',
] as const
const isDenied = (tag: string): boolean => DENIED_TAGS.some(denied => denied === tag)

// --- Where the keys lie ----------------------------------------------------------------------------------------------

const isWithin = (inner: string, outer: string): boolean => {
  const path = relative(outer, inner)
  return path === '' || (path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path))
}

/** With links followed, so that none leads back in. A folder that is not there has no links. */
function realPath(path: string): string {
  try {
    return realpathSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return resolve(path)
    throw error
  }
}

/** Null: the keys and the folders in `others` (the runs, the viewer's own checkout) do not hold each other. */
export function whyKeysDirRefused(keysDir: string, others: readonly string[]): string | null {
  let keys: string
  try {
    keys = realpathSync(keysDir)
  } catch {
    return `The folder ${keysDir} cannot be read.`
  }
  const other = others.find(dir => {
    const real = realPath(dir)
    return isWithin(keys, real) || isWithin(real, keys)
  })
  return other === undefined
    ? null
    : `${keysDir} must be apart from ${other}, where a scan could read it.`
}

// --- Who may read them -----------------------------------------------------------------------------------------------

export type AllowedCallers =
  | { readonly kind: 'listed_in'; readonly file: string }
  /** No list was named, so nobody is on it. */
  | { readonly kind: 'nobody' }
  | { readonly kind: 'anyone_in_a_unit_test' }

/** What a request says about where it came from. */
export interface Caller {
  readonly rawHeaders: readonly string[]
  /** The other end of the network connection. Undefined on a Unix socket, which only the viewer's proxy can open. */
  readonly remoteAddress: string | undefined
}

export const callerOf = ({ rawHeaders, socket }: IncomingMessage): Caller => ({
  rawHeaders,
  remoteAddress: socket.remoteAddress,
})

/** One spelling per address; null when it is none. */
function canonicalIp(text: string): string | null {
  const ip = text.trim().toLowerCase()
  if (isIP(ip) === 4) return ip
  if (isIP(ip) !== 6 || ip.includes('%')) return null
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip)?.[1]
  return mapped ?? new URL(`http://[${ip}]`).hostname.slice(1, -1)
}

const valuesOf = (rawHeaders: readonly string[], header: string): string[] =>
  rawHeaders.filter((_, i) => i % 2 === 1 && rawHeaders[i - 1]?.toLowerCase() === header)

/**
 * The address a request came from. Behind the proxy that is the last entry of `X-Forwarded-For`, the one the proxy itself
 * added: a client can write any entry before it. On a network address nothing vouches for a header, so none is read.
 */
export function callerIpOf({ rawHeaders, remoteAddress }: Caller): string | null {
  if (remoteAddress !== undefined) return canonicalIp(remoteAddress)
  const forwarded = valuesOf(rawHeaders, 'x-forwarded-for')
  if (forwarded.length > 0) return canonicalIp(forwarded.join(',').split(',').at(-1)!)
  const [real, ...others] = valuesOf(rawHeaders, 'x-real-ip')
  return real === undefined || others.length > 0 ? null : canonicalIp(real)
}

const ALLOW_LIST = 'kovo.allowed-client-ips.v1'
const allowListSchema = nothingElseIn(object({ schema: literal(ALLOW_LIST), ips: listOf(text) }))

export const allowListText = (ips: readonly string[]): string =>
  `${JSON.stringify({ schema: ALLOW_LIST, ips })}\n`

/** Read for every request, so a machine taken off the list is out at once. An unreadable list lets nobody in. */
function readAllowList(file: string): ReadonlySet<string | null> {
  try {
    const { ips } = allowListSchema(JSON.parse(readFileSync(file, 'utf8')))
    return new Set(ips.map(canonicalIp))
  } catch (error) {
    console.error('run viewer: the list of allowed client addresses cannot be read:', error)
    return new Set()
  }
}

export function isListedCaller(callers: AllowedCallers, caller: Caller): boolean {
  switch (callers.kind) {
    case 'anyone_in_a_unit_test':
      return true
    case 'nobody':
      return false
    case 'listed_in': {
      const ip = callerIpOf(caller)
      return ip !== null && readAllowList(callers.file).has(ip)
    }
  }
}

const addresses = { TailscaleIPs: nullable(listOf(text)) }
const peer = object({}, { ...addresses, Tags: nullable(listOf(text)) })
const tailscaleStatus = object(
  {},
  { Self: nullable(object({}, addresses)), Peer: nullable(recordOf(peer)) },
)

/**
 * The gate for any address of the viewer that only listed machines may open: null lets the request through, else this is
 * the whole answer. Ask it before anything is looked up.
 */
export const refuseUnlisted = (callers: AllowedCallers, caller: Caller): Response | null =>
  isListedCaller(callers, caller)
    ? null
    : Response.json({ error: "This page opens only on people's own devices." }, { status: 403 })

/**
 * The addresses of the peers with one of these tags and none of {@link DENIED_TAGS}, from `tailscale status --json`. This
 * machine is not its own peer.
 */
export function extractAllowedIpsFromTailscaleStatus(
  statusJson: string,
  allowedTags: readonly string[],
): string[] {
  const { Peer } = tailscaleStatus(JSON.parse(statusJson))
  const ips = Object.values(Peer ?? {})
    .filter(({ Tags }) => Tags?.some(tag => allowedTags.includes(tag)) && !Tags.some(isDenied))
    .flatMap(({ TailscaleIPs }) => TailscaleIPs ?? [])
    .map(canonicalIp)
  return [...new Set(ips.filter(ip => ip !== null))].sort()
}

/** The addresses the machine that was asked is reached at itself, which a scan must not be able to connect to. */
export const ownTailscaleIps = (statusJson: string): readonly string[] =>
  tailscaleStatus(JSON.parse(statusJson)).Self?.TailscaleIPs ?? []

// --- Whether a scan could reach the viewer ---------------------------------------------------------------------------

/** `unknown`: the machine could not be asked, which vouches for nothing. */
export type WorkerConnection = 'connected' | 'no_connection' | 'unknown'

/** Null: every one of the machines that run scans was asked, and none can connect to the viewer. */
export async function checkWorkerReachability(
  workers: readonly string[],
  connectFrom: (worker: string) => Promise<WorkerConnection>,
): Promise<string | null> {
  if (workers.length === 0) return 'No machine that runs scans was named, so none was checked.'
  const answers = await Promise.all(
    workers.map(async worker => ({
      worker,
      connection: await connectFrom(worker).catch((): WorkerConnection => 'unknown'),
    })),
  )
  const problems = answers.flatMap(({ worker, connection }) =>
    connection === 'connected'
      ? [`${worker} can connect to the viewer.`]
      : connection === 'unknown'
        ? [`Whether ${worker} can connect to the viewer could not be checked.`]
        : [],
  )
  return problems.length > 0 ? problems.join(' ') : null
}
