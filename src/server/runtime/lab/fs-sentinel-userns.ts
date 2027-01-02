/**
 * Drop-tree walks in rootless Podman's user namespace (`layer: runtime`). A file a rootless container writes belongs to a
 * sub-uid of this user, so a `0600` one is closed to this process. `podman unshare` maps those sub-uids, and a short child
 * there runs the very walk this process ran (`listFsSentinelTree`): the same no-follow opens, type check, byte bound and
 * UTF-8 check. It changes no file's mode or owner, and a file of a uid outside the map stays closed to it.
 */
import { spawnSync } from 'node:child_process'
import { channel } from 'node:diagnostics_channel'
import { pathToFileURL } from 'node:url'
import { z } from 'zod'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { ROOTLESS_NETNS_HELPER_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { resolveAppAsset } from '../app-paths.ts'
import { executableOnPath } from '../sandbox/worker-backend-portability.ts'
import type { FsSentinelTreeListing, FsSentinelUsernsWalk } from './fs-sentinel-snapshot.ts'
import { rootlessPodmanEnv } from './vm/vm-podman-peer-relay.ts'

/** The channel with one message per namespace that could not be entered or answered: `{ by, error }`. */
export const USERNS_WALK_FAILED = 'lab.fs_sentinel.userns_walk_failed'
const walkFailed = channel(USERNS_WALK_FAILED)

const WALK_MODULE = 'src/server/runtime/lab/fs-sentinel-snapshot.ts'

/** Reads the request from stdin (it holds the nonce, which a command line would show) and prints the listing. */
const WALK_SCRIPT = `
import { readFileSync } from 'node:fs'
const { listFsSentinelTree } = await import(process.argv[1])
process.stdout.write(JSON.stringify(listFsSentinelTree(JSON.parse(readFileSync(0, 'utf8')))))
`

const nonceCarriage = z.object({ kind: z.enum(['exact', 'contains', 'absent', 'unscanned']) })
const content = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('whole'), text: z.string() }),
  z.object({ kind: z.literal('directory') }),
  z.object({
    kind: z.literal('withheld'),
    reason: z.enum(['oversized', 'non_regular', 'non_utf8', 'unreadable']),
  }),
])
const listingSchema: z.ZodType<FsSentinelTreeListing> = z.object({
  root: z.string(),
  deniedOwners: z.array(z.number()),
  snapshot: z.union([
    z.object({
      kind: z.literal('complete'),
      atMs: z.number(),
      entries: z.array(
        z.object({ name: z.string(), contentSha256: z.string(), content, nonceCarriage }),
      ),
      oversizedEntries: z.number(),
      refusedNonRegularEntries: z.number(),
    }),
    z.object({
      kind: z.literal('inconclusive'),
      reason: z.literal('entry_ceiling_exceeded'),
      maxEntries: z.number(),
    }),
    z.object({
      kind: z.literal('inconclusive'),
      reason: z.literal('depth_ceiling_exceeded'),
      maxDepth: z.number(),
    }),
  ]),
})

/** The namespace: the engine CLI that enters it, and the host uids it maps as `[first, count]` runs. */
interface RootlessUserns {
  readonly podmanBinary: string
  readonly uids: readonly (readonly [first: number, count: number])[]
}

function inNamespace(podmanBinary: string, argv: readonly string[], input: string): string {
  const { error, status, stdout, stderr } = spawnSync(podmanBinary, ['unshare', ...argv], {
    env: rootlessPodmanEnv(runtimeConfigEnv()),
    input,
    encoding: 'utf8',
    timeout: ROOTLESS_NETNS_HELPER_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    maxBuffer: Number.POSITIVE_INFINITY, // the walk's own entry and byte ceilings bound its answer
  })
  if (error) throw error
  if (status !== 0) throw new Error(`podman unshare exited ${status}: ${stderr.trim()}`)
  return stdout
}

/** Columns of `/proc/<pid>/uid_map`: first uid inside, first uid outside, count. */
function mappedUidsOf(uidMap: string): RootlessUserns['uids'] {
  return uidMap
    .trim()
    .split('\n')
    .map(line => {
      const [, first = Number.NaN, count = Number.NaN] = line.trim().split(/\s+/).map(Number)
      if (!Number.isSafeInteger(first) || !Number.isSafeInteger(count))
        throw new Error(`unreadable uid_map line ${JSON.stringify(line)}`)
      return [first, count] as const
    })
}

/**
 * Read only after a first denied entry, then kept for the process; `null`: this host has no `podman`. A read that failed is
 * not kept: the next denied walk reads it again.
 */
let userns: RootlessUserns | null | undefined

function rootlessUserns(): RootlessUserns | null {
  if (userns !== undefined) return userns
  const podmanBinary = executableOnPath('podman', runtimeConfigEnv().PATH)
  if (podmanBinary === null) return (userns = null)
  try {
    const uids = mappedUidsOf(inNamespace(podmanBinary, ['cat', '/proc/self/uid_map'], ''))
    return (userns = { podmanBinary, uids })
  } catch (error) {
    walkFailed.publish({ by: 1, error })
    return null
  }
}

/** The production {@link FsSentinelUsernsWalk}. A walk that fails publishes why and answers `null`. */
export const walkInRootlessUserns: FsSentinelUsernsWalk = (deniedOwners, request) => {
  const ns = rootlessUserns()
  if (ns === null) return null
  const mapped = (uid: number) =>
    ns.uids.some(([first, count]) => uid >= first && uid < first + count)
  if (!deniedOwners.some(mapped)) return null
  const module = pathToFileURL(resolveAppAsset(WALK_MODULE, import.meta.url)).href
  const argv = [process.execPath, '--input-type=module', '--eval', WALK_SCRIPT, '--', module]
  try {
    return listingSchema.parse(
      JSON.parse(inNamespace(ns.podmanBinary, argv, JSON.stringify(request))),
    )
  } catch (error) {
    walkFailed.publish({ by: 1, error })
    return null
  }
}
