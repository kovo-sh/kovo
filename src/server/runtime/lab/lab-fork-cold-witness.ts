/**
 * The `cold_docker` {@link ForkWitnessPort} (`layer: runtime`): what code that ran inside a fork's app container left
 * behind, for a fork that is a set of containers and no VM.
 *
 *   - Drop directory: the fork's own private sentinel write dir, one host-made subdirectory per arm. The host lists it
 *     through descriptor-pinned opens that follow no link.
 *   - Loopback sink: one container in the app's network namespace, started by the first arm. It answers on a random
 *     `127.0.0.0/8` address and port there, which nothing outside that namespace reaches, and writes every request it
 *     got whole to a file of its own before it answers. The app cannot reach that file.
 *   - A fence answers raw bytes in the order the host first saw them; `sinceSeq` counts those of its own arm. One that
 *     cannot be read whole is `truncated` and moves no cursor.
 */
import { randomBytes, randomInt } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { isUtf8 } from 'node:buffer'
import { chmodSync, mkdirSync } from 'node:fs'
import { basename, join, posix } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import { RUN_FS_BUDGETS } from '../../core/budgets/run-safety-budgets-run-fs.ts'
import type { ForkWitnessPort, RawWitnessCapture } from '../../core/ports/guest-witness-ports.ts'
import { snapshotFsSentinelTree } from './fs-sentinel-snapshot.ts'
import type { FsSentinelTreeEntry } from './fs-sentinel-snapshot.ts'
import { walkInRootlessUserns } from './fs-sentinel-userns.ts'
import type { ForkIo, ForkLedger } from './lab-fork-cloned-server.ts'
import { labelArgs } from './lab-fork-cloned-server-s0.ts'
import type { ForkLifetimeScope } from './lab-fork-pool-types.ts'
import { readyOrExit } from './lab-fork-ready.ts'
import type { ForkSentinelMount } from './lab-fork-shared-mounts.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

type TruncatedReason = Extract<RawWitnessCapture, { readonly kind: 'truncated' }>['reason']

/** One message per fence that could not be read: `{ by, runId, subDir, error }`. */
const fenceFailed = channel('lab.fork.witness_fence_failed')

const SINK_LOG = '/tmp/requests.jsonl'

/**
 * The sink (address, port, log, body and request ceilings ride argv). Each finished request is one line, on disk before
 * its answer; one past a ceiling, or cut off, leaves a line that says so.
 */
export const LAB_WITNESS_SINK_SCRIPT = [
  "const http=require('http'),fs=require('fs')",
  'const [host,port,log,maxBody,maxRequests]=process.argv.slice(1)',
  "const put=r=>fs.appendFileSync(log,JSON.stringify(r)+'\\n')",
  'let seen=0',
  'http.createServer((q,s)=>{let parts=[],size=0',
  "  q.on('data',c=>{size+=c.length;if(size>Number(maxBody))parts=[];else parts.push(c)})",
  "  q.on('error',()=>{})", // `close` follows, and records the request as cut off
  "  q.on('close',()=>{seen+=1;if(seen>Number(maxRequests)){",
  "      if(seen===Number(maxRequests)+1)put({kind:'entry_ceiling'})}",
  "    else if(!q.complete)put({kind:'fence_failed'})",
  "    else if(size>Number(maxBody))put({kind:'oversized'})",
  "    else put({kind:'request',target:q.url,body:Buffer.concat(parts).toString('base64')})",
  '    s.statusCode=204;s.end()})',
  "}).listen(Number(port),host,()=>fs.writeFileSync(log,''))",
].join('\n')

const sinkLineSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('request'), target: z.string(), body: z.base64() }),
  z.object({ kind: z.enum(['entry_ceiling', 'oversized', 'fence_failed']) }),
])
type SinkLine = z.infer<typeof sinkLineSchema>

/** One thing an arm's fences saw, in the order they saw it. */
type Seen =
  | { readonly kind: 'drop'; readonly name: string; readonly bytesUtf8: string }
  | { readonly kind: 'request'; readonly target: string; readonly bodyUtf8: string }

interface Arm {
  /** Sink lines this arm has consumed: those before it was armed are not its own. */
  sinkLines: number
  /** The digest each file had when it was last seen: a rewritten file is seen again. */
  readonly digests: Map<string, string>
  readonly seen: Seen[]
}

class Truncated extends Error {
  readonly reason: TruncatedReason

  constructor(reason: TruncatedReason) {
    super(`fork witness: ${reason}`)
    this.reason = reason
  }
}

/** A drop entry's text, or `null` for a directory, whose files are listed on their own. */
function textOfEntry({ content }: FsSentinelTreeEntry): string | null {
  switch (content.kind) {
    case 'whole':
      return content.text
    case 'directory':
      return null
    case 'withheld':
      throw new Truncated(content.reason === 'unreadable' ? 'fence_failed' : content.reason)
    default:
      return assertNever(content)
  }
}

function dropEntriesOf(dir: string): (Extract<Seen, { kind: 'drop' }> & { sha256: string })[] {
  const maxCanonicalExpectedBytes = RUN_FS_BUDGETS.defaultSliceBytes
  const tree = snapshotFsSentinelTree(dir, {
    ...{ maxCanonicalExpectedBytes, nonce: '' },
    inUserns: walkInRootlessUserns,
  })
  if (tree.kind === 'inconclusive') throw new Truncated('entry_ceiling')
  return tree.entries.flatMap(entry => {
    const bytesUtf8 = textOfEntry(entry)
    if (bytesUtf8 === null) return []
    return [{ kind: 'drop' as const, name: entry.name, bytesUtf8, sha256: entry.contentSha256 }]
  })
}

function requestOf(line: SinkLine): Seen {
  if (line.kind !== 'request') throw new Truncated(line.kind)
  const body = Buffer.from(line.body, 'base64')
  if (!isUtf8(body)) throw new Truncated('non_utf8')
  return { kind: 'request', target: line.target, bodyUtf8: body.toString('utf8') }
}

/** A name for one arm that is one plain path segment. */
const isArmName = (name: string): boolean => name !== '' && basename(posix.join('/', name)) === name

/** The witness of the running fork app `container`, over the private dir its launch mounted. */
export function bindColdDockerWitness(
  io: Pick<ForkIo, 'pod' | 'supervisor' | 'live'>,
  fork: {
    readonly container: string
    readonly sentinel: ForkSentinelMount
    /** The relay image on the pod's engine: it ships `node`. */
    readonly image: string
    readonly readyTimeoutMs: number
    readonly lifetime: ForkLifetimeScope
  },
  ledger: ForkLedger,
): ForkWitnessPort {
  const { container, sentinel, image, readyTimeoutMs, lifetime } = fork
  switch (sentinel.kind) {
    case 'private_write_dir':
      break
    case 'not_armed':
      return { kind: 'unavailable', reason: 'no_lab' }
    case 'not_carried':
      return { kind: 'unavailable', reason: 'witness_mount_occupied' }
    default:
      return assertNever(sentinel)
  }
  const { runId } = ledger
  const { docker } = io.pod
  const address = `127.${[1, 1, 1].map(low => randomInt(low, 255)).join('.')}`
  const port = randomInt(10_081, 60_000) // above 10080, the last port the Fetch standard blocks
  const arms = new Map<string, Arm>()
  let sink: Promise<string> | null = null
  lifetime.onBeforeTeardown(async () => void (await Promise.allSettled([sink])))

  /** Whole lines only: the sink may be writing the last one. */
  const linesOf = async (name: string, signal: AbortSignal): Promise<string[]> =>
    (await docker(['exec', name, 'cat', SINK_LOG], signal)).split('\n').slice(0, -1)
  const startSink = async (): Promise<string> => {
    const { signal } = lifetime
    signal.throwIfAborted()
    const name = `kovo-lab-forkwitness-${randomBytes(6).toString('hex')}`
    const { defaultSliceBytes, maxListPageEntries } = RUN_FS_BUDGETS
    const argv = [
      ...['run', '--detach', '--pull=never', '--name', name, '--network', `container:${container}`],
      ...['--user', DEFAULT_UNPRIVILEGED_LAB_USER, '--cap-drop', 'ALL'],
      ...[
        '--security-opt',
        'no-new-privileges:true',
        '--read-only',
        '--tmpfs',
        '/tmp',
        ...UNLOGGED,
      ],
      ...labelArgs(io, runId, 'fork'),
      ...['--entrypoint', 'node', '--', image, '-e', LAB_WITNESS_SINK_SCRIPT],
      ...[address, String(port), SINK_LOG, String(defaultSliceBytes), String(maxListPageEntries)],
    ]
    assertSandboxRuleArgv(argv, 'lab')
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await docker(argv, signal)
    const ready = await readyOrExit(docker, {
      containerName: name,
      probeArgv: async () => ['exec', name, 'cat', SINK_LOG],
      timeoutMs: readyTimeoutMs,
      attemptTimeoutMs: readyTimeoutMs,
      signal,
    })
    if (ready.kind === 'timed_out')
      throw new Error(`lab fork witness: ${name} not ready after ${readyTimeoutMs}ms`, {
        cause: ready.lastError,
      })
    return name
  }
  const runningSink = async (): Promise<string> => {
    const starting = (sink ??= startSink())
    try {
      return await starting
    } catch (error) {
      // The next arm starts another; the ledger still holds this one.
      if (sink === starting) sink = null
      throw error
    }
  }
  const bounded = (signal: AbortSignal): AbortSignal => AbortSignal.any([signal, lifetime.signal])

  return {
    kind: 'bound',
    backend: 'cold_docker',
    arm: async (subDir, callerSignal) => {
      const signal = bounded(callerSignal)
      signal.throwIfAborted()
      if (!isArmName(subDir) || arms.has(subDir))
        throw new Error(`lab fork witness: ${JSON.stringify(subDir)} is no fresh arm name`)
      const arm: Arm = { sinkLines: 0, digests: new Map(), seen: [] }
      arms.set(subDir, arm)
      try {
        arm.sinkLines = (await linesOf(await runningSink(), signal)).length
        const dir = join(sentinel.hostDir, subDir)
        mkdirSync(dir)
        chmodSync(dir, 0o777) // whatever user the app runs as writes here, and the umask cut `mkdir`'s mode
      } catch (error) {
        arms.delete(subDir)
        throw error
      }
    },
    fence: async (subDir, sinceSeq, callerSignal) => {
      const signal = bounded(callerSignal)
      signal.throwIfAborted()
      const arm = arms.get(subDir)
      if (arm === undefined || sinceSeq < 0 || sinceSeq > arm.seen.length)
        throw new Error(`lab fork witness: no arm ${posix.join(subDir, String(sinceSeq))}`)
      try {
        const lines = await linesOf(await runningSink(), signal)
        // From here to the last push nothing awaits: two fences of one arm never take the same entry.
        const requests = lines
          .slice(arm.sinkLines)
          .map(line => requestOf(sinkLineSchema.parse(JSON.parse(line))))
        const drops = dropEntriesOf(join(sentinel.hostDir, subDir)).filter(
          ({ name, sha256 }) => arm.digests.get(name) !== sha256,
        )
        arm.sinkLines = Math.max(arm.sinkLines, lines.length)
        for (const { name, sha256 } of drops) arm.digests.set(name, sha256)
        arm.seen.push(...drops, ...requests)
      } catch (error) {
        signal.throwIfAborted()
        const reason = error instanceof Truncated ? error.reason : 'fence_failed'
        fenceFailed.publish({ by: 1, runId, subDir, error })
        return { nextSeq: sinceSeq, capture: { kind: 'truncated', reason } }
      }
      const fresh = arm.seen.slice(sinceSeq)
      const dropEntries = fresh.flatMap(s =>
        s.kind === 'drop' ? [{ name: s.name, bytesUtf8: s.bytesUtf8 }] : [],
      )
      const loopbackRequests = fresh.flatMap(s =>
        s.kind === 'request' ? [{ target: s.target, bodyUtf8: s.bodyUtf8 }] : [],
      )
      const capture = { kind: 'complete', dropEntries, loopbackRequests } as const
      return { nextSeq: arm.seen.length, capture }
    },
  }
}
