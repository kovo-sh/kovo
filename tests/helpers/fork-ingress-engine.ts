/**
 * The proxy side of a scripted container engine (test helper, no Docker): what a run's `fork.sock` container does when
 * a fork is reached through it. {@link withForkIngress} wraps any scripted `docker`: an attach run's proxy `run` binds a
 * real `fork.sock` in the host dir it mounts on its own holder bridge, its `rm` closes it, and the vitality read
 * answers every container of the run as running unless it was removed or {@link ForkIngressEngine.kill}ed.
 * An `S_0` freeze pauses and resumes the live app as an engine does, and its digest helper reads one digest per volume.
 * {@link serveForkSocket} alone stands for a booted lab's proxy, whose container the lab itself started.
 *
 * As the trusted proxy script does, a connection is `FORK <id>\n` then raw bytes, and only the host-written
 * `fork-<id>.target` decides whether it goes anywhere.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { connect, type Socket } from 'node:net'
import { join } from 'node:path'
import type { TeardownHost } from '../../src/server/core/fx/run-scope.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { listenDisposableStream } from '../../src/server/runtime/disposable-handles.ts'
import { LAB_FORK_SOCKET_FILE } from '../../src/server/runtime/lab/lab-proxy-relay.ts'
import { LAUNCHED_FORK_FORMAT } from '../../src/server/runtime/lab/lab-fork-launch-pipeline.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { flagValues } from './pg-fork-server-engine.ts'

/** What answers behind every fork's target address: a canned `200`, or an app listening on a host loopback port. */
export type ForkAppServer =
  | { readonly kind: 'canned_ok' }
  | { readonly kind: 'loopback'; readonly host: '127.0.0.1' | '::1'; readonly port: number }

export const CANNED_OK: ForkAppServer = { kind: 'canned_ok' }
export const loopbackApp = (port: number): ForkAppServer => ({
  kind: 'loopback',
  host: '127.0.0.1',
  port,
})

export interface ForkSocketServer {
  /** One `FORK <id> -> <host>:<port>` per relayed connection. */
  readonly routed: string[]
  close(): Promise<void>
}

/** What a proxy dials for one `<host>:<port>` a target file names; `undefined` when nothing listens there. */
export type ForkTargetDial = (target: string) => ForkAppServer | undefined

/** Bind `<proxyDir>/fork.sock` until `host` ends (or `close`) and relay every fork to its app. */
export async function serveForkSocket(
  host: TeardownHost,
  proxyDir: string,
  app: ForkAppServer | ForkTargetDial,
): Promise<ForkSocketServer> {
  const routed: string[] = []
  const onConnection = (client: Socket): void => {
    client.on('error', () => client.destroy())
    let head = Buffer.alloc(0)
    const onData = (chunk: Buffer): void => {
      head = Buffer.concat([head, chunk])
      const end = head.indexOf('\n')
      if (end < 0) return
      client.off('data', onData).pause()
      const line = head.subarray(0, end).toString('utf8')
      const targetFile = join(proxyDir, `fork-${line.replace(/^FORK /, '')}.target`)
      if (!line.startsWith('FORK ') || !existsSync(targetFile)) return void client.destroy()
      const target = readFileSync(targetFile, 'utf8').trim()
      routed.push(`${line} -> ${target}`)
      const dialed = typeof app === 'function' ? app(target) : app
      if (dialed === undefined) return void client.destroy()
      relay(client, head.subarray(end + 1), dialed)
    }
    client.on('data', onData)
  }
  const socketPath = join(proxyDir, LAB_FORK_SOCKET_FILE)
  const listener = await listenDisposableStream(host, onConnection, { socketPath })
  return { routed, close: () => listener.close() }
}

function relay(client: Socket, first: Buffer, app: ForkAppServer): void {
  if (app.kind === 'canned_ok') {
    const answer = (): void => void client.end('HTTP/1.0 200 OK\r\n\r\n')
    if (first.length > 0) answer()
    else client.once('data', answer)
    client.resume()
    return
  }
  const upstream = connect({ host: app.host, port: app.port, allowHalfOpen: true })
  upstream.on('error', () => client.destroy()).on('close', () => client.destroy())
  client.on('close', () => upstream.destroy())
  upstream.write(first)
  client.pipe(upstream).pipe(client)
}

export interface ForkIngressEngine {
  readonly docker: DockerRunner
  /** Every attach proxy `run` argv. */
  readonly proxies: string[][]
  /** The proxies' own bridges the engine still holds. */
  readonly holders: ReadonlySet<string>
  /** The connections every attach proxy relayed, in order. */
  routed(): readonly string[]
  /** A container dies under its run: the engine still lists it, `exited`, and a proxy serves nothing any more. */
  kill(container: string): Promise<void>
}

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
const VITALITY_FORMAT = '{{.Name}}\t{{.State.Status}}'

/** What the engine says of a container launched with `run`: its boot. */
const bootAnswer = (run: readonly string[]): string =>
  JSON.stringify([`${nameOf(run)}-id`, '2026-01-01T00:00:00Z'])

/** A container document of `inner` with the run state every engine reports, which a freeze compares across its copy. */
const withRunState = (answered: string, paused: ReadonlySet<string>): string => {
  const doc = JSON.parse(answered) as { readonly Id?: string; readonly State?: object }
  const run = { Running: true, Pid: 4242, StartedAt: '2026-01-01T00:00:00Z' }
  return JSON.stringify({
    ...doc,
    State: { ...run, ...doc.State, Paused: paused.has(doc.Id ?? '') },
  })
}

/** `inner` plus the attach runs' proxies; every fork they reach is answered by `app`. */
export function withForkIngress(
  host: TeardownHost,
  inner: DockerRunner,
  app: ForkAppServer,
): ForkIngressEngine {
  const proxies: string[][] = []
  const served = new Map<string, ForkSocketServer>()
  const state = new Map<string, 'removed' | 'exited'>()
  const routed: ForkSocketServer['routed'][] = []
  const launched = new Map<string, readonly string[]>()
  const holders = new Set<string>()
  const paused = new Set<string>()
  const vitality = (names: readonly string[]): string =>
    names
      .map(name => {
        const now = state.get(name)
        if (now === 'removed')
          throw new Error(`Error response from daemon: No such container: ${name}`)
        return `/${name}\t${now ?? 'running'}\n`
      })
      .join('')
  const docker: DockerRunner = async (args, signal, scope) => {
    if (args[0] === 'inspect' && args[4] === VITALITY_FORMAT) return vitality(args.slice(5))
    if (args[0] === 'inspect' && args[4] === LAUNCHED_FORK_FORMAT) {
      const run = launched.get(args[5] ?? '')
      if (run === undefined) throw new Error(`No such container: ${args[5] ?? ''}`)
      return bootAnswer(run)
    }
    if (args[0] === 'network' && (args.at(-1) ?? '').startsWith('kovo-lab-attachhold-')) {
      if (args[1] === 'create') holders.add(args.at(-1) ?? '')
      if (args[1] === 'rm') holders.delete(args.at(-1) ?? '')
      return ''
    }
    if (args[0] === 'run' && nameOf(args).startsWith('kovo-lab-attachproxy-')) {
      assertSandboxRuleArgv(args, 'relay')
      proxies.push([...args])
      const [mount = ''] = flagValues(args, '--mount')
      const dir = /source=([^,]+),target=\/kovo-proxy/.exec(mount)?.[1]
      if (dir === undefined) throw new Error(`the attach proxy mounts no proxy dir: ${mount}`)
      const server = await serveForkSocket(host, dir, app)
      routed.push(server.routed)
      served.set(nameOf(args), server)
      return `${nameOf(args)}-id\n`
    }
    if (args[0] === 'pause' || args[0] === 'unpause') {
      for (const id of args.slice(1)) args[0] === 'pause' ? paused.add(id) : paused.delete(id)
      return ''
    }
    if (args[0] === 'run') launched.set(nameOf(args), [...args])
    const answered = await inner(args, signal, scope)
    if (nameOf(args).startsWith('kovo-lab-s0read-') && answered === '')
      return createHash('sha256').update(flagValues(args, '--mount').join()).digest('hex')
    if (args[0] === 'inspect' && args[4] === '{{json .}}' && answered.startsWith('{'))
      return withRunState(answered, paused)
    if (args[0] === 'container' && args[1] === 'rm') {
      const name = args.at(-1) ?? ''
      state.set(name, 'removed')
      await served.get(name)?.close()
    }
    return answered
  }
  return {
    docker,
    proxies,
    holders,
    routed: () => routed.flat(),
    kill: async name => {
      state.set(name, 'exited')
      await served.get(name)?.close()
    },
  }
}
