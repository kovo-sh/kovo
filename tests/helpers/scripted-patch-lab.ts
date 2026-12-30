/**
 * A real `LabRunner` for Gate-6 patch-retest tests, faked only at the outer process edges: the Docker exec boundary
 * (a scripted `docker` CLI) and a `127.0.0.1` loopback HTTP target. `attach(runId)` registers the run active on the
 * runner's real `ContainerSupervisor`, so every `rebuildWithPatch` runs the production swap: the unified diff applied
 * to the sanitized repo, the repo-overlay `docker build`, the patched container launch, the proxy re-point, the health
 * gate over the wire, and retirement of the previous container. `stopLabTarget` really closes the loopback origin (it
 * is the run's registered forwarder). Patch rebuilds are local-lab only: the caller opts in (`KOVO_ALLOW_LOCAL_LAB=1`).
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { LabRunner } from '../../src/server/lab-runner.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { newLabLaunchProfile } from '../../src/server/runtime/lab/lab-launch-profile.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

/** The container the attached run booted with (the first patch swap retires it). */
export const BOOT_CONTAINER = 'kovo-lab-web-boot'

/**
 * One patch-launch attempt (the patched image's `Config.User` inspect, right after its build): the rebuild signal the
 * runner handed the exec edge, and whether it was already aborted then.
 */
export interface ScriptedLabLaunch {
  readonly signal: AbortSignal | undefined
  readonly abortedAtCall: boolean
}

/** One request the target app answers: its method, body, and lower-cased request headers. */
export interface LabRouteRequest {
  readonly method: string
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
}
export interface LabRouteResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}
/** The target app behind the lab origin, given the absolute request URL (`/health` is answered by the lab). */
export type LabRoute = (
  url: string,
  req: LabRouteRequest,
) => LabRouteResponse | Promise<LabRouteResponse>

export interface ScriptedPatchLab {
  readonly runner: LabRunner
  readonly origin: string
  /** The sanitized repo the lab serves (the tree `rebuildWithPatch` patches). */
  readonly liveDir: string
  readonly launches: ScriptedLabLaunch[]
  /** Every container the scripted engine launched, in order (one per successful patch swap). */
  readonly launched: string[]
  /** Every container the scripted engine removed, in order. */
  readonly removed: string[]
  readonly isServing: () => boolean
  /** Register `runId` as the lab's active run (booted on {@link BOOT_CONTAINER}); returns the runner. */
  attach(runId: string): LabRunner
  /** Serve `route` behind the lab origin from now on. */
  serve(route: LabRoute): void
  /** Serve `route` and return a fresh real `RequestBroker` (it reaches the route over the loopback wire). */
  broker(route: LabRoute): RequestBroker
  /** Run `fn` whenever a swapped container comes up (the fresh process starts from its boot state). */
  onContainerStart(fn: () => void): void
  /** Run `fn` whenever the engine removes a container (a swap retiring its predecessor, or a stop). */
  onContainerRemoved(fn: (container: string) => void): void
}

export interface ScriptedPatchLabOptions {
  /** Repo-relative path → contents of the booted (unpatched) sanitized repo. */
  readonly files: Readonly<Record<string, string>>
  /** Engine fault injection: the error the `n`-th (1-based) launch attempt fails with, else `undefined`. */
  readonly failLaunch?: (attempt: number) => Error | undefined
}

/** A runner that holds the launch profile a real boot records before it registers the run active. */
class AttachableLabRunner extends LabRunner {
  recordBoot(runId: string, origin: string): void {
    const bootOrigins = new Map([
      ['web', origin],
      ['primary', origin],
    ])
    const profile = newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins })
    this.launchProfiles.set(runId, profile)
  }
}

type Cleanup = { after: (fn: () => void | Promise<void>) => void }

const hex = (n: number): string => n.toString(16).padStart(64, '0')
const notFound: LabRoute = () => ({ status: 404, headers: {}, body: '' })

export async function startScriptedPatchLab(
  t: Cleanup,
  opts: ScriptedPatchLabOptions,
): Promise<ScriptedPatchLab> {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-patch-lab-'))
  const liveDir = join(workspace, 'repo')
  const proxyDir = join(workspace, 'proxy')
  mkdirSync(proxyDir)
  for (const [rel, text] of Object.entries(opts.files)) {
    mkdirSync(dirname(join(liveDir, rel)), { recursive: true })
    writeFileSync(join(liveDir, rel), text)
  }

  let route = notFound
  let serving = true
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.url === '/health') {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('ok')
        return
      }
      const headers: Record<string, string> = {}
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers[k] = v
      const request = {
        method: req.method ?? 'GET',
        body: Buffer.concat(chunks).toString('utf8'),
        headers,
      }
      Promise.resolve(route(`${origin}${req.url ?? '/'}`, request)).then(
        out => res.writeHead(out.status, { ...out.headers }).end(out.body),
        (err: unknown) => res.writeHead(500, { 'content-type': 'text/plain' }).end(String(err)),
      )
    })
  })
  server.on('close', () => {
    serving = false
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const launches: ScriptedLabLaunch[] = []
  const launched: string[] = []
  const removed: string[] = []
  const started: Array<() => void> = []
  const retired: Array<(container: string) => void> = []
  const ids = new Map<string, string>([[BOOT_CONTAINER, hex(0xb007)]])
  const docker: DockerRunner = async (args, signal) => {
    // Anonymous registry pulls/builds prefix a per-call `--config <dir>`.
    const argv = args[0] === '--config' ? args.slice(2) : args
    const [verb] = argv
    if (argv.includes('{{.Config.User}}')) {
      launches.push({ signal, abortedAtCall: signal?.aborted ?? false })
      const fault = opts.failLaunch?.(launches.length)
      if (fault) throw fault
      return '\n'
    }
    if (verb === 'run') {
      const name = argv[argv.indexOf('--name') + 1]!
      ids.set(name, hex(ids.size + 1))
      launched.push(name)
      for (const fn of started) fn()
      return `${ids.get(name)}\n`
    }
    if (verb === 'inspect' && argv.includes('{{.Id}}')) return `${ids.get(argv.at(-1)!) ?? ''}\n`
    if (verb === 'inspect' && argv.some(a => a.includes('.IPAddress'))) return '10.88.0.5\n'
    if (verb === 'container' && argv[1] === 'rm') {
      removed.push(argv.at(-1)!)
      for (const fn of retired) fn(argv.at(-1)!)
    }
    if (argv.includes('{{json .Config.OnBuild}}')) return 'null\n'
    return ''
  }
  const runner = new AttachableLabRunner({
    listSqliteFiles: noSqliteSearch,
    docker,
    stateDir: join(workspace, 'state'),
  })

  let attached: string | undefined
  t.after(async () => {
    try {
      if (attached !== undefined) await runner.stopLabTarget(attached)
      server.closeAllConnections()
      if (serving) await new Promise<void>(resolve => server.close(() => resolve()))
    } finally {
      rmSync(workspace, { recursive: true, force: true })
    }
  })

  const attach = (runId: string): LabRunner => {
    if (attached !== undefined) throw new Error(`scripted lab already attached to ${attached}`)
    attached = runId
    runner.recordBoot(runId, origin)
    runner.supervisor.registerActiveRun(runId, {
      handle: {
        targetId: `${runId}:${BOOT_CONTAINER}`,
        runId,
        networkName: 'kovo-lab-patch-net',
        containerName: BOOT_CONTAINER,
        containerNames: [BOOT_CONTAINER],
        containerIp: '10.88.0.4',
        imageName: 'kovo-lab-img-web-boot:local',
        origin,
        baseUrls: { web: origin, primary: origin },
        hostPort: Number(new URL(origin).port),
        internalPort: 8080,
        healthPath: '/health',
        sanitizedRepoDir: liveDir,
        seededPersonas: [],
        startedAt: Date.now(),
        stop: () => runner.stopLabTarget(runId),
      },
      labConfig: {
        enabled: true,
        image: 'node:24-bookworm-slim',
        startCommand: 'node /app/server.js',
        internalPort: 8080,
        healthPath: '/health',
        healthTimeoutMs: 5_000,
      },
      primaryService: { name: 'web' },
      builtImages: ['kovo-lab-img-web-boot:local'],
      containerNames: [BOOT_CONTAINER],
      containerIds: [ids.get(BOOT_CONTAINER)!],
      volumes: [],
      forwarder: server,
      proxyContainerName: 'kovo-lab-proxy-patch',
      proxyDir,
    })
    return runner
  }

  return {
    runner,
    origin,
    liveDir,
    launches,
    launched,
    removed,
    isServing: () => serving,
    attach,
    serve: next => {
      route = next
    },
    broker: next => {
      route = next
      return new SealedRunBroker()
    },
    onContainerStart: fn => void started.push(fn),
    onContainerRemoved: fn => void retired.push(fn),
  }
}
