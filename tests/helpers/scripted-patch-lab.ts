/**
 * A real `LabRunner` for Gate-6 patch-retest tests, faked only at the outer process edges: the Docker exec boundary
 * (a scripted `docker` CLI) and a `127.0.0.1` loopback HTTP target. The run is registered active on the runner's real
 * `ContainerSupervisor`, so every `rebuildWithPatch` runs the production swap: the unified diff applied to the
 * sanitized repo, the repo-overlay `docker build`, the patched container launch, the proxy re-point, the health gate
 * over the wire, and retirement of the previous container. `stopLabTarget` really closes the loopback origin (it is
 * the run's registered forwarder).
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { LabRunner } from '../../src/server/lab-runner.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { withEnv } from './with-env.ts'

/**
 * One patch-launch attempt (the patched image's `Config.User` inspect, right after its build): the rebuild signal the
 * runner handed the exec edge, and whether it was already aborted then.
 */
export interface ScriptedLabLaunch {
  readonly signal: AbortSignal | undefined
  readonly abortedAtCall: boolean
}

export interface ScriptedPatchLab {
  readonly runner: LabRunner
  readonly runId: string
  readonly origin: string
  /** The run's sanitized repo (the tree `rebuildWithPatch` patches). */
  readonly liveDir: string
  readonly launches: ScriptedLabLaunch[]
  /** Every container the scripted engine launched, in order (one per successful patch swap). */
  readonly launched: string[]
  /** Every container the scripted engine removed, in order. */
  readonly removed: string[]
  readonly isServing: () => boolean
}

export interface ScriptedPatchLabOptions {
  readonly runId: string
  /** Repo-relative path → contents of the booted (unpatched) sanitized repo. */
  readonly files: Readonly<Record<string, string>>
  /** The target app behind the lab origin (`/health` is answered by the lab itself). */
  readonly app: (req: IncomingMessage, res: ServerResponse, body: string) => void
  /** Engine fault injection: the error the `n`-th (1-based) launch attempt fails with, else `undefined`. */
  readonly failLaunch?: (attempt: number) => Error | undefined
  /** A swapped container came up: the fresh process starts from its boot state. */
  readonly onContainerStart?: () => void
  /** The engine removed `container` (a patch swap retiring its predecessor, or a stop). */
  readonly onContainerRemoved?: (container: string) => void
}

type Cleanup = { after: (fn: () => void | Promise<void>) => void }

/** The container the registered run booted with (the first patch swap retires it). */
export const BOOT_CONTAINER = 'kovo-lab-web-boot'

const hex = (n: number): string => n.toString(16).padStart(64, '0')

export async function startScriptedPatchLab(
  t: Cleanup,
  opts: ScriptedPatchLabOptions,
): Promise<ScriptedPatchLab> {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-patch-lab-'))
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const liveDir = join(workspace, 'repo')
  const proxyDir = join(workspace, 'proxy')
  mkdirSync(proxyDir)
  for (const [rel, text] of Object.entries(opts.files)) {
    mkdirSync(dirname(join(liveDir, rel)), { recursive: true })
    writeFileSync(join(liveDir, rel), text)
  }

  let serving = true
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.url === '/health') {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('ok')
        return
      }
      opts.app(req, res, Buffer.concat(chunks).toString('utf8'))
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
  const ids = new Map<string, string>()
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
      const name = args[args.indexOf('--name') + 1]!
      ids.set(name, hex(ids.size + 1))
      launched.push(name)
      opts.onContainerStart?.()
      return `${ids.get(name)}\n`
    }
    if (verb === 'inspect' && argv.includes('{{.Id}}')) return `${ids.get(argv.at(-1)!) ?? ''}\n`
    if (verb === 'inspect' && argv.some(a => a.includes('.IPAddress'))) return '10.88.0.5\n'
    if (verb === 'container' && argv[1] === 'rm') {
      removed.push(argv.at(-1)!)
      opts.onContainerRemoved?.(argv.at(-1)!)
    }
    if (argv.includes('{{json .Config.OnBuild}}')) return 'null\n'
    return ''
  }

  const runner = new LabRunner({ docker, stateDir: join(workspace, 'state') })
  const bootContainer = BOOT_CONTAINER
  ids.set(bootContainer, hex(0xb007))
  runner.supervisor.registerActiveRun(opts.runId, {
    handle: {
      targetId: `${opts.runId}:${bootContainer}`,
      runId: opts.runId,
      networkName: 'kovo-lab-patch-net',
      containerName: bootContainer,
      containerNames: [bootContainer],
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
      stop: () => runner.stopLabTarget(opts.runId),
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
    containerNames: [bootContainer],
    containerIds: [ids.get(bootContainer)!],
    volumes: [],
    forwarder: server,
    proxyContainerName: 'kovo-lab-proxy-patch',
    proxyDir,
  })

  t.after(async () => {
    try {
      await runner.stopLabTarget(opts.runId)
      if (serving) await new Promise<void>(resolve => server.close(() => resolve()))
    } finally {
      env[Symbol.dispose]()
      rmSync(workspace, { recursive: true, force: true })
    }
  })
  return { runner, runId: opts.runId, origin, liveDir, launches, launched, removed, isServing: () => serving }
}
