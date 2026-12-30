/**
 * Fake-engine wrapper for `kovo lab boot` tests: answers the egress gate's own engine calls (`lab-dns.mjs`: the network
 * list and the engine host's routes; `lab-build.mjs` / `lab-egress.mjs`: the sealed build network, the build gate's
 * `compose up` / `logs` / `inspect` / `rm`, the buildx builder, the lab network seal check, the runtime gate's
 * `compose logs`; `lab-base-images.mjs`: `docker pull` and `docker save -o`, which writes an OCI layout tar), and the
 * ones that place the lab's own fakes in Kovo's data volume (`lab-ext-state.mjs`), and the liveness question a failed
 * boot asks (`lab-boot-diagnostics.mjs`), and which other labs run (`lab-shared-names.mjs`), and what runs of a lab
 * (`lab-helpers.mjs`: what the wrapped `compose ps` says runs, and Kovo's helpers), and hands every other call to the wrapped fake. No Docker, no network. Every command of either must fit on a command line of Windows.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import yaml from 'js-yaml'
import './no-outside-fetch.ts'
import { fittingEngine } from './windows-command-line.ts'

const cli = (file: string) => import(`../../packages/cli/src/${file}` as string)
const { BUILDKIT_IMAGE } = (await cli('lab-build.mjs')) as { BUILDKIT_IMAGE: string }
const { GATE_IMAGE } = (await cli('node-image.mjs')) as { GATE_IMAGE: string }

const HELPERS = ((await cli('lab-helpers.mjs')) as { helperNames: () => string[] }).helperNames()
/** How Kovo asks what runs of a lab. */
const RUNNING_FORMAT = '{{.ID}} {{.Label "com.docker.compose.service"}}'

type Res = { code: number; stdout: string; stderr: string }
type Run = (args: string[], options?: { input?: Buffer }) => Promise<Res>
type Engine = { kovoProject: string; docker: Run; compose: Run }

const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
/** A computer without an engine of Kovo's own: a stop of a lab finds no list of labs to start in its home. */
const NO_SANDBOX = {
  homedir: join(tmpdir(), 'kovo-test-without-a-home'),
  env: {},
  runner: async (command: string) => assert.fail(`Unexpected process ${command}`),
  now: () => 0,
  sleep: async () => {},
  err: () => {},
}
/** The running Kovo server's image and data volume, as `docker inspect` tells `lab-ext-state.mjs`. */
export const KOVO_IMAGE = `sha256:${'b'.repeat(64)}`
export const KOVO_DATA_VOLUME = 'kovo_kovo_data'
/** `/proc/net/route` with only a default route and the engine's own bridge. */
export const ENGINE_ROUTES =
  'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' +
  'eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n' +
  'docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n'

/** One blocked-host line as the gate prints it (`via`: the gate entrance that refused it). */
export const blockedLine = (
  phase: 'build' | 'runtime',
  host: string,
  via: 'proxy' | 'dns' | 'tls' | 'http' = 'proxy',
): string => `${JSON.stringify({ kovoEgress: 'blocked', phase, host, via })}\n`

/** The image manifest digest of a fake `docker save` of `ref`. */
export const savedDigest = (ref: string): string =>
  `sha256:${createHash('sha256').update(ref).digest('hex')}`

/** A ustar archive of regular files, as `docker save` writes (no compression). */
export function tarOf(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = []
  for (const [name, text] of Object.entries(files)) {
    const body = Buffer.from(text)
    const header = Buffer.alloc(512)
    header.write(name, 0)
    header.write('0000644\0', 100)
    header.write('0000000\0', 108)
    header.write('0000000\0', 116)
    header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124)
    header.write('00000000000\0', 136)
    header.write('        ', 148)
    header.write('0', 156)
    header.write('ustar\0', 257)
    header.write('00', 263)
    const sum = header.reduce((a, b) => a + b, 0)
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148)
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512))
  }
  blocks.push(Buffer.alloc(1024))
  return Buffer.concat(blocks)
}

/** `docker save <ref>` output: an OCI layout with one image manifest. */
const savedImage = (ref: string): Buffer =>
  tarOf({
    'oci-layout': '{"imageLayoutVersion":"1.0.0"}',
    'index.json': JSON.stringify({
      schemaVersion: 2,
      manifests: [
        {
          mediaType: 'application/vnd.oci.image.manifest.v1+json',
          digest: savedDigest(ref),
          size: 1,
        },
      ],
    }),
  })

/** A build gate's compose service: what limits the container, and its program and config. */
export interface BuildGate {
  container_name: string
  entrypoint: string[]
  environment: { KOVO_EGRESS_GATE: string }
  [limit: string]: unknown
}

/** Whether a recorded call starts a build gate. */
export const startsBuildGate = (args: string[]): boolean =>
  args.includes('up') && args[1]?.startsWith('kovo-gate-')

/** The config a build gate starts with (Compose reads `$$` as a dollar sign). */
export const buildGateConfig = (gate: BuildGate | undefined): any =>
  JSON.parse(
    (gate?.environment.KOVO_EGRESS_GATE ?? assert.fail('no build gate')).replaceAll('$$', '$'),
  )

/** The one service of a build gate's compose file, on networks that are there already. */
function composedGate(file: any): BuildGate {
  const services = Object.values(file.services) as (BuildGate & { networks: object })[]
  assert.equal(services.length, 1)
  const networks = Object.entries(services[0].networks).map(([key, endpoint]) => {
    assert.equal(file.networks[key].external, true, `Compose would make the network ${key}`)
    return [file.networks[key].name, endpoint]
  })
  return { ...services[0], networks: Object.fromEntries(networks) }
}

export interface EgressFakeOptions {
  /** stdout of the build gate (`docker logs`); the listening line is always first. */
  buildLog?: string
  /** stdout of the runtime gate (`compose logs kovo-egress`). */
  runtimeLog?: string
  /** `network inspect` answer per lab network name (default: internal). */
  internal?: (network: string) => boolean
  /** The answer to the `compose up` that starts the gate alone (default: started). */
  gateUp?: (override: string) => Res
  /** Addresses of the machine that answer from a container on a lab network (default: none). */
  hostAnswers?: (network: string) => string[]
  /** The container of each build gate, as Compose reads it on stdin, its networks by their names on the engine. */
  buildGates?: BuildGate[]
  /** Every docker / compose call the wrapper answered itself. */
  calls?: string[][]
  /** `docker network inspect --format {{json .}}` rows (default: none, so every subnet is free). */
  networks?: object[]
  /** The engine host's `/proc/net/route` (default {@link ENGINE_ROUTES}). */
  engineRoutes?: string
  /** The answer to `docker buildx create` (default: created). */
  buildx?: Res
  /** The answer to `docker buildx version` (default: installed). */
  buildxVersion?: Res
  /** The answer to `docker compose version --short` (default: a new one). */
  composeVersion?: Res
  /** The answer to `docker buildx inspect --bootstrap <builder>` after a failed build (default: the builder is usable). */
  builderInspect?: Res
  /** The answer to `docker image inspect` of a base image (default: the engine has only what was pulled). */
  baseImage?: (ref: string) => Res
  /** The images of Kovo's own helper containers that the engine does not have until they are pulled (default: it has both). */
  missingHelpers?: string[]
  /** The answer to `docker pull <ref>` (default: pulled). */
  pull?: (ref: string) => Res
  /** The answer to the listing of every running compose container's id (default: none runs). */
  labContainers?: () => Res
  /** The lab's own services that run (default: those that `compose ps` of the engine lists as running). */
  labRuns?: string[]
  /** The buildkitd config file of each `docker buildx create`, read while the call runs (its path, text and mode). */
  buildkitdConfigs?: { path: string; text: string; mode: number }[]
}

/** A server whose only answer is that it has no projects, which a lab asks before it starts. Any other call fails the test. */
export const noProjects = async (name: string): Promise<{ projects: never[] }> => {
  assert.equal(name, 'workspaceData', 'the only server call of a lab that is not registered')
  return { projects: [] }
}

const HOST_CHECK_ID = 'hostcheck0001'
/** How a build gate's container name ends. */
const GATE_NAME = '-kovo-egress-build'

/**
 * The engine's side of `lab-host-wall.mjs`: no network of an older Kovo to move, what `network inspect` says about the lab's
 * networks, the listener on the machine's addresses and the container that tries them. Null for any other call.
 */
function hostWallAnswer(args: string[], options: EgressFakeOptions): Res | null {
  const [verb, sub] = args
  if (verb === 'network' && sub === 'ls' && args.at(-1) === '{{.Name}}') return ok()
  if (verb === 'network' && sub === 'inspect' && args[3]?.startsWith('{"name":')) {
    const internal = options.internal ?? (() => true)
    const inhibited = { 'com.docker.network.bridge.inhibit_ipv4': 'true' }
    const row = (name: string) => ({
      name,
      internal: internal(name),
      ipv6: false,
      options: inhibited,
    })
    return ok(
      args
        .slice(4)
        .map(name => `${JSON.stringify(row(name))}\n`)
        .join(''),
    )
  }
  if (verb === 'rm' && (args[2] === HOST_CHECK_ID || args[2]?.endsWith('-kovo-host-check')))
    return ok()
  if (verb === 'logs' && sub === HOST_CHECK_ID)
    return ok('{"port":40404,"addresses":["192.0.2.10","fe80::1"]}\n')
  if (verb === 'inspect' && args[4]?.startsWith('{{.HostConfig.NetworkMode}}'))
    return ok(
      args
        .slice(5)
        .map(() => 'lab_default 1\n')
        .join(''),
    )
  if (verb !== 'run') return null
  if (args.some(arg => arg.endsWith('-kovo-host-check'))) return ok(`${HOST_CHECK_ID}\n`)
  const asked = args.at(-1) ?? ''
  // Kovo's look at a copy of the app, and its try of the volume of the app's folder: all is as it should be.
  if (asked.startsWith('["/kovo/app"')) {
    const files: [string, string | null][] = JSON.parse(asked).slice(1)
    return ok(JSON.stringify(files.map(([path]) => ({ path, is: 'same', stamp: [] }))))
  }
  if (asked.startsWith('{"file":')) return ok()
  if (!asked.startsWith('{"gate":')) return null
  return ok(`${JSON.stringify({ gate: true, open: options.hostAnswers?.(args[3]) ?? [] })}\n`)
}

export function withEgressFakes<More extends object>(
  engine: Engine & More,
  options: EgressFakeOptions = {},
): Engine & More {
  const calls = options.calls ?? []
  const pulled = new Set<string>()
  let appVolume = '{}'
  const listening = `${JSON.stringify({ kovoEgress: 'listening', phase: 'build' })}\n`
  return fittingEngine({
    sandbox: NO_SANDBOX,
    ...engine,
    docker: async (args: string[], opts?: { input?: Buffer }) => {
      const cmd = args.join(' ')
      const mine = (res: Res) => {
        calls.push(args)
        return res
      }
      if (args[0] === 'inspect' && args[2]?.includes('.Mounts'))
        return mine(
          ok(
            JSON.stringify({
              image: KOVO_IMAGE,
              mounts: [{ Type: 'volume', Name: KOVO_DATA_VOLUME, Destination: '/data' }],
            }),
          ),
        )
      if (args[0] === 'exec' && args.at(-1)?.startsWith('/data/lab-ext/')) return mine(ok())
      // A failed boot asks whether the engine still answers (`engineAnswers`): this one is alive (not recorded: no boot step).
      if (args[0] === 'version') return ok('29.1.3\n')
      // A start asks for the engine's clock, to show no older log lines: this engine does not say (`lab-start-logs.mjs`).
      if (cmd === 'info --format {{.SystemTime}}') return ok()
      const networks = options.networks ?? []
      if (cmd === 'network ls --quiet')
        return mine(ok(networks.map((_, i) => `net${i}\n`).join('')))
      if (args[0] === 'network' && args[1] === 'inspect' && args[3] === '{{json .}}')
        return mine(ok(networks.map(n => `${JSON.stringify(n)}\n`).join('')))
      if (args[0] === 'run' && args.includes('--rm') && args.at(-1) === '/proc/net/route')
        return mine(ok(options.engineRoutes ?? ENGINE_ROUTES))
      if (cmd === 'buildx version')
        return mine(options.buildxVersion ?? ok('github.com/docker/buildx v0.39.1\n'))
      if (args[0] === 'image' && args[1] === 'inspect' && args[3] === '{{json .}}') {
        const helper = args[4] === GATE_IMAGE || args[4] === BUILDKIT_IMAGE
        if (helper && !options.missingHelpers?.includes(args[4]))
          return ok(`${JSON.stringify({ Id: savedDigest(args[4]) })}\n`)
        return (
          options.baseImage?.(args[4]) ??
          (pulled.has(args[4])
            ? ok(`${JSON.stringify({ Id: savedDigest(args[4]) })}\n`)
            : {
                code: 1,
                stdout: '[]\n',
                stderr: `Error response from daemon: No such image: ${args[4]}\n`,
              })
        )
      }
      if (args[0] === 'pull') {
        const res = options.pull?.(args[1]) ?? ok()
        if (res.code === 0) pulled.add(args.at(-1) ?? '')
        return mine(res)
      }
      if (args[0] === 'save' && args[1] === '-o') {
        writeFileSync(args[2], savedImage(args[3]))
        return mine(ok())
      }
      if (args[0] === 'buildx' && args[1] === 'create') {
        const path = args[args.indexOf('--buildkitd-config') + 1]
        options.buildkitdConfigs?.push({
          path,
          text: readFileSync(path, 'utf8'),
          mode: statSync(path).mode & 0o777,
        })
        return mine(options.buildx ?? ok())
      }
      if (args[0] === 'buildx' && args[1] === 'rm') return mine(ok())
      if (args[0] === 'buildx' && args[1] === 'inspect') return mine(options.builderInspect ?? ok())
      if (
        args[0] === 'network' &&
        ['create', 'rm'].includes(args[1]) &&
        args.at(-1)?.endsWith('_kovo-build')
      )
        return mine(ok())
      if (cmd.startsWith('network connect bridge ') && args[3].endsWith(GATE_NAME))
        return mine(ok())
      if (cmd.startsWith('ps -aq --filter label=sh.kovo.lab-build=')) return mine(ok(''))
      if (args[0] === 'volume' && args[1] === 'rm' && args[3]?.startsWith('buildx_buildkit_'))
        return mine(ok())
      if (args[0] === 'rm' && args[1] === '-f' && args[2]?.endsWith(GATE_NAME)) return mine(ok())
      if (args[0] === 'logs' && args[1].endsWith(GATE_NAME))
        return mine(ok(listening + (options.buildLog ?? '')))
      if (cmd.startsWith('inspect --format {{.State.Running}} ') && cmd.endsWith(GATE_NAME))
        return mine(ok('true\n'))
      if (cmd === 'ps -q --no-trunc --filter label=com.docker.compose.project')
        return options.labContainers?.() ?? ok()
      if (args[0] === 'volume' && args.at(-1)?.endsWith('_kovo-app-folder')) {
        const given = args.flatMap((arg, i) => (args[i - 1] === '--opt' ? [arg.split('=')] : []))
        if (args[1] === 'create') appVolume = JSON.stringify(Object.fromEntries(given))
        return mine(ok(args[1] === 'inspect' ? `${appVolume}\n` : ''))
      }
      if (args[0] === 'ps' && args[1] === '--filter' && args.at(-1) === RUNNING_FORMAT) {
        const project = args[2].split('=').at(-1) ?? ''
        let running = options.labRuns
        if (running === undefined) {
          const listed = await engine.compose(['-p', project, 'ps', '--all', '--format', 'json'])
          if (listed.code !== 0) return listed
          const rows = listed.stdout
            .split('\n')
            .filter(Boolean)
            .map(line => JSON.parse(line))
          running = rows.filter(row => row.State === 'running').map(row => row.Service)
        }
        const all = new Set([...running, ...(running.length === 0 ? [] : HELPERS)])
        return ok([...all].map(name => `${name}0 ${name}\n`).join(''))
      }
      const check = hostWallAnswer(args, options)
      if (check !== null) return mine(check)
      return engine.docker(args, opts)
    },
    compose: async (args: string[], opts?: { input?: Buffer }) => {
      // The lab file as a note, which Compose only parses (`lab-file-reads.mjs`).
      const given = opts?.input?.toString() ?? ''
      if (args.includes('config') && given.startsWith('services: { kovo:'))
        return ok(JSON.stringify(yaml.load(given)))
      if (args.slice(-2).join(' ') === 'version --short')
        return options.composeVersion ?? ok('5.8.1\n')
      if (startsBuildGate(args)) {
        options.buildGates?.push(composedGate(JSON.parse(opts?.input?.toString() ?? '{}')))
        calls.push(args)
        return ok()
      }
      // The gate alone, before anything of the lab file: no service a wrapped fake knows starts.
      if (args.includes('up') && args.at(-1) === 'kovo-egress') {
        calls.push(args)
        return options.gateUp?.(opts?.input?.toString() ?? '') ?? ok()
      }
      if (args.at(-1) === 'kovo-egress' && args.includes('logs')) {
        calls.push(args)
        // Like real compose: the gate service exists only in the `compose up` override, so its logs read only with that
        // override on stdin.
        const withOverride =
          args.includes('-') && (opts?.input?.toString() ?? '').includes('"kovo-egress"')
        if (!withOverride) return { code: 1, stdout: '', stderr: 'no such service: kovo-egress\n' }
        return ok(options.runtimeLog ?? '')
      }
      return engine.compose(args, opts)
    },
  })
}
