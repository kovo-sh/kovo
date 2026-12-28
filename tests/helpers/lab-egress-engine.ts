/**
 * Fake-engine wrapper for `kovo lab boot` tests: answers the egress gate's own engine calls (`lab-dns.mjs`: the network
 * list and the engine host's routes; `lab-build.mjs` / `lab-egress.mjs`: the sealed build network, the build gate's
 * `docker run` / `logs` / `inspect` / `rm`, the buildx builder, the lab network seal check, the runtime gate's
 * `compose logs`; `lab-base-images.mjs`: `docker pull` and `docker save -o`, which writes an OCI layout tar), and the
 * ones that place the lab's own fakes in Kovo's data volume (`lab-ext-state.mjs`), and the liveness question a failed
 * boot asks (`lab-boot-diagnostics.mjs`), and hands every other call to the wrapped fake. No Docker, no network.
 */
import { createHash } from 'node:crypto'
import { readFileSync, statSync, writeFileSync } from 'node:fs'

type Res = { code: number; stdout: string; stderr: string }
type Run = (args: string[], options?: { input?: Buffer }) => Promise<Res>
type Engine = { kovoProject: string; docker: Run; compose: Run }

const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
/** The running Kovo server's image and data volume, as `docker inspect` tells `lab-ext-state.mjs`. */
export const KOVO_IMAGE = `sha256:${'b'.repeat(64)}`
export const KOVO_DATA_VOLUME = 'kovo_kovo_data'
export const BUILD_GATE_ID = 'egressbuild0001'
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

export interface EgressFakeOptions {
  /** stdout of the build gate (`docker logs`); the listening line is always first. */
  buildLog?: string
  /** stdout of the runtime gate (`compose logs kovo-egress`). */
  runtimeLog?: string
  /** `network inspect` answer per lab network name (default: internal). */
  internal?: (network: string) => boolean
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
  /** The answer to `docker buildx inspect --bootstrap <builder>` after a failed build (default: the builder is usable). */
  builderInspect?: Res
  /** The answer to `docker image inspect` of a base image (default: the engine does not have it). */
  baseImage?: (ref: string) => Res
  /** The answer to `docker pull <ref>` (default: pulled). */
  pull?: (ref: string) => Res
  /** The buildkitd config file of each `docker buildx create`, read while the call runs (its path, text and mode). */
  buildkitdConfigs?: { path: string; text: string; mode: number }[]
}

export function withEgressFakes(engine: Engine, options: EgressFakeOptions = {}): Engine {
  const calls = options.calls ?? []
  const listening = `${JSON.stringify({ kovoEgress: 'listening', phase: 'build' })}\n`
  return {
    ...engine,
    docker: async (args, opts) => {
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
      const networks = options.networks ?? []
      if (cmd === 'network ls --quiet')
        return mine(ok(networks.map((_, i) => `net${i}\n`).join('')))
      if (args[0] === 'network' && args[1] === 'inspect' && args[3] === '{{json .}}')
        return mine(ok(networks.map(n => `${JSON.stringify(n)}\n`).join('')))
      if (args[0] === 'run' && args.includes('--rm') && args.at(-1) === '/proc/net/route')
        return mine(ok(options.engineRoutes ?? ENGINE_ROUTES))
      if (cmd === 'buildx version')
        return mine(options.buildxVersion ?? ok('github.com/docker/buildx v0.39.1\n'))
      if (args[0] === 'image' && args[1] === 'inspect' && args[3] === '{{json .}}')
        return (
          options.baseImage?.(args[4]) ?? {
            code: 1,
            stdout: '[]\n',
            stderr: `Error response from daemon: No such image: ${args[4]}\n`,
          }
        )
      if (args[0] === 'pull') return mine(options.pull?.(args[1]) ?? ok())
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
      if (cmd === `network connect bridge ${BUILD_GATE_ID}`) return mine(ok())
      if (cmd.startsWith('ps -aq --filter label=sh.kovo.lab-build=')) return mine(ok(''))
      if (args[0] === 'volume' && args[1] === 'rm' && args[3]?.startsWith('buildx_buildkit_'))
        return mine(ok())
      if (
        args[0] === 'rm' &&
        args[1] === '-f' &&
        (args[2] === BUILD_GATE_ID || args[2]?.endsWith('-kovo-egress-build'))
      )
        return mine(ok())
      if (
        args[0] === 'run' &&
        args.includes('--name') &&
        args[args.indexOf('--name') + 1].endsWith('-kovo-egress-build')
      )
        return mine(ok(`${BUILD_GATE_ID}\n`))
      if (cmd === `logs ${BUILD_GATE_ID}`) return mine(ok(listening + (options.buildLog ?? '')))
      if (cmd === `inspect --format {{.State.Running}} ${BUILD_GATE_ID}`) return mine(ok('true\n'))
      if (args[0] === 'network' && args[1] === 'inspect' && args[3] === '{{.Name}} {{.Internal}}') {
        const internal = options.internal ?? (() => true)
        return mine(
          ok(
            args
              .slice(4)
              .map(n => `${n} ${internal(n)}\n`)
              .join(''),
          ),
        )
      }
      return engine.docker(args, opts)
    },
    compose: async (args, opts) => {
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
  }
}
