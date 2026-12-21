/**
 * Fake-engine wrapper for `kovo lab boot` tests: answers the egress gate's own engine calls (`lab-dns.mjs`: the network
 * list and the engine host's routes; `lab-build.mjs` / `lab-egress.mjs`: the sealed build network, the build gate's
 * `docker run` / `logs` / `inspect` / `rm`, the buildx builder, the lab network seal check, the runtime gate's
 * `compose logs`) and hands every other call to the wrapped fake. No Docker, no network.
 */
import { readFileSync, statSync } from 'node:fs'

type Res = { code: number; stdout: string; stderr: string }
type Run = (args: string[], options?: { input?: Buffer }) => Promise<Res>
type Engine = { kovoProject: string; docker: Run; compose: Run }

const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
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
      const networks = options.networks ?? []
      if (cmd === 'network ls --quiet')
        return mine(ok(networks.map((_, i) => `net${i}\n`).join('')))
      if (args[0] === 'network' && args[1] === 'inspect' && args[3] === '{{json .}}')
        return mine(ok(networks.map(n => `${JSON.stringify(n)}\n`).join('')))
      if (args[0] === 'run' && args.includes('--rm') && args.at(-1) === '/proc/net/route')
        return mine(ok(options.engineRoutes ?? ENGINE_ROUTES))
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
