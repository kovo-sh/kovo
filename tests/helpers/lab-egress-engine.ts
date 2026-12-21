/**
 * Fake-engine wrapper for `kovo lab boot` tests: answers the egress gate's own engine calls (`lab-egress.mjs`: the build
 * gate's `docker run` / `logs` / `inspect` / `rm`, the lab network seal check, the runtime gate's `compose logs`) and
 * hands every other call to the wrapped fake. No Docker, no network.
 */
type Res = { code: number; stdout: string; stderr: string }
type Run = (args: string[], options?: { input?: Buffer }) => Promise<Res>
type Engine = { kovoProject: string; docker: Run; compose: Run }

const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
export const BUILD_GATE_ID = 'egressbuild0001'
export const BUILD_GATE_IP = '172.17.0.9'

/** One blocked-host line as the gate prints it. */
export const blockedLine = (phase: 'build' | 'runtime', host: string): string =>
  `${JSON.stringify({ kovoEgress: 'blocked', phase, host })}\n`

export interface EgressFakeOptions {
  /** stdout of the build gate (`docker logs`); the listening line is always first. */
  buildLog?: string
  /** stdout of the runtime gate (`compose logs kovo-egress`). */
  runtimeLog?: string
  /** `network inspect` answer per lab network name (default: internal). */
  internal?: (network: string) => boolean
  /** Every docker / compose call the wrapper answered itself. */
  calls?: string[][]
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
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${BUILD_GATE_ID}`)
        return mine(ok(JSON.stringify({ bridge: { IPAddress: BUILD_GATE_IP } })))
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
