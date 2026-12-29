/**
 * TCP readiness of an opaque sibling (`layer: runtime`): whether every port it serves accepts a connection on its fork
 * bridge. The dial comes from a short-lived container of the relay image on that bridge, never from inside the sibling,
 * whose image may hold no shell and no client, so one probe serves any image. It needs only the engine's CLI: the host's
 * engine for an independent boot and the guest's for a VM capture run the same argv, and the guest image learns nothing
 * new. A port bound to the sibling's loopback stays not ready: the app could not dial it either.
 */
import { z } from 'zod'
import { type ReadyOutcome, readyOrExit } from './lab-fork-ready.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The engine a sibling runs on: the host's, or a VM guest's. */
interface ReadinessEngine {
  readonly docker: DockerRunner
}

export interface OpaqueTcpWait {
  readonly containerName: string
  /** The bridge, by name, the app dials the sibling on. */
  readonly network: string
  readonly ports: readonly [number, ...number[]]
  /** The relay image as `engine` knows it (it ships `node`); never pulled. */
  readonly probeImage: string
  /** The `--label` argv that names the run and its owner on each probe container. */
  readonly labels: readonly string[]
  readonly timeoutMs: number
  readonly signal: AbortSignal
}

/** Exits 0 once every port accepted; a refusal or a silent port ends it, so no probe container outlives its attempt. */
const DIAL_ALL = `const [host, ...ports] = process.argv.slice(1)
let left = ports.length
setTimeout(() => process.exit(1), 1000)
for (const port of ports)
  require('node:net')
    .connect(Number(port), host, () => --left || process.exit(0))
    .on('error', () => process.exit(1))`

const networksSchema = z.record(z.string(), z.object({ IPAddress: z.string() }))

/** The sibling's address on `network`; a container that is still starting has none, which fails this attempt only. */
async function addressOf(
  engine: ReadinessEngine,
  { containerName, network }: OpaqueTcpWait,
  signal: AbortSignal,
): Promise<string> {
  const format = '{{json .NetworkSettings.Networks}}'
  const argv = ['inspect', '--type', 'container', '--format', format, containerName]
  assertSandboxRuleArgv(argv, 'lab')
  const networks = networksSchema.parse(JSON.parse(await engine.docker(argv, signal)))
  const address = z.ipv4().safeParse(networks[network]?.IPAddress)
  if (!address.success) throw new Error(`${containerName} has no IPv4 address on ${network}`)
  return address.data
}

/**
 * Wait until every port of `wait` accepts a connection. A sibling that stops rejects with its exit diagnostics; an
 * expired wait is the caller's to judge ({@link ReadyOutcome}).
 */
export function waitForOpaqueTcp(
  engine: ReadinessEngine,
  wait: OpaqueTcpWait,
): Promise<ReadyOutcome> {
  const { containerName, network, ports, probeImage, labels, timeoutMs, signal } = wait
  return readyOrExit(engine.docker, {
    containerName,
    probeArgv: async attempt => {
      const address = await addressOf(engine, wait, attempt)
      const argv = [
        ...['run', '--rm', '--pull=never', '--network', network, '--user', '65534:65534'],
        ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...labels],
        ...['--entrypoint', 'node', '--', probeImage],
        ...['-e', DIAL_ALL, address, ...ports.map(String)],
      ]
      assertSandboxRuleArgv(argv, 'lab')
      return argv
    },
    timeoutMs,
    attemptTimeoutMs: timeoutMs,
    signal,
  })
}
