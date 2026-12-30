/**
 * Readiness of an opaque sibling's clone (`layer: runtime`): its image's own health check, or whether every port it
 * serves accepts a connection on each of its fork bridges, one after the other: what dials it live is on any one of its
 * networks. The dial comes from a short-lived container of the relay image on that bridge alone, never from inside the sibling, whose image may hold no shell and no client, so one probe serves any
 * image. It needs only the engine's CLI: the host's engine for an independent boot and the guest's for a VM capture
 * run the same argv, and the guest image learns nothing new. A port bound to the sibling's loopback stays not ready:
 * the app could not dial it either.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { type ReadyOutcome, readyOrExit } from './lab-fork-ready.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The engine a sibling runs on: the host's, or a VM guest's. */
interface ReadinessEngine {
  readonly docker: DockerRunner
}

export interface OpaqueTcpWait {
  readonly containerName: string
  /** The container holding the network namespace the sibling runs in, so its address: itself, or the clone it joined. */
  readonly netnsContainer: string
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

/**
 * Exits 0 once every port accepted; a refusal or a silent port ends it, so no probe container outlives its attempt. Each
 * connection is drained and closed, never reset: a sibling that greets its clients may not survive a reset one.
 */
const DIAL_ALL = `const [host, ...ports] = process.argv.slice(1)
let left = ports.length
setTimeout(() => process.exit(left === 0 ? 0 : 1), 1000).unref()
for (const port of ports) {
  let accepted = false
  const socket = require('node:net').connect(Number(port), host, () => {
    accepted = true
    left--
    socket.resume().end()
  })
  socket.on('error', () => accepted || process.exit(1))
}`

const networksSchema = z.record(z.string(), z.object({ IPAddress: z.string() }))

/** The sibling's address on `network`; a container that is still starting has none, which fails this attempt only. */
async function addressOf(
  engine: ReadinessEngine,
  { netnsContainer, network }: OpaqueTcpWait,
  signal: AbortSignal,
): Promise<string> {
  const format = '{{json .NetworkSettings.Networks}}'
  const argv = ['inspect', '--type', 'container', '--format', format, netnsContainer]
  assertSandboxRuleArgv(argv, 'lab')
  const networks = networksSchema.parse(JSON.parse(await engine.docker(argv, signal)))
  const address = z.ipv4().safeParse(networks[network]?.IPAddress)
  if (!address.success) throw new Error(`${netnsContainer} has no IPv4 address on ${network}`)
  return address.data
}

/** How to tell that a clone serves, from what the engine and the kernel attested about the live sibling. */
export type OpaqueReadiness =
  /** The image the clone runs carries its own health check. */
  | { readonly kind: 'healthcheck' }
  /** Ports the sibling both declares and was listening on when it was frozen. */
  | { readonly kind: 'tcp_ports'; readonly ports: readonly [number, ...number[]] }
  /** Nothing to dial: it is ready once its process stays running ({@link waitForStayingUp}). */
  | { readonly kind: 'process_up' }

type OpaqueWait = Omit<OpaqueTcpWait, 'ports' | 'network'> & {
  /** Every bridge its namespace is on; on none, no port of it can be dialed. */
  readonly networks: readonly string[]
}

/** Wait until the engine's own field `format` of the container reads `want`. */
function waitForState(
  { docker }: ReadinessEngine,
  { containerName, timeoutMs, signal }: OpaqueWait,
  format: string,
  want: string,
): Promise<ReadyOutcome> {
  const argv = ['inspect', '--type', 'container', '--format', format, containerName]
  assertSandboxRuleArgv(argv, 'lab')
  const probed: DockerRunner = async (run, on, role) => {
    const out = await docker(run, on, role)
    if (run.includes(format) && out.trim() !== want)
      throw new Error(`${containerName} is ${out.trim()}`)
    return out
  }
  return readyOrExit(probed, {
    ...{ containerName, timeoutMs, attemptTimeoutMs: timeoutMs, signal },
    probeArgv: async () => argv,
  })
}

/** How long a clone that nothing can dial must keep running: a process that fails as it starts is `running` first. */
const PROCESS_UP_SETTLE_MS = 1_000

/**
 * Wait until the container runs, and still does {@link PROCESS_UP_SETTLE_MS} later. A clone has no restart policy, so
 * one that exited in between is still exited at the second read, which rejects with its exit diagnostics.
 */
async function waitForStayingUp(engine: ReadinessEngine, wait: OpaqueWait): Promise<ReadyOutcome> {
  const up = await waitForState(engine, wait, '{{.State.Status}}', 'running')
  if (up.kind !== 'ready') return up
  await delay(PROCESS_UP_SETTLE_MS, undefined, { signal: wait.signal })
  return waitForState(engine, wait, '{{.State.Status}}', 'running')
}

/** Wait until a clone serves as `readiness` says; one that never does, or stops, rejects. */
export async function requireOpaqueReady(
  engine: ReadinessEngine,
  readiness: OpaqueReadiness,
  wait: OpaqueWait,
): Promise<void> {
  let outcome: ReadyOutcome
  switch (readiness.kind) {
    case 'healthcheck':
      outcome = await waitForState(engine, wait, '{{.State.Health.Status}}', 'healthy')
      break
    case 'tcp_ports': {
      const { ports } = readiness
      const [first, ...others] = wait.networks
      // Running is all there is to see of one on no network.
      outcome =
        first === undefined
          ? await waitForStayingUp(engine, wait)
          : await waitForOpaqueTcp(engine, { ...wait, network: first, ports })
      for (const network of others)
        if (outcome.kind === 'ready')
          outcome = await waitForOpaqueTcp(engine, { ...wait, network, ports })
      break
    }
    case 'process_up':
      outcome = await waitForStayingUp(engine, wait)
      break
    default:
      return assertNever(readiness)
  }
  if (outcome.kind === 'ready') return
  const { containerName, timeoutMs } = wait
  const cause = outcome.lastError
  throw new Error(`lab fork: ${containerName} not ready after ${timeoutMs}ms`, { cause })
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
        ...UNLOGGED,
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
