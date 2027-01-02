import type { LabForkId } from '../../../shared/brands.ts'
import { z } from 'zod'
import { independentBootOf } from '../../core/ports/fork-entropy.ts'
import type { ForkColdRestartOutcome, ForkColdRestartPort } from '../../core/ports/fork-entropy.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import { waitForForkHealthOrExit } from './lab-attach-fork-launch.ts'
import { endpointOn } from './lab-fork-cloned-server.ts'
import type { ForkIsolation } from './lab-fork-cloned-server.ts'
import { errDetail } from './lab-fork-lifetime.ts'
import type { LabForkCoordinatorDeps } from './lab-fork-coordinator.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import type { ForkLifetime } from './lab-fork-pool-types.ts'
import type { LaunchedCopy } from './lab-launched-copy.ts'
import { NOTHING_WATCHED } from './lab-runner-sensors.ts'
import type { LabForkSensorWatch } from './lab-runner-sensors.ts'
import { removeLabForkTarget, writeLabForkTarget } from './lab-proxy-relay.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

type WatchForkSensors = LabForkCoordinatorDeps['watchForkSensors']

/** The one sensor watch of a copy. A restart gives the app a new process, which {@link renew} has watched instead. */
export class CopyWatch {
  readonly #open: WatchForkSensors
  readonly #copy: LaunchedCopy
  #now: LabForkSensorWatch

  private constructor(open: WatchForkSensors, copy: LaunchedCopy, now: LabForkSensorWatch) {
    this.#open = open
    this.#copy = copy
    this.#now = now
  }

  static async start(
    open: WatchForkSensors,
    copy: LaunchedCopy,
    signal: AbortSignal,
  ): Promise<CopyWatch> {
    return new CopyWatch(open, copy, await open(copy, signal))
  }

  get kind(): LabForkSensorWatch['kind'] {
    return this.#now.kind
  }

  release(): Promise<void> {
    return this.#now.release()
  }

  /** End the old watch and start a new one. Until that one says otherwise, nothing is watched. */
  async renew(signal: AbortSignal): Promise<void> {
    const old = this.#now
    this.#now = NOTHING_WATCHED
    await old.release()
    signal.throwIfAborted()
    this.#now = await this.#open(this.#copy, signal)
  }
}

interface RestartSite {
  readonly docker: DockerRunner
  readonly containerId: string
  readonly forkId: LabForkId
  readonly isolation: Pick<ForkIsolation, 'network' | 'appBridges'>
  /** Every frozen sibling of the stack, and whose network its clone runs in. */
  readonly siblings: readonly (Pick<OpaqueSiblingS0, 'netnsOwner'> & {
    readonly live: Pick<OpaqueSiblingS0['live'], 'name'>
  })[]
  readonly proxyDir: string
  readonly port: number
  readonly health: Omit<Parameters<typeof waitForForkHealthOrExit>[1], 'containerName'>
}

const BOOT_FORMAT =
  '[{{json .ID}},{{json .State.StartedAt}},{{json .State.Pid}},{{json .State.Running}},{{json .NetworkSettings.Networks}}]'

const runningBoot = z.tuple([
  z.string(),
  z.iso.datetime({ offset: true }),
  z.int().positive(),
  z.literal(true),
  z.record(z.string(), z.unknown()),
])

async function readForkBoot(docker: DockerRunner, containerId: string, signal: AbortSignal) {
  const argv = ['inspect', '--type', 'container', '--format', BOOT_FORMAT, containerId]
  assertSandboxRuleArgv(argv, 'lab')
  const [id, startedAt, pid, , networks] = runningBoot.parse(JSON.parse(await docker(argv, signal)))
  if (id !== containerId) throw new Error('engine answered for a different fork app container')
  const { bootId } = independentBootOf(
    { engine: { kind: 'host' }, containerId, startedAt },
    'restartable_container',
  )
  return { boot: Object.freeze({ bootId, containerId, pid, startedAt }), networks }
}

/** Preserve Docker's sub-millisecond precision when comparing two start times. */
function startTimeNs(startedAt: string): bigint {
  // @syntactic-regex: wire-grammar RFC 3339 §5.6 — fractional seconds in the validated engine timestamp
  const fraction = startedAt.match(/\.(\d+)/u)?.[1] ?? ''
  if (fraction.length > 9) throw new Error('engine start time exceeds nanosecond precision')
  const seconds = Math.floor(Date.parse(startedAt) / 1_000)
  return BigInt(seconds) * 1_000_000_000n + BigInt(fraction.padEnd(9, '0'))
}

function bridgeAddress(site: RestartSite, networks: Record<string, unknown>): string {
  const { containerId, isolation } = site
  const addressOn = (bridge: string): string => {
    const { IPAddress } = endpointOn(networks, bridge, containerId)
    if (typeof IPAddress !== 'string' || !isRfc1918Ipv4(IPAddress))
      throw new Error(`fork app has no private IPv4 on ${bridge}`)
    return IPAddress
  }
  const ingress = addressOn(isolation.network)
  for (const { bridge } of isolation.appBridges) addressOn(bridge)
  if (Object.keys(networks).length !== 1 + isolation.appBridges.length)
    throw new Error('fork app has a network outside its isolation')
  return ingress
}

/** Restart the existing fork app by engine ID. No name, DB or sibling is used for a lifecycle command. */
async function coldRestartAppContainer(
  site: RestartSite,
  watch: CopyWatch,
  signal: AbortSignal,
): Promise<ForkColdRestartOutcome> {
  const { docker, containerId, forkId, proxyDir, port } = site
  const requestedAtMs = performance.now()
  let stage: Extract<ForkColdRestartOutcome, { kind: 'failed' }>['stage'] = 'before'
  let withdrewIngress = false
  try {
    signal.throwIfAborted()
    if (!isFullContainerId(containerId)) throw new Error('fork app has no full container ID')
    const before = await readForkBoot(docker, containerId, signal)
    bridgeAddress(site, before.networks)
    signal.throwIfAborted()
    stage = 'ingress'
    removeLabForkTarget(proxyDir, forkId)
    withdrewIngress = true

    stage = 'stop'
    // A zero-second engine grace forces a cold stop without waiting on app-controlled shutdown handlers.
    const stop = ['stop', '--time', '0', containerId]
    assertSandboxRuleArgv(stop, 'lab')
    await docker(stop, signal)
    signal.throwIfAborted()

    stage = 'start'
    const start = ['start', containerId]
    assertSandboxRuleArgv(start, 'lab')
    await docker(start, signal)
    stage = 'boot'
    const after = await readForkBoot(docker, containerId, signal)
    stage = 'network'
    const address = bridgeAddress(site, after.networks)
    stage = 'boot'
    if (
      before.boot.pid === after.boot.pid ||
      startTimeNs(after.boot.startedAt) <= startTimeNs(before.boot.startedAt)
    )
      throw new Error('engine did not attest a strictly new fork app boot')

    stage = 'ingress'
    signal.throwIfAborted()
    writeLabForkTarget(proxyDir, forkId, address, port)
    stage = 'sensors'
    await watch.renew(signal)
    stage = 'health'
    await waitForForkHealthOrExit(docker, { ...site.health, containerName: containerId }, signal)

    stage = 'boot'
    const settled = await readForkBoot(docker, containerId, signal)
    if (settled.boot.bootId !== after.boot.bootId || settled.boot.pid !== after.boot.pid)
      throw new Error('fork app boot changed during restart readiness')
    stage = 'network'
    if (bridgeAddress(site, settled.networks) !== address)
      throw new Error('fork app ingress address changed during restart readiness')
    signal.throwIfAborted()
    return Object.freeze({
      kind: 'restarted',
      before: before.boot,
      after: settled.boot,
      requestedAtMs,
      attestedAtMs: performance.now(),
    })
  } catch (error) {
    let detail = errDetail(error)
    if (withdrewIngress) {
      try {
        removeLabForkTarget(proxyDir, forkId)
      } catch (cleanupError) {
        detail += `; withdrawing fork ingress failed: ${errDetail(cleanupError)}`
      }
    }
    return Object.freeze(
      signal.aborted ? { kind: 'aborted', detail } : { kind: 'failed', stage, detail },
    )
  }
}

/**
 * Bind the app ID and the sensor watch to one launch and drain any restart before its containers are removed. An app
 * whose network other containers joined is never restarted: it would come back in a new network without them, and
 * restarting them too would lose what they hold in memory, which a proof would then blame on the app.
 */
export function bindForkColdRestart(
  site: RestartSite,
  lifetime: ForkLifetime,
  watch: CopyWatch,
): ForkColdRestartPort {
  let active: Promise<ForkColdRestartOutcome> | null = null
  lifetime.onBeforeTeardown(async () => {
    await active
    await watch.release()
  })
  const joined = site.siblings.filter(({ netnsOwner }) => netnsOwner.kind === 'primary')
  const containers = Object.freeze(joined.map(({ live }) => live.name))
  return async signal => {
    if (containers.length > 0)
      return Object.freeze({ kind: 'unsupported', reason: 'shared_network', containers })
    if (active !== null)
      return Object.freeze({
        kind: 'failed',
        stage: 'busy',
        detail: 'fork app restart already in progress',
      })
    const bound = AbortSignal.any([signal, lifetime.signal])
    active = coldRestartAppContainer(site, watch, bound)
    try {
      return await active
    } finally {
      active = null
    }
  }
}
