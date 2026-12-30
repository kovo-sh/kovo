/**
 * Where the real-VM suites find what a snapshot host needs. With `KOVO_REQUIRE_KVM_TESTS=1` the pinned QEMU/socat
 * bundle and the guest image are provisioned into {@link VM_CACHE} (no container is run, nothing needs
 * root), and a host that cannot clone FAILS the suite. The host's own `~/.kovo` is never written: the tree under test
 * may not have landed, and its pins or recipe would replace what live runs on this host read.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import * as fs from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { ForkBridgePeer } from '../../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import type { LiveNetworkId } from '../../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { TestContext } from 'node:test'
import { vmArch } from '../../packages/cli/src/runtime/vm-artifacts.mjs'
import { withFileLock } from '../../scripts/lib/file-lock.mts'
import { probeCloningHost } from '../../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { SnapshotCandidate } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { peerRoutesForStack } from '../../src/server/runtime/lab/lab-podman-peer-route.ts'
import type { GuestPeerRoute } from '../../src/server/runtime/lab/lab-podman-peer-route.ts'
import type { VmArch } from '../../src/server/runtime/lab/sandbox-rule-vm.ts'
import { LabRunExtServices } from '../../src/server/runtime/lab/lab-run-ext-services.ts'
import { provisionVmGuestImage } from '../../src/server/runtime/lab/vm/vm-guest-image.ts'

export const REQUIRE_KVM = process.env.KOVO_REQUIRE_KVM_TESTS === '1'
/**
 * Where a suite that lets the code under test find its own `~/.kovo` runs (`HOME`). A directory of its own, not links
 * into one: the bundle's launcher names absolute paths.
 */
export const VM_HOME = join(homedir(), '.cache', 'kovo', 'vm-loopback')
/** The `~/.kovo` of {@link VM_HOME}. */
export const VM_CACHE = join(VM_HOME, '.kovo')

/**
 * The relays of a run with neither a sinkhole nor external services, whose guests route to no live peer. A scripted peer
 * answers on nothing it does not declare; `hostForkSnapshots` reads a real one.
 */
export const NO_RUN_RELAYS: RunRelayLookup = {
  peerRoutes: new Map(),
  peerOpenPorts: async () => ({ kind: 'read', tcp: [], udp: [] }),
  sinkholeIpFor: () => undefined,
  extServices: new LabRunExtServices(),
}

/** The one live network of the app of `candidate`, by its engine id. */
export const appNetworkOf = ({ s0: { appNetworks } }: SnapshotCandidate): LiveNetworkId => {
  const [network, ...others] = appNetworks
  assert.ok(network !== undefined && others.length === 0, 'the app is on one network')
  return network
}

/** `peer` on that network, under every name it answers. */
export const peerOn = (
  candidate: SnapshotCandidate,
  peer: Omit<ForkBridgePeer, 'endpoints'>,
): ForkBridgePeer => ({
  ...peer,
  endpoints: [{ network: appNetworkOf(candidate), aliases: peer.aliases }],
})

/** `route` for the peers on the network of `candidate`. */
export const routedBy = (
  candidate: SnapshotCandidate,
  route: GuestPeerRoute,
): Pick<RunRelayLookup, 'peerRoutes'> => ({
  peerRoutes: new Map([[appNetworkOf(candidate), route]]),
})

/** The route production finds to the peers on the network of `candidate`. */
export async function peerRouteOf(
  candidate: SnapshotCandidate,
  interfaces?: Parameters<typeof peerRoutesForStack>[1],
): Promise<GuestPeerRoute> {
  const { io, env, signal } = candidate
  const networkName = appNetworkOf(candidate)
  const stack = { networkNames: [networkName], exec: io.live.exec, env, signal }
  const routes = await peerRoutesForStack(stack, interfaces)
  assert.deepEqual([...routes.keys()], [networkName])
  return routes.get(networkName) ?? assert.fail('no route')
}

/** Suites run side by side on one host: one provisions, the others wait and find it intact. A dead holder's lock is reclaimed. */
const PROVISION_LOCK = {
  staleMs: Infinity,
  timeoutMs: Infinity,
  retryMs: 200,
  label: 'vm-loopback',
  busyCode: 'VM_LOOPBACK_BUSY',
}

/** The CPU of this host's guests. */
const HOST_ARCH: VmArch = vmArch(process.arch) ?? 'x86_64'

/** `arch`'s guest image in {@link VM_CACHE}, built by the real engine from its recipe unless an intact one is there. */
export function provisionedGuestImage(signal: AbortSignal, arch: VmArch) {
  const build = () => provisionVmGuestImage({ kovoHome: VM_CACHE, env: process.env, signal, arch })
  return withFileLock(join(VM_CACHE, 'provision'), build, PROVISION_LOCK)
}

/** Provision {@link VM_CACHE} (a no-op once it is intact) and answer the host it makes. */
export function provisionedCloningHost(signal: AbortSignal) {
  return withFileLock(join(VM_CACHE, 'provision'), () => provision(signal), PROVISION_LOCK)
}

async function provision(signal: AbortSignal) {
  const artifacts = new URL('../../packages/cli/src/runtime/vm-artifacts.mjs', import.meta.url).href
  const { ensureSnapshotHost } = (await import(artifacts)) as {
    ensureSnapshotHost(
      ctx: { fs: typeof fs; fetch: typeof fetch; log: () => void },
      opts: { kovoHome: string; onProgress: () => void },
    ): Promise<{ kind: 'ready' } | { kind: 'failed'; reason: string }>
  }
  const bundle = await ensureSnapshotHost(
    { fs, fetch, log: () => {} },
    { kovoHome: VM_CACHE, onProgress: () => {} },
  )
  assert.ok(bundle.kind === 'ready', JSON.stringify(bundle))
  await provisionVmGuestImage({ kovoHome: VM_CACHE, env: process.env, signal, arch: HOST_ARCH })
  const host = await probeCloningHost(VM_CACHE)
  return host.kind === 'cloning_host' ? host : assert.fail(host.detail)
}

/** Every message on a diagnostics channel while the test runs. */
export function published(t: TestContext, name: string): Record<string, unknown>[] {
  const seen: Record<string, unknown>[] = []
  const on = (message: unknown): void => void seen.push(message as Record<string, unknown>)
  subscribe(name, on)
  t.after(() => void unsubscribe(name, on))
  return seen
}
