/**
 * Where the real-VM suites find what a snapshot host needs. With `KOVO_REQUIRE_KVM_TESTS=1` the pinned QEMU/socat
 * bundle and the guest image are provisioned into `~/.cache/kovo/vm-loopback` (no container is run, nothing needs
 * root), and a host that cannot clone FAILS the suite.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import * as fs from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { probeCloningHost } from '../../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { LabRunExtServices } from '../../src/server/runtime/lab/lab-run-ext-services.ts'
import { provisionVmGuestImage } from '../../src/server/runtime/lab/vm/vm-guest-image.ts'

export const REQUIRE_KVM = process.env.KOVO_REQUIRE_KVM_TESTS === '1'
/** Laid out like `~/.kovo`. */
export const VM_CACHE = join(homedir(), '.cache', 'kovo', 'vm-loopback')

/** The relays of a run with neither a sinkhole nor external services, whose guests route to no live peer. */
export const NO_RUN_RELAYS: RunRelayLookup = {
  peerRoute: { kind: 'none' },
  sinkholeIpFor: () => undefined,
  extServices: new LabRunExtServices(),
}

/** Provision {@link VM_CACHE} (a no-op once it is intact) and answer the host it makes. */
export async function provisionedCloningHost(signal: AbortSignal) {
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
  await provisionVmGuestImage({ kovoHome: VM_CACHE, env: process.env, signal })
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
