/**
 * A host that cannot run KVM snapshots resolves `cold_docker_only` with its one reason, and probing never runs anything:
 * every artifact here is an executable that would leave a marker.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { probeHostVmCapability } from '../src/server/runtime/lab/vm/vm-capability.ts'
import type { HostVmProbeInput } from '../src/server/runtime/lab/vm/vm-capability.ts'

const IMAGE = 'guest image bytes'

function host(t: TestContext): { input: HostVmProbeInput; marker: string } {
  const dir = mkdtempSync(join(tmpdir(), 'vmcap-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'root')
  const marker = join(dir, 'spawned')
  for (const sub of ['lib', 'usr/bin', 'usr/share/qemu'])
    mkdirSync(join(root, sub), { recursive: true })
  for (const file of [
    'lib/ld-musl-x86_64.so.1',
    'usr/bin/qemu-system-x86_64',
    'usr/bin/qemu-img',
    'usr/bin/socat',
  ])
    writeFileSync(join(root, file), `#!/bin/sh\necho "$0" >> ${marker}\n`, { mode: 0o755 })
  const kvmDevice = join(dir, 'kvm')
  writeFileSync(kvmDevice, '')
  const image = join(dir, 'guest.qcow2')
  writeFileSync(image, IMAGE)
  const sha256 = createHash('sha256').update(IMAGE).digest('hex')
  return {
    marker,
    input: {
      platform: 'linux',
      arch: 'x86_64',
      kvmDevice,
      artifactRoot: root,
      guestImage: { path: image, sha256, boot: { kind: 'boot_sector' } },
    },
  }
}

function countOf(t: TestContext, name: string): () => number {
  let count = 0
  const listener = (): void => void (count += 1)
  subscribe(name, listener)
  t.after(() => unsubscribe(name, listener))
  return () => count
}

test('a host with KVM and every pinned artifact resolves kvm_snapshot through the musl loader', async t => {
  const { input, marker } = host(t)
  const snapshots = countOf(t, 'lab.fork.vm_capability.kvm_snapshot')
  const capability = await probeHostVmCapability(input)
  assert.equal(capability.kind, 'kvm_snapshot', JSON.stringify(capability))
  if (capability.kind !== 'kvm_snapshot') return
  const root = input.artifactRoot
  const via = [`${root}/lib/ld-musl-x86_64.so.1`, '--library-path', `${root}/lib:${root}/usr/lib`]
  assert.deepEqual(capability.qemu.argv, [...via, `${root}/usr/bin/qemu-system-x86_64`])
  assert.deepEqual(capability.qemuImg.argv, [...via, `${root}/usr/bin/qemu-img`])
  assert.deepEqual(capability.socat.argv, [...via, `${root}/usr/bin/socat`])
  assert.deepEqual(capability.guestImage, input.guestImage)
  assert.equal(snapshots(), 1)
  assert.equal(existsSync(marker), false)
})

test('every missing prerequisite resolves cold_docker_only with its own reason and zero spawns', async t => {
  const cases: [string, (input: HostVmProbeInput) => HostVmProbeInput][] = [
    ['non_linux', input => ({ ...input, platform: 'darwin' })],
    ['non_linux', input => ({ ...input, platform: 'win32' })],
    ['kvm_absent', input => ({ ...input, kvmDevice: `${input.kvmDevice}-none` })],
    // A directory never opens read-write, for root either.
    ['kvm_denied', input => ({ ...input, kvmDevice: input.artifactRoot })],
    ['qemu_missing', input => remove(input, 'usr/bin/qemu-system-x86_64')],
    ['qemu_missing', input => remove(input, 'usr/bin/qemu-img')],
    ['qemu_missing', input => remove(input, 'usr/share/qemu')],
    ['qemu_missing', input => remove(input, 'lib/ld-musl-x86_64.so.1')],
    ['socat_missing', input => remove(input, 'usr/bin/socat')],
    ['socat_missing', input => plain(input, 'usr/bin/socat')],
    ['guest_image_missing', input => withImage(input, { path: `${input.guestImage.path}-none` })],
    ['guest_image_missing', input => withImage(input, { sha256: 'f'.repeat(64) })],
  ]
  const cold = countOf(t, 'lab.fork.vm_capability.cold_docker_only')
  for (const [reason, change] of cases) {
    const { input, marker } = host(t)
    const capability = await probeHostVmCapability(change(input))
    assert.equal(
      capability.kind === 'cold_docker_only' ? capability.reason : capability.kind,
      reason,
      JSON.stringify(capability),
    )
    assert.equal(existsSync(marker), false, reason)
  }
  assert.equal(cold(), cases.length)
})

function remove(input: HostVmProbeInput, file: string): HostVmProbeInput {
  rmSync(join(input.artifactRoot, file), { recursive: true })
  return input
}

function plain(input: HostVmProbeInput, file: string): HostVmProbeInput {
  chmodSync(join(input.artifactRoot, file), 0o644)
  return input
}

function withImage(
  input: HostVmProbeInput,
  change: Partial<HostVmProbeInput['guestImage']>,
): HostVmProbeInput {
  return { ...input, guestImage: { ...input.guestImage, ...change } }
}
