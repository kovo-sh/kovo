/**
 * Can this host fork labs from a VM snapshot? Either `kvm_snapshot` with every pinned artifact resolved, or
 * `cold_docker_only` with the one typed reason; there is no software-emulation (TCG) fallback. The probe only opens
 * `/dev/kvm`, stats the artifacts and hashes the guest image: it starts no process and downloads nothing.
 */
import { createHash } from 'node:crypto'
import { constants, createReadStream } from 'node:fs'
import { access, open } from 'node:fs/promises'
import { channel } from 'node:diagnostics_channel'
import { join } from 'node:path'
import type { VmLauncher } from './vm-machine-spec.ts'

const CHANNELS = {
  kvm_snapshot: channel('lab.fork.vm_capability.kvm_snapshot'),
  cold_docker_only: channel('lab.fork.vm_capability.cold_docker_only'),
}

export type ColdDockerOnlyReason =
  | 'non_linux'
  | 'kvm_absent'
  | 'kvm_denied'
  | 'qemu_missing'
  | 'socat_missing'
  | 'guest_image_missing'

export type HostVmCapability =
  | {
      readonly kind: 'kvm_snapshot'
      readonly qemu: VmLauncher
      readonly qemuImg: VmLauncher
      readonly socat: VmLauncher
      /** QEMU's data directory (SeaBIOS, option ROMs). */
      readonly firmwareDir: string
      readonly guestImage: { readonly path: string; readonly sha256: string }
    }
  | {
      readonly kind: 'cold_docker_only'
      readonly reason: ColdDockerOnlyReason
      readonly detail: string
    }

export interface HostVmProbeInput {
  readonly platform: NodeJS.Platform
  /** The CPU as the artifacts spell it (`qemu-system-<arch>`, `ld-musl-<arch>.so.1`). */
  readonly arch: 'x86_64' | 'aarch64'
  /** `/dev/kvm` on every real host. */
  readonly kvmDevice: string
  /** Root of the unpacked musl artifact tree (`lib/`, `usr/lib/`, `usr/bin/`, `usr/share/qemu/`). */
  readonly artifactRoot: string
  /** The guest image and the SHA-256 it must have. */
  readonly guestImage: { readonly path: string; readonly sha256: string }
}

const errorCode = (err: unknown): string =>
  err instanceof Error ? ((err as NodeJS.ErrnoException).code ?? err.message) : String(err)

/** Open the device read-write, exactly what QEMU does. */
async function kvmProblem(
  device: string,
): Promise<{ reason: 'kvm_absent' | 'kvm_denied'; detail: string } | null> {
  try {
    await (await open(device, 'r+')).close()
    return null
  } catch (err) {
    const code = errorCode(err)
    const absent = code === 'ENOENT' || code === 'ENXIO' || code === 'ENODEV'
    return { reason: absent ? 'kvm_absent' : 'kvm_denied', detail: `${device}: ${code}` }
  }
}

/** The first of `paths` this user cannot use as `mode`, with why. */
async function firstUnusable(paths: readonly string[], mode: number): Promise<string | null> {
  for (const path of paths) {
    try {
      await access(path, mode)
    } catch (err) {
      return `${path}: ${errorCode(err)}`
    }
  }
  return null
}

async function imageProblem(image: HostVmProbeInput['guestImage']): Promise<string | null> {
  const hash = createHash('sha256')
  try {
    for await (const chunk of createReadStream(image.path)) hash.update(chunk as Buffer)
  } catch (err) {
    return `${image.path}: ${errorCode(err)}`
  }
  const actual = hash.digest('hex')
  return actual === image.sha256 ? null : `${image.path}: SHA-256 ${actual}, want ${image.sha256}`
}

async function probe(input: HostVmProbeInput): Promise<HostVmCapability> {
  const cold = (reason: ColdDockerOnlyReason, detail: string): HostVmCapability => ({
    kind: 'cold_docker_only',
    reason,
    detail,
  })
  if (input.platform !== 'linux') return cold('non_linux', `host platform is ${input.platform}`)
  const kvm = await kvmProblem(input.kvmDevice)
  if (kvm !== null) return cold(kvm.reason, kvm.detail)

  const { artifactRoot: root, arch } = input
  const loader = join(root, 'lib', `ld-musl-${arch}.so.1`)
  const bin = (name: string): string => join(root, 'usr', 'bin', name)
  const firmwareDir = join(root, 'usr', 'share', 'qemu')
  const qemuName = `qemu-system-${arch}`
  const qemu =
    (await firstUnusable([loader, bin(qemuName), bin('qemu-img')], constants.X_OK)) ??
    (await firstUnusable([firmwareDir], constants.R_OK))
  if (qemu !== null) return cold('qemu_missing', qemu)
  const socat = await firstUnusable([bin('socat')], constants.X_OK)
  if (socat !== null) return cold('socat_missing', socat)
  const image = await imageProblem(input.guestImage)
  if (image !== null) return cold('guest_image_missing', image)

  const libraryPath = `${join(root, 'lib')}:${join(root, 'usr', 'lib')}`
  const launcher = (name: string, env: VmLauncher['env']): VmLauncher => ({
    argv: [loader, '--library-path', libraryPath, bin(name)],
    env,
  })
  // Run through the loader, `/proc/self/exe` is ld-musl, so QEMU cannot find its module directory on its own.
  const qemuEnv = { QEMU_MODULE_DIR: join(root, 'usr', 'lib', 'qemu') }
  return {
    kind: 'kvm_snapshot',
    qemu: launcher(qemuName, qemuEnv),
    qemuImg: launcher('qemu-img', qemuEnv),
    socat: launcher('socat', {}),
    firmwareDir,
    guestImage: input.guestImage,
  }
}

export async function probeHostVmCapability(input: HostVmProbeInput): Promise<HostVmCapability> {
  const capability = await probe(input)
  CHANNELS[capability.kind].publish(
    capability.kind === 'kvm_snapshot' ? { by: 1 } : { by: 1, reason: capability.reason },
  )
  return capability
}
