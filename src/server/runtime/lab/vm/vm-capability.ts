/**
 * Can this host fork labs from a VM snapshot? Either `kvm_snapshot` (Linux) or `hvf_snapshot` (Apple Silicon) with every
 * pinned artifact resolved, or `cold_docker_only` with the one typed reason; there is no software-emulation (TCG)
 * fallback. The probe only opens `/dev/kvm`, stats the artifacts and hashes the guest image: it starts none of them and
 * downloads nothing. On Apple Silicon, which has no such device, it also reads one `sysctl`.
 */
import { createHash } from 'node:crypto'
import { constants, createReadStream } from 'node:fs'
import { access, open } from 'node:fs/promises'
import { channel } from 'node:diagnostics_channel'
import { join } from 'node:path'
import { assertNever } from '../../../../shared/run-status.ts'
import type { VmAccel, VmArch } from '../sandbox-rule-vm.ts'
import { runHostToolCapture } from './vm-guest-engine.ts'
import type { VmLauncher } from './vm-machine-spec.ts'

const CHANNELS = {
  kvm_snapshot: channel('lab.fork.vm_capability.kvm_snapshot'),
  hvf_snapshot: channel('lab.fork.vm_capability.hvf_snapshot'),
  cold_docker_only: channel('lab.fork.vm_capability.cold_docker_only'),
}

export type ColdDockerOnlyReason =
  /** Neither Linux nor macOS on Apple Silicon. */
  | 'non_linux'
  | 'kvm_absent'
  | 'kvm_denied'
  | 'hvf_unavailable'
  | 'qemu_missing'
  | 'socat_missing'
  | 'guest_image_missing'

interface SnapshotArtifacts {
  readonly qemu: VmLauncher
  readonly qemuImg: VmLauncher
  readonly socat: VmLauncher
  /** QEMU's data directory (SeaBIOS, option ROMs). */
  readonly firmwareDir: string
  readonly guestImage: { readonly path: string; readonly sha256: string }
}

export type HostVmCapability =
  | (SnapshotArtifacts & { readonly kind: 'kvm_snapshot' })
  | (SnapshotArtifacts & { readonly kind: 'hvf_snapshot' })
  | {
      readonly kind: 'cold_docker_only'
      readonly reason: ColdDockerOnlyReason
      readonly detail: string
    }

export interface HostVmProbeInput {
  readonly platform: NodeJS.Platform
  readonly arch: VmArch
  /** `/dev/kvm` on every real Linux host; not read on macOS. */
  readonly kvmDevice: string
  /** Root of the unpacked artifact tree (`usr/bin/`, `usr/share/qemu/`; with musl also `lib/`, `usr/lib/`). */
  readonly artifactRoot: string
  /** The guest image and the SHA-256 it must have. */
  readonly guestImage: { readonly path: string; readonly sha256: string }
}

const errorCode = (err: unknown): string =>
  err instanceof Error ? ((err as NodeJS.ErrnoException).code ?? err.message) : String(err)

/** Open the device read-write, exactly what QEMU does; the error code when that fails. */
async function kvmOpenError(device: string): Promise<string | null> {
  try {
    await (await open(device, 'r+')).close()
    return null
  } catch (err) {
    return errorCode(err)
  }
}

/** What macOS answers for `kern.hv_support`: `1` when Hypervisor.framework can run a guest here. */
const readHvSupport = (): Promise<string> =>
  runHostToolCapture(
    ['/usr/sbin/sysctl', '-n', 'kern.hv_support'],
    {},
    new AbortController().signal,
  )

/** The accelerator a host of this kind would use; `null` when none is supported. */
function accelOf({ platform, arch }: HostVmProbeInput): VmAccel | null {
  if (platform === 'linux') return 'kvm'
  return platform === 'darwin' && arch === 'aarch64' ? 'hvf' : null
}

type ColdHost = Extract<HostVmCapability, { readonly kind: 'cold_docker_only' }>
const cold = (reason: ColdDockerOnlyReason, detail: string): ColdHost => ({
  kind: 'cold_docker_only',
  reason,
  detail,
})

/** Why this host cannot use `accel`, or `null`. */
async function accelProblem(
  accel: VmAccel,
  kvmDevice: string,
  hvSupport: () => Promise<string>,
): Promise<ColdHost | null> {
  switch (accel) {
    case 'kvm': {
      const kvm = await kvmOpenError(kvmDevice)
      if (kvm === null) return null
      const absent = kvm === 'ENOENT' || kvm === 'ENXIO' || kvm === 'ENODEV'
      return cold(absent ? 'kvm_absent' : 'kvm_denied', `${kvmDevice}: ${kvm}`)
    }
    case 'hvf':
      try {
        const answer = (await hvSupport()).trim()
        return answer === '1' ? null : cold('hvf_unavailable', `kern.hv_support is "${answer}"`)
      } catch (err) {
        return cold('hvf_unavailable', `kern.hv_support: ${errorCode(err)}`)
      }
    default:
      return assertNever(accel, 'VM accelerator')
  }
}

/** How the artifacts under `root` run: through the bundled musl loader on Linux, natively on macOS. */
interface ArtifactRunner {
  /** What must be executable beside the programs themselves. */
  readonly needs: readonly string[]
  readonly prefix: readonly string[]
  readonly qemuEnv: VmLauncher['env']
}

function artifactRunner(accel: VmAccel, arch: VmArch, root: string): ArtifactRunner {
  switch (accel) {
    case 'kvm': {
      const loader = join(root, 'lib', `ld-musl-${arch}.so.1`)
      const libraryPath = `${join(root, 'lib')}:${join(root, 'usr', 'lib')}`
      return {
        needs: [loader],
        prefix: [loader, '--library-path', libraryPath],
        // Run through the loader, `/proc/self/exe` is ld-musl, so QEMU cannot find its module directory on its own.
        qemuEnv: { QEMU_MODULE_DIR: join(root, 'usr', 'lib', 'qemu') },
      }
    }
    case 'hvf':
      return { needs: [], prefix: [], qemuEnv: {} }
    default:
      return assertNever(accel, 'VM accelerator')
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

async function probe(
  input: HostVmProbeInput,
  hvSupport: () => Promise<string>,
): Promise<HostVmCapability> {
  const { artifactRoot: root, arch } = input
  const accel = accelOf(input)
  if (accel === null) return cold('non_linux', `host platform is ${input.platform} on ${arch}`)
  const unusable = await accelProblem(accel, input.kvmDevice, hvSupport)
  if (unusable !== null) return unusable

  const { needs, prefix, qemuEnv } = artifactRunner(accel, arch, root)
  const bin = (name: string): string => join(root, 'usr', 'bin', name)
  const firmwareDir = join(root, 'usr', 'share', 'qemu')
  const qemuName = `qemu-system-${arch}`
  const qemu =
    (await firstUnusable([...needs, bin(qemuName), bin('qemu-img')], constants.X_OK)) ??
    (await firstUnusable([firmwareDir], constants.R_OK))
  if (qemu !== null) return cold('qemu_missing', qemu)
  const socat = await firstUnusable([bin('socat')], constants.X_OK)
  if (socat !== null) return cold('socat_missing', socat)
  const image = await imageProblem(input.guestImage)
  if (image !== null) return cold('guest_image_missing', image)

  const launcher = (name: string, env: VmLauncher['env']): VmLauncher => ({
    argv: [...prefix, bin(name)],
    env,
  })
  return {
    kind: `${accel}_snapshot`,
    qemu: launcher(qemuName, qemuEnv),
    qemuImg: launcher('qemu-img', qemuEnv),
    socat: launcher('socat', {}),
    firmwareDir,
    guestImage: input.guestImage,
  }
}

/** `hvSupport` answers `kern.hv_support`; only a macOS host on Apple Silicon is asked. */
export async function probeHostVmCapability(
  input: HostVmProbeInput,
  hvSupport: () => Promise<string> = readHvSupport,
): Promise<HostVmCapability> {
  const capability = await probe(input, hvSupport)
  CHANNELS[capability.kind].publish(
    capability.kind === 'cold_docker_only' ? { by: 1, reason: capability.reason } : { by: 1 },
  )
  return capability
}
