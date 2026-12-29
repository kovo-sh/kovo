/**
 * `pool-join.sh --unpack-snapshot-host | --check` on this host: provision (`unpack`) or only read (`check`) what
 * snapshot forks need under `~/.kovo/vm`, and print one `SNAPSHOT_HOST` line with a `GAP` line per missing piece. The
 * bundle and the guest image are those of this host's CPU. A host no bundle is pinned for (macOS, Apple Silicon
 * included) downloads and builds nothing.
 */
import * as fs from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { SnapshotHostTarget } from '../../packages/cli/src/runtime/vm-artifacts.mjs'
import type { VmArch } from '../../src/server/runtime/lab/sandbox-rule-vm.ts'
import {
  provisionVmGuestImage,
  readVmGuestImage,
  vmGuestImageProblem,
} from '../../src/server/runtime/lab/vm/vm-guest-image.ts'

interface Gap {
  readonly reason: string
  readonly detail: string
}

/** The `packages/cli` surface used here (plain JS outside this project's `tsc` scope). */
interface VmArtifactsModule {
  snapshotHostTarget(platform: string, nodeArch: string): SnapshotHostTarget
  ensureSnapshotHost(
    ctx: { fs: typeof fs; fetch: typeof fetch; log: (line: string) => void },
    opts: { kovoHome: string; onProgress: () => void },
  ): Promise<{ readonly kind: 'ready' } | { readonly kind: 'failed'; readonly reason: string }>
  checkSnapshotHost(
    ctx: { fs: typeof fs },
    opts: { kovoHome: string },
  ): Promise<
    | { readonly kind: 'kvm_snapshot' }
    | { readonly kind: 'cold_docker_only'; readonly gaps: readonly Gap[] }
  >
}

const say = (line: string): void => void process.stdout.write(`pool-join: ${line}\n`)

async function unpack(vm: VmArtifactsModule, kovoHome: string, arch: VmArch): Promise<boolean> {
  const log = (line: string): void => void process.stderr.write(`${line}\n`)
  const bundle = await vm.ensureSnapshotHost({ fs, fetch, log }, { kovoHome, onProgress: () => {} })
  if (bundle.kind === 'failed') {
    say(`FAILED step=snapshot-host reason=${bundle.reason}`)
    return false
  }
  try {
    const { signal } = new AbortController()
    await provisionVmGuestImage({ kovoHome, env: process.env, signal, arch })
    return true
  } catch (err) {
    say(`FAILED step=guest-image reason=${err instanceof Error ? err.message : String(err)}`)
    return false
  }
}

/** What is missing of `arch`'s guest image. A kernel beside the disk is booted as it is, so those files are hashed here. */
async function guestImageGaps(kovoHome: string, arch: VmArch): Promise<Gap[]> {
  const image = await readVmGuestImage(kovoHome, arch)
  if (image.kind === 'not_provisioned')
    return [{ reason: 'guest_image_not_provisioned', detail: image.detail }]
  if (image.boot.kind === 'boot_sector') return []
  const problem = await vmGuestImageProblem(image, new AbortController().signal)
  return problem === null ? [] : [{ reason: 'guest_image_sha256_mismatch', detail: problem }]
}

function report(gaps: readonly Gap[]): void {
  const [first] = gaps
  const status = first === undefined ? 'kvm_snapshot' : `cold_docker_only reason=${first.reason}`
  say(`SNAPSHOT_HOST status=${status}`)
  for (const { reason, detail } of gaps) say(`  GAP ${reason} ${detail}`)
}

async function main(mode: string | undefined): Promise<number> {
  if (mode !== 'unpack' && mode !== 'check') {
    process.stderr.write('usage: snapshot-host.mts unpack|check\n')
    return 2
  }
  const artifacts = new URL('../../packages/cli/src/runtime/vm-artifacts.mjs', import.meta.url).href
  const vm = (await import(artifacts)) as VmArtifactsModule
  const target = vm.snapshotHostTarget(process.platform, process.arch)
  if (target.kind === 'unsupported') {
    if (mode === 'unpack') say(`FAILED step=snapshot-host reason=${target.gap.detail}`)
    else report([target.gap])
    return 1
  }
  const { arch } = target
  const kovoHome = join(homedir(), '.kovo')
  if (mode === 'unpack' && !(await unpack(vm, kovoHome, arch))) return 1
  const host = await vm.checkSnapshotHost({ fs }, { kovoHome })
  const gaps = [
    ...(host.kind === 'kvm_snapshot' ? [] : host.gaps),
    ...(await guestImageGaps(kovoHome, arch)),
  ]
  report(gaps)
  return mode === 'check' && gaps.length > 0 ? 1 : 0
}

process.exitCode = await main(process.argv[2])
