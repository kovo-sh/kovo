/**
 * `pool-join.sh --unpack-snapshot-host | --check` on this host: provision (`unpack`) or only read (`check`) what
 * snapshot forks need under `~/.kovo/vm`, and print one `SNAPSHOT_HOST` line with a `GAP` line per missing piece.
 */
import * as fs from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import {
  provisionVmGuestImage,
  readVmGuestImage,
} from '../../src/server/runtime/lab/vm/vm-guest-image.ts'

interface Gap {
  readonly reason: string
  readonly detail: string
}

/** The `packages/cli` surface used here (plain JS outside this project's `tsc` scope). */
interface VmArtifactsModule {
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

async function unpack(vm: VmArtifactsModule, kovoHome: string): Promise<boolean> {
  const log = (line: string): void => void process.stderr.write(`${line}\n`)
  const bundle = await vm.ensureSnapshotHost({ fs, fetch, log }, { kovoHome, onProgress: () => {} })
  if (bundle.kind === 'failed') {
    say(`FAILED step=snapshot-host reason=${bundle.reason}`)
    return false
  }
  try {
    const { signal } = new AbortController()
    await provisionVmGuestImage({ kovoHome, env: process.env, signal })
    return true
  } catch (err) {
    say(`FAILED step=guest-image reason=${err instanceof Error ? err.message : String(err)}`)
    return false
  }
}

async function main(mode: string | undefined): Promise<number> {
  if (mode !== 'unpack' && mode !== 'check') {
    process.stderr.write('usage: snapshot-host.mts unpack|check\n')
    return 2
  }
  const artifacts = new URL('../../packages/cli/src/runtime/vm-artifacts.mjs', import.meta.url).href
  const vm = (await import(artifacts)) as VmArtifactsModule
  const kovoHome = join(homedir(), '.kovo')
  if (mode === 'unpack' && !(await unpack(vm, kovoHome))) return 1
  const host = await vm.checkSnapshotHost({ fs }, { kovoHome })
  const image = await readVmGuestImage(kovoHome)
  const gaps: Gap[] = host.kind === 'kvm_snapshot' ? [] : [...host.gaps]
  if (image.kind === 'not_provisioned')
    gaps.push({ reason: 'guest_image_not_provisioned', detail: image.detail })
  const [first] = gaps
  const status = first === undefined ? 'kvm_snapshot' : `cold_docker_only reason=${first.reason}`
  say(`SNAPSHOT_HOST status=${status}`)
  for (const { reason, detail } of gaps) say(`  GAP ${reason} ${detail}`)
  return mode === 'check' && first !== undefined ? 1 : 0
}

process.exitCode = await main(process.argv[2])
