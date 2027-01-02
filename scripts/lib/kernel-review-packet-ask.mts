/** The dispatcher's request for a review packet (kernel-review-packet.mts), on a pool node when this host has no packages. */
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { type KernelReviewPacket, unavailablePacket } from './kernel-review-packet-text.mts'
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

const isPacket = (v: unknown): v is KernelReviewPacket => {
  const p = (v ?? {}) as Partial<Record<string, unknown>>
  if (typeof p.markdown !== 'string') return false
  if (p.kind === 'unavailable') return typeof p.reason === 'string'
  return p.kind === 'packet' && typeof p.bytes === 'number' && typeof p.omitted === 'object'
}

/** The packet of `base...head` for `kernelFiles`. It is advisory: without an answer the brief carries the reason. */
export function kernelReviewPacket(
  at: { readonly repoRoot: string; readonly base: string; readonly head: string },
  kernelFiles: readonly string[],
  ports: PoolOpPorts,
): KernelReviewPacket {
  const shown = { base: at.base, head: at.head }
  const unavailable = (why: string) => unavailablePacket(`${shown.base}...${shown.head}`, why)
  const commit = (ref: string) =>
    spawnSync('git', ['-C', at.repoRoot, 'rev-parse', '--verify', `${ref}^{commit}`], {
      encoding: 'utf8',
    }).stdout.trim()
  const [baseRef, headRef] = [commit(shown.base), commit(shown.head)]
  if (!baseRef || !headRef) return unavailable('unresolved range')
  const input = { baseRef, headRef, kernelFiles, shown }
  const r = runPoolOp(
    {
      label: 'kernel-review-packet',
      script: 'scripts/lib/kernel-review-packet.mts',
      input,
      repo: at.repoRoot,
      tree: 'none',
      refs: [baseRef, headRef],
      waitForCapacity: true,
      here: () =>
        (
          require('./kernel-review-packet.mts') as typeof import('./kernel-review-packet.mts')
        ).buildKernelReviewPacket({ ...input, cwd: at.repoRoot }),
      decode: v => (isPacket(v) ? v : null),
    },
    ports,
  )
  return r.kind === 'answered' ? r.value : unavailable(r.reason)
}
