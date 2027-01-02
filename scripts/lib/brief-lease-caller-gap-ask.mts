/** The brief lint's request for the lease caller-gap scan, on a pool node when this host has no packages. */
import { createRequire } from 'node:module'
import type { LeaseCallerGapQuestion } from './brief-lease-caller-gap.mts'
import type { LeaseCallerGapScan } from './brief-lease-caller-gap-text.mts'
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

const isScan = (v: unknown): v is LeaseCallerGapScan => {
  const s = (v ?? {}) as { kind?: unknown; reason?: unknown; message?: unknown; gaps?: unknown }
  if (s.kind === 'skipped') return typeof s.reason === 'string'
  if (s.kind === 'unavailable') return typeof s.message === 'string'
  return (
    s.kind === 'scanned' &&
    Array.isArray(s.gaps) &&
    s.gaps.every(
      g => typeof g?.rule === 'string' && Array.isArray(g.unleased) && Array.isArray(g.fenced),
    )
  )
}

export function askLeaseCallerGaps(
  repoRoot: string,
  q: LeaseCallerGapQuestion,
  ports?: PoolOpPorts,
): LeaseCallerGapScan {
  const r = runPoolOp<LeaseCallerGapScan>(
    {
      label: 'lease-caller-gap',
      script: 'scripts/lib/brief-lease-caller-gap.mts',
      input: q,
      repo: repoRoot,
      tree: 'worktree',
      refs: [],
      waitForCapacity: false,
      here: () =>
        (
          require('./brief-lease-caller-gap.mts') as typeof import('./brief-lease-caller-gap.mts')
        ).leaseCallerGaps(repoRoot, q),
      decode: v => (isScan(v) ? v : null),
    },
    ports,
  )
  return r.kind === 'answered' ? r.value : { kind: 'unavailable', message: r.reason }
}
