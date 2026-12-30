/** `pending-signoffs.mts digest`'s request for its git facts, on a pool node when this host has no packages. */
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'
import {
  type SignoffAuditDigest,
  signoffFacts,
  type SignoffRange,
} from './signoff-audit-digest.mts'

const isDigest = (v: unknown): v is SignoffAuditDigest => {
  const d = (v ?? {}) as Partial<Record<keyof SignoffAuditDigest, unknown>>
  return (
    typeof d.verdictUntouched === 'boolean' &&
    [d.files, d.largeFiles, d.parkedTests, d.gauntletCasesWithoutKernelImport].every(Array.isArray)
  )
}

/** Throws without an answer: a sign-off audit never gets a digest with facts missing. */
export function askSignoffFacts(
  repoRoot: string,
  range: SignoffRange,
  ports?: PoolOpPorts,
): SignoffAuditDigest {
  const r = runPoolOp<SignoffAuditDigest>(
    {
      label: 'signoff-digest',
      script: 'scripts/lib/signoff-audit-digest.mts',
      input: range,
      repo: repoRoot,
      tree: 'none',
      refs: [range.base, range.head],
      waitForCapacity: true,
      here: () => signoffFacts(repoRoot, range),
      decode: v => (isDigest(v) ? v : null),
    },
    ports,
  )
  if (r.kind === 'no_verdict') throw new Error(`no digest (infrastructure): ${r.reason}`)
  return r.value
}
