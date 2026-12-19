/**
 * Host choreography path set shared by `scripts/check-choreography-twin-coverage.ts` (the gate) and
 * `scripts/check-worker-brief.mjs` (the brief advisory), so the two can never disagree on which files need a
 * real-wire loopback twin.
 */

const CODING_PROVE_DIR = 'src/server/verify/coding-prove/'
const CODING_PROVE_CHOREOGRAPHY_FILES: ReadonlySet<string> = new Set([
  'prove-authz-settlement-dispatch.ts',
  'prove-explore-auto-matrix.ts',
  'prove-host-settlement.ts',
])
const SEAM_KERNEL_PORT_FILE = 'src/server/engine/coding-swarm/seam-kernel-port.ts'

/** Repo-relative path is host choreography: settlement/auto-matrix choreography or the seam kernel port. */
export function isHostChoreographyFile(path: string): boolean {
  if (path === SEAM_KERNEL_PORT_FILE) return true
  if (!path.startsWith(CODING_PROVE_DIR)) return false
  const name = path.slice(CODING_PROVE_DIR.length)
  if (name.includes('/') || !name.endsWith('.ts')) return false
  return name.startsWith('prove-auto-') || CODING_PROVE_CHOREOGRAPHY_FILES.has(name)
}

/** Repo-relative path names a dedicated choreography loopback twin test (`tests/*loopback-twin*.test.ts`). */
export function isLoopbackTwinTestFile(path: string): boolean {
  if (!path.startsWith('tests/')) return false
  const name = path.slice('tests/'.length)
  return !name.includes('/') && name.includes('loopback-twin') && name.endsWith('.test.ts')
}
