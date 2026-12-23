/**
 * The one test factory for the RBAC settlement's `mutationCanary` marker mint (`settleProveIntraTenantRbac`). Its handle
 * is never in a fixture probe's `usedHandles`, so the kernel host mint ledger stays empty unless a test stamps the
 * handle on the probe (`rbacMarkerLedgerOf`): the prefixed marker grammar alone then admits, exactly as before CFVC R3.
 */
import type { ProveCanaryMint } from '../../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

export const markerMintForTest = (
  plaintext: string | null | undefined,
  format?: ProveCanaryMint['format'],
): ProveCanaryMint | undefined =>
  plaintext
    ? {
        handle: `test-marker:${plaintext}`,
        kind: 'mutationCanary',
        plaintext,
        ...(format ? { format } : {}),
      }
    : undefined
