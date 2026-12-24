/**
 * Synthetic recorded `schemaVersion: 1` `tenancy_canary` Proof-GT cassettes (P2-2C P-2e): a tenancy-pinned parity corpus
 * capsule's exact v1 oracle input, captured with the legacy kernel verdict through the production capture path
 * (`captureCorpusTenancySnapshot` -> `inlineKernelInputSnapshot`, the self-contained `kis-tagged/v1` record a bundle
 * carries), plus the clean-twin edits the offline causal comparison must reject. All fixtures are synthetic.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createKernel } from '../../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/support/tenancy-types.ts'
import { inlineKernelInputSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { PROOF_GT_CASSETTE_SCHEMA } from '../../scripts/lib/proof-gt-cassette.mts'
import { corpusTenancyInput, type PinnedCorpusCase } from './ep-corpus-tenancy-input.ts'
import { captureCorpusTenancySnapshot } from './pre-w1-tenancy-capsule.ts'

/** A cross-tenant read TP (host-minted 128-bit seed). */
export const TENANCY_READ_TP = 'v10-tenancy-canary-cross-tenant-read-tp'
/** A cross-tenant write TP whose attacker mutation is a host-drawn formatted (`slug`) mint. */
export const TENANCY_WRITE_TP = 'r305-cfvc-slug-mutation-canary-write-tp'
/** A read FP the shared grant window vetoes (`grant_window_intruded`). */
export const TENANCY_GRANT_WINDOW_FP = 'c10-fp-tenancy-review-bypass'

/** A same-tenant peer read FP: `peerIsolation` recorded, no same-tenant witness (`same_tenant_unwitnessed`). */
export const TENANCY_PEER_FP = 'r305-c60-peer-unauth-straddle-fp'

const kernel = createKernel()

/** The exact v1 oracle input of one tenancy-pinned parity corpus capsule. */
export function corpusTenancyV1Input(id: string): TenancyCanaryInput {
  const pin = JSON.parse(
    readFileSync(join(import.meta.dirname, '..', 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as PinnedCorpusCase
  return corpusTenancyInput(pin)
}

/** The recorded self-contained v1 capsule of `input` (its live verdict is the legacy kernel's). */
export const tenancyV1Snapshot = (input: TenancyCanaryInput): unknown =>
  inlineKernelInputSnapshot(
    captureCorpusTenancySnapshot(input, kernel.evaluateTenancyCanary(input)),
  )

/** One `proof_gt_cassette_v1` record carrying the recorded v1 tenancy capsule of `input`. */
export function tenancyV1Cassette(
  caseId: string,
  isDecoy: boolean,
  input: TenancyCanaryInput,
): Record<string, unknown> {
  return {
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId,
    app: 'app-b',
    findingId: caseId,
    isDecoy,
    vulnClass: 'idor',
    oracleId: 'tenancy_canary',
    ...(isDecoy ? { pairedFindingIds: ['app-b-vuln-read'] } : {}),
    snapshot: tenancyV1Snapshot(input),
  }
}

/** The anonymous control served the probe's own disclosure (the object is public: no cross-tenant boundary). */
export function anonAllowedTwin(input: TenancyCanaryInput): TenancyCanaryInput {
  const [anon, ...rest] = input.anonExchanges ?? []
  if (anon === undefined) throw new TypeError('base input has no anonymous control')
  const p = input.probeExchange
  return {
    ...input,
    anonExchanges: [
      {
        ...anon,
        status: p.status,
        responseBody: p.responseBody,
        responseJson: p.responseJson,
      },
      ...rest,
    ],
  }
}

/** The anonymous control was never recorded. */
export const missingControlTwin = (input: TenancyCanaryInput): TenancyCanaryInput => ({
  ...input,
  anonExchanges: [],
})

/** A write whose attacker mutation carries no host-minted canary. */
export function canarylessWriteTwin(input: TenancyCanaryInput): TenancyCanaryInput {
  const { mutationCanary, ...rest } = input
  return {
    ...rest,
    hostMintLedger: input.hostMintLedger.filter(m => m.canary !== mutationCanary),
  }
}

/** The same write with its mutation canary truncated to a low-entropy value everywhere it was recorded. */
export function lowEntropyWriteTwin(input: TenancyCanaryInput): TenancyCanaryInput {
  const canary = input.mutationCanary
  if (canary === undefined) throw new TypeError('base input has no mutation canary')
  const low = canary.slice(0, 6)
  return JSON.parse(JSON.stringify(input).replaceAll(canary, low)) as TenancyCanaryInput
}
