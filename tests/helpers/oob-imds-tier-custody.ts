/**
 * P2-2B-Pre-5k4 fixture: sealed K4 broker custody carrying one run-shared HTTP(S) IMDS sentinel receipt stamped after
 * the control's listener watch closed (still inside the trigger's callback grace). The kernel derives Tier B
 * `internal_imds_boundary` from it for a `direct_trigger` or a `stored_trigger` callback beside an external HTTP(S)
 * probe hit; blind `external_blind` custody fails closed on both shapes (`oob_external_blind_webhook_only`).
 */
import type { OobBoundaryEvidence } from '../../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'

export const imdsTierCustody = (runId = 'run-oob-tier'): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [
    {
      token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
      tokenRunId: runId,
      receiptKind: 'imds_hit',
      protocol: 'http',
      receivedAtMs: 9000,
      servedSecretSha256: 'c0ffee'.padEnd(64, '0'),
    },
  ],
  directInternal: { kind: 'none' },
})
