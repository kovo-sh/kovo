/**
 * The clean-twin fuzzer's single-mutator lane on the worker pool (`clean-twin-worker-pool.mts`): every fixture of the
 * run (twin-cell scenario seeds, corpus causal seeds, `--input` subjects) is fuzzed by `fuzzCleanTwins` with the one
 * subject evaluator {@link evaluateFuzzSubject}, split into contiguous fixture shards and merged back in fixture order,
 * so the report is identical to one `fuzzCleanTwins(fixtures, evaluateFuzzSubject)` call.
 */
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  evaluateBrowserCswsh,
  type BrowserCswshInput,
} from '../../src/server/kernel/oracles/browser-cswsh.ts'
import type { IntraTenantRbacInput } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import type { RefusedThenDoneInput } from '../../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { assessSignedUrlMintDifferential } from '../../src/server/kernel/support/signed-url-mint.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateEither, MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import type { FuzzFixture, FuzzReport, FuzzSubject, FuzzVerdict } from './clean-twin-mutator.mts'
import { type CleanTwinPool, shardRanges } from './clean-twin-worker-pool.mts'

const kernel = createKernel()

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The untouched kernel's verdict on one fuzz subject (every lane of the fuzzer's single-mutator fuzz). */
export function evaluateFuzzSubject(subject: FuzzSubject): FuzzVerdict {
  // A causal capsule replays through BOTH kernel entrypoints (the facade request and the KIS replay); either
  // one confirming a mutant is a clean-twin FP.
  if (subject.kind === 'kis' && isRec(subject.snapshot) && isRec(subject.snapshot.causal))
    return evaluateEither(subject, MODEL_EVALUATORS)
  if (subject.kind === 'kis') {
    const v = evaluateSnapshot(subject.snapshot as KernelInputSnapshotV1)
    // A snapshot the replay cannot hydrate fails closed: it never confirms.
    return v === null
      ? { confirmed: false, rejectedBy: 'kis_unreplayable' }
      : { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
  }
  // An oracle-input case is the oracle's own input shape; the kernel validates every field (fail closed).
  switch (subject.oracle) {
    case 'tenancy_canary':
      return kernel.evaluateTenancyCanary(subject.input as TenancyCanaryInput)
    case 'intra_tenant_rbac':
      return kernel.evaluateIntraTenantRbac(subject.input as IntraTenantRbacInput)
    case 'same_tenant_refused_then_done':
      return kernel.evaluateSameTenantRefusedThenDone(subject.input as RefusedThenDoneInput)
    case 'prerequisite_omission': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input })
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.rejectedBy }
    }
    case 'browser_cswsh': {
      const v = evaluateBrowserCswsh(subject.input as BrowserCswshInput)
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reasonCode }
    }
    case 'signed_url_mint': {
      const input = subject.input as Parameters<typeof assessSignedUrlMintDifferential>[0]
      const v = assessSignedUrlMintDifferential(input)
      return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
    }
    default:
      throw new Error(`unsupported oracle-input oracle ${JSON.stringify(subject.oracle)}`)
  }
}

/** Shard reports concatenated in shard order: exactly the report of one pass over the concatenated fixtures. */
function mergeFuzzReports(shards: readonly FuzzReport[]): FuzzReport {
  return {
    fixtures: shards.reduce((n, s) => n + s.fixtures, 0),
    skippedBaselines: shards.flatMap(s => s.skippedBaselines),
    appliedCount: shards.reduce((n, s) => n + s.appliedCount, 0),
    applied: shards.flatMap(s => s.applied),
    skipped: shards.flatMap(s => s.skipped),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}

/** `fuzzCleanTwins(fixtures, evaluateFuzzSubject)` on `pool`, one job per contiguous fixture shard. */
export async function runFuzzShards(
  pool: CleanTwinPool,
  fixtures: readonly FuzzFixture[],
): Promise<FuzzReport> {
  const shards = await Promise.all(
    shardRanges(fixtures.length, pool.size).map(r =>
      pool.submit({ kind: 'fuzz', fixtures: fixtures.slice(r.from, r.to) }),
    ),
  )
  return mergeFuzzReports(shards)
}
