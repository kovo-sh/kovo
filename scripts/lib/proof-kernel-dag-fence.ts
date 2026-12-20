/**
 * DJ-BL4 proof-kernel DAG fence (wired into `scripts/check-layer-boundaries.ts`, never baselineable).
 *
 *   F2 strict allowlist  — every local import out of `src/server/proof-kernel/**` (value or type-only) targets
 *                          `proof-kernel/**`, `core/**`, `protocol/**`, `oracle-spec.ts`, `kernel/{ir,evidence-view,
 *                          fact-graph}/**`, a `kernel/wire-*.ts` leaf, or a `kernel/support/**` leaf outside the
 *                          high-layer support files; a flat `src/server/*.ts` barrel or any
 *                          `kernel/{invariants,oracles,receipts,causal,composite,facade}/**` target fails
 *                          `PROOF_KERNEL_UPWARD_IMPORT`.
 *   F1 (S3: all edges)   — no import SCC (Tarjan over every value AND type-only edge) holds a `proof-kernel/**`
 *                          file (`PROOF_KERNEL_CYCLE`). The matching file-SCC baseline ban (F3,
 *                          `PROOF_KERNEL_CYCLE_FORBIDDEN`) lives in `file-scc.ts::parseBaseline`.
 *
 * Pure over the caller's resolved import edges: no I/O.
 */
import { fileSccs } from './file-scc.ts'
import { matchesAnyGlob } from './layer-map.ts'
import type { ImportEdgeKind } from './ts-imports.ts'

const PROOF_KERNEL_GLOB = 'src/server/proof-kernel/**'

/** F2 allowlist: the only targets a proof-kernel import may resolve to. */
const PROOF_KERNEL_ALLOWED_TARGETS: readonly string[] = [
  PROOF_KERNEL_GLOB,
  'src/server/core/**',
  'src/server/protocol/**',
  'src/server/oracle-spec.ts',
  'src/server/kernel/{ir,evidence-view,fact-graph}/**',
  'src/server/kernel/wire-*.ts',
  'src/server/kernel/support/**',
]

/** High-layer `kernel/support/**` files (hydration, receipt and binding hubs) a proof-kernel file never imports. */
const PROOF_KERNEL_DENIED_SUPPORT: readonly string[] = [
  'src/server/kernel/support/hydrate-*.ts',
  'src/server/kernel/support/signed-url-*.ts',
  'src/server/kernel/support/{boolean-pair,evidence-binding,conversion-guards,econ-binding}.ts',
  'src/server/kernel/support/{stale-privilege-guard,text-export-evidence,transcript-host-view}.ts',
]

export interface ProofKernelImportEdge {
  readonly from: string
  readonly to: string
  readonly kind: ImportEdgeKind
  readonly line: number
}

export interface ProofKernelDagFenceInput {
  /** Every resolved local source import edge of the scanned tree (repo-relative POSIX paths). */
  readonly edges: readonly ProofKernelImportEdge[]
}

export type ProofKernelDagViolation =
  | {
      readonly code: 'PROOF_KERNEL_UPWARD_IMPORT'
      readonly file: string
      readonly line: number
      readonly target: string
      readonly detail: string
    }
  | {
      readonly code: 'PROOF_KERNEL_CYCLE'
      readonly file: string
      readonly members: readonly string[]
      readonly detail: string
    }

const isProofKernelFile = (file: string): boolean => matchesAnyGlob(file, [PROOF_KERNEL_GLOB])

const isAllowedProofKernelTarget = (to: string): boolean =>
  matchesAnyGlob(to, PROOF_KERNEL_ALLOWED_TARGETS) &&
  !matchesAnyGlob(to, PROOF_KERNEL_DENIED_SUPPORT)

export function checkProofKernelDagFence(
  input: ProofKernelDagFenceInput,
): readonly ProofKernelDagViolation[] {
  const violations: ProofKernelDagViolation[] = []
  for (const e of input.edges) {
    if (!isProofKernelFile(e.from) || isAllowedProofKernelTarget(e.to)) continue
    violations.push({
      code: 'PROOF_KERNEL_UPWARD_IMPORT',
      file: e.from,
      line: e.line,
      target: e.to,
      detail: `proof-kernel ${e.kind} import of '${e.to}' is outside the F2 allowlist (import the pure leaf instead)`,
    })
  }
  const edges = input.edges.filter(e => e.from !== e.to).map(e => [e.from, e.to] as const)
  for (const scc of fileSccs(edges)) {
    const pk = scc.filter(isProofKernelFile)
    if (pk.length === 0) continue
    violations.push({
      code: 'PROOF_KERNEL_CYCLE',
      file: pk[0]!,
      members: scc,
      detail: `import cycle (value or type-only) through proof-kernel {${scc.join(', ')}}`,
    })
  }
  return violations
}
