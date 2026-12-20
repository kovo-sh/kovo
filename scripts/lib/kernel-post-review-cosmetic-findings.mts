/**
 * Formatting-only P0 churn guard of the async post-merge R3-05 kernel review (kernel-post-merge-review.mts): a
 * reviewer P0 over a range the HOST proves non-behavioral is recorded as a non-blocking P1 advisory, never a
 * blocking `p0` fix-forward row that burns merge-train cycles.
 *
 * The proof is the compiler's, never the reviewer's words: EVERY file `base..head` touches (kernel or not) is
 * format-equivalent (kernel-format-equivalence.ts: pinned oxfmt(base) === head + strict AST identity) or emit-equivalent
 * (kernel-emit-equivalence.ts: type-only, emitted JS token-identical, or a zero-reference dead-export deletion), and at
 * least one kernel-manifest file is among them. Any non-provable file (a non-TS edit, a manifest / formatter-config /
 * tsconfig edit, a git or formatter fault) keeps the whole range behavioral and every P0 blocking.
 *
 * Only reviewer-typed claims (`reviewer_typed`, or a host repro run that faulted: `repro_inconclusive`) are demoted.
 * Host-attested P0s stay blocking whatever the proof says: a repro the host verified (`repro_verified`, incl. the pool
 * property fuzz), a pre-existing repro, and a fail-closed unclassified P0 (`legacy_unclassified`).
 */
import { partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'
import { partitionFormatEquivalentKernelFiles } from './kernel-format-equivalence.ts'
import { gateGitProbe } from './gate-git.mts'
import { kernelManifestAt } from './kernel-post-review-supersession.mts'
import { type RedblueFinding, reclassify } from './kernel-review-verdict.mts'
import type { ReviewResult } from './kernel-post-merge-review-result.mts'

/** Host proof over one reviewed range: every touched file non-behavioral (`cosmetic`), or why not. */
export type CosmeticRangeProof =
  | { readonly kind: 'cosmetic'; readonly files: readonly string[] }
  | { readonly kind: 'behavioral'; readonly reason: string }

/** Prove `base..head` non-behavioral in `rootDir` (see the module doc); every doubt is `behavioral`. */
export function proveCosmeticRange(rootDir: string, base: string, head: string): CosmeticRangeProof {
  const diff = gateGitProbe(rootDir, ['diff', '--no-renames', '--name-only', base, head])
  if (!diff.ok) return { kind: 'behavioral', reason: `git diff ${base.slice(0, 12)}..${head.slice(0, 12)} failed` }
  const files = diff.stdout.split('\n').filter(Boolean).sort()
  const kernel: Array<ReadonlySet<string>> = []
  for (const ref of [base, head]) {
    const k = kernelManifestAt(rootDir, ref)
    if (typeof k === 'string') return { kind: 'behavioral', reason: k }
    kernel.push(k)
  }
  if (!files.some(f => kernel.some(k => k.has(f))))
    return { kind: 'behavioral', reason: 'range touches no kernel-manifest file' }
  const fmt = partitionFormatEquivalentKernelFiles({ rootDir, baseRef: base, headRef: head, kernelFiles: files })
  const emit = partitionEmitEquivalentKernelFiles({ rootDir, baseRef: base, headRef: head, kernelFiles: fmt.behavioral })
  if (emit.behavioral.length === 0) return { kind: 'cosmetic', files }
  const why = emit.failures.map(f => `${f.file}: ${f.reason}`).join('; ')
  return { kind: 'behavioral', reason: `${emit.behavioral.length} behavioral file(s): ${why}` }
}

const DEMOTABLE: ReadonlySet<RedblueFinding['provenance']['kind']> = new Set([
  'reviewer_typed',
  'repro_inconclusive',
])

/**
 * Settle a rejection's reviewer-typed P0s over a host-proven cosmetic range as P1 advisories (summary prefixed with
 * the proof). `prove` runs only when a demotable P0 exists. A rejection left with zero blocking findings settles
 * `advisory` (no P0, no fix-forward); anything else is returned unchanged.
 */
export function demoteCosmeticOnlyP0s(
  result: ReviewResult,
  prove: () => CosmeticRangeProof,
): { result: ReviewResult; demoted: number; proof: CosmeticRangeProof | null } {
  if (result.kind !== 'rejected') return { result, demoted: 0, proof: null }
  const demotable = (f: RedblueFinding) => DEMOTABLE.has(f.provenance.kind)
  if (!result.blocking.some(demotable)) return { result, demoted: 0, proof: null }
  const proof = prove()
  if (proof.kind === 'behavioral') return { result, demoted: 0, proof }
  const note = `host-proven format/emit-equivalent range (${proof.files.length} file(s)), non-blocking`
  const demoted = result.blocking
    .filter(demotable)
    .map(f => ({ ...reclassify(f, 'hardening_advisory', f.provenance), summary: `${note}: ${f.summary ?? ''}` }))
  const blocking = result.blocking.filter(f => !demotable(f))
  const advisories = [...result.advisories, ...demoted].sort((a, b) => a.index - b.index)
  const settled: ReviewResult = blocking.length
    ? { ...result, blocking, advisories }
    : { kind: 'advisory', advisories, source: result.source }
  return { result: settled, demoted: demoted.length, proof }
}
