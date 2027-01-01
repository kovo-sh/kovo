/**
 * The `absence_proof` ledger record: tests and an independent review showed that a closed P0's fault is not in one
 * release commit, where git could only say that a revert may have brought it back (`restored_by_revert`). Only
 * post-merge-review-absence-proof.mts makes one. This module reads them back and says which finding one clears. It
 * loads nothing, because the ledger module reads every ledger through it.
 */

export interface AbsenceProofRecord {
  readonly kind: 'absence_proof'
  /** The finding. */
  readonly id: string
  /** The one release commit it holds for. */
  readonly release: string
  /** The commit that closed the finding when the tests ran. */
  readonly closing: string
  /** The test files that ran, by the hash of their bytes. */
  readonly files: readonly { readonly path: string; readonly sha256: string }[]
  /** The hash of the patch that adapted them to the release; null: they ran as the closing commit has them. */
  readonly adaptation: string | null
  /** The tests that fail on the fault, pass on the fix and pass on the release. */
  readonly tests: readonly string[]
  /** The test that shows a wanted match on all three. */
  readonly control: string
  readonly review: { readonly id: string; readonly model: string; readonly verdict: 'PASS' }
  readonly ts: string
}

/** Why there is no proof. Whatever could not be shown ends the run with this, and nothing is recorded. */
export class NoAbsenceProofError extends Error {}

const COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/
const SHA256_RE = /^[0-9a-f]{64}$/

const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const isHash = (v: unknown, re: RegExp): v is string => typeof v === 'string' && re.test(v)

/** `v` as an object with exactly the fields `keys`, else null. */
function fieldsOf<K extends string>(v: unknown, keys: readonly K[]): Record<K, unknown> | null {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return null
  const exact = Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k))
  return exact ? (v as Record<K, unknown>) : null
}

const isListOf = <T,>(v: unknown, is: (x: unknown) => x is T): v is T[] =>
  Array.isArray(v) && v.length > 0 && v.every(is)

const isFile = (v: unknown): v is AbsenceProofRecord['files'][number] => {
  const f = fieldsOf(v, ['path', 'sha256'])
  return f !== null && isText(f.path) && isHash(f.sha256, SHA256_RE)
}

/** One parsed ledger line as a proof; null when a field is missing, odd or unknown. */
export function parseAbsenceProof(line: unknown): AbsenceProofRecord | null {
  const r = fieldsOf(line, [
    ...(['kind', 'id', 'release', 'closing', 'files'] as const),
    ...(['adaptation', 'tests', 'control', 'review', 'ts'] as const),
  ])
  const review = fieldsOf(r?.review, ['id', 'model', 'verdict'])
  if (r === null || review === null) return null
  const { kind, id, release, closing, files, adaptation, tests, control, ts } = r
  if (kind !== 'absence_proof' || !isText(id) || !isText(control)) return null
  if (!isHash(release, COMMIT_RE) || !isHash(closing, COMMIT_RE)) return null
  if (!isListOf(files, isFile) || !isListOf(tests, isText) || tests.includes(control)) return null
  if (adaptation !== null && !isHash(adaptation, SHA256_RE)) return null
  if (!isText(review.id) || !isText(review.model) || review.verdict !== 'PASS') return null
  if (!isText(ts) || !Number.isFinite(Date.parse(ts))) return null
  const { id: reviewId, model, verdict } = review
  return {
    ...{ kind, id, release, closing, files, adaptation, tests, control },
    ...{ review: { id: reviewId, model, verdict }, ts },
  }
}

/** The newest proof that finding `id`, closed by the commit `closing`, is absent from the commit `release`. */
export const absenceProofOf = (
  proofs: readonly AbsenceProofRecord[],
  { id, release, closing }: { id: string; release: string; closing: () => string },
): AbsenceProofRecord | undefined => {
  const asked = proofs.filter(p => p.id === id && p.release === release)
  if (asked.length === 0) return undefined
  const present = closing()
  return asked.findLast(p => p.closing === present)
}
