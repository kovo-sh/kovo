/** `check-post-merge-review.mts --prove-absent`: runs the proof, then records it, or with `--dry-run` only prints it. */
import { readFileSync } from 'node:fs'
import { GateGitReadError } from './gate-git.mts'
import { type AbsenceProofPorts, proveAbsence } from './post-merge-review-absence-proof.mts'
import { NoAbsenceProofError } from './post-merge-review-absence-proof-record.mts'
import { neonReviewer } from './post-merge-review-absence-proof-review.mts'
import { poolTests } from './post-merge-review-absence-proof-run.mts'
import {
  appendLedger,
  readRequiredLedger,
  UnreadableLedgerError,
} from './post-merge-review-ledger.mts'

export interface ProveAbsentOpts {
  readonly root: string
  readonly ledger: string
  readonly id: string
  /** The full sha of the release commit. */
  readonly commit: string
  readonly control: string
  /** The patch file of `--adapted-tests` ('' = none). */
  readonly adaptedTests: string
  readonly dryRun: boolean
  readonly json: boolean
}
interface Io {
  readonly out: (line: string) => void
  readonly err: (line: string) => void
}

/** The tests on the pool and the review by Gemini Neon High. */
const production = (root: string, env: NodeJS.ProcessEnv, say: Io['err']): AbsenceProofPorts => ({
  runTests: poolTests(root, 'absence-proof', env, say),
  askReviewer: neonReviewer(root, env, say),
})

/** Exit code: 0 proven (and recorded, without `--dry-run`), 1 no proof. */
export function proveAbsent(
  o: ProveAbsentOpts,
  env: NodeJS.ProcessEnv,
  { out, err }: Io,
  ports: AbsenceProofPorts = production(o.root, env, err),
): number {
  try {
    const adaptation = o.adaptedTests ? readFileSync(o.adaptedTests) : null
    const read = readRequiredLedger(o.ledger)
    const { root, id, commit: release, control } = o
    const proof = proveAbsence({ root, read, id, release, control, adaptation }, ports)
    if (!o.dryRun) appendLedger(o.ledger, [proof])
    if (o.json || o.dryRun)
      out(JSON.stringify(o.json ? { ok: true, dryRun: o.dryRun, proof } : proof))
    else
      out(
        `PROVEN_ABSENT ${id} from ${release} by ${proof.tests.length} test(s) of ${proof.closing}`,
      )
    err(o.dryRun ? 'dry run: nothing is recorded' : `recorded in ${o.ledger}`)
    return 0
  } catch (e) {
    const known = [NoAbsenceProofError, GateGitReadError, UnreadableLedgerError]
    const noPatch = (e as NodeJS.ErrnoException).path === o.adaptedTests && o.adaptedTests !== ''
    if (!noPatch && !known.some(kind => e instanceof kind)) throw e
    const error = `no proof, nothing is recorded: ${(e as Error).message}`
    if (o.json) out(JSON.stringify({ ok: false, error }))
    err(error)
    return 1
  }
}
