/** Puts Kovo's own sign-ins on the ordered list a proof is judged by (`boundary/auth/sign-in-marks.ts`). */
import { serverSignInMarks, type SignInAsker } from '../boundary/auth/sign-in-marks.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  originDispatchLedgerOf,
  type SignInOwner,
} from './coding-prove/prove-origin-dispatch-ledger.ts'

/** Whose sign-in it is on the list of run `runId`: a round of another run is somebody else there. */
const ownerIn = (runId: string, askedBy: SignInAsker): SignInOwner =>
  askedBy.kind === 'round' && askedBy.runId === runId
    ? { kind: 'round', session: askedBy.session }
    : { kind: 'somebody_else' }

/** Until the returned (idempotent) call, a sign-in that may write where `grant` reads has its mark beside `factLog`. */
export function listSignIns(
  runId: string,
  grant: Pick<Grant, 'canRead'>,
  factLog: HostFactLog,
): () => void {
  const ledger = originDispatchLedgerOf(factLog)
  return serverSignInMarks().watch({
    runId,
    covers: origin => grant.canRead(origin),
    listSignIn: (origin, universe, askedBy) =>
      ledger.signIn(origin, universe, ownerIn(runId, askedBy)),
  })
}
