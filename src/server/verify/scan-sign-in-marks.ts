/** Puts Kovo's own sign-ins on the ordered list a proof is judged by (`boundary/auth/sign-in-marks.ts`). */
import { serverSignInMarks } from '../boundary/auth/sign-in-marks.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { originDispatchLedgerOf } from './coding-prove/prove-origin-dispatch-ledger.ts'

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
    dispatch: (origin, method, universe) => ledger.dispatch(origin, method, universe),
  })
}
