/**
 * The production verdict recorder (`recordProveVerdict`) over a real `RunSurfaceLedger` and `n` host-recorded probe
 * exchanges `ex-<i>` (`GET <origin>/api/o<i>/items` as `actor`): `record(outcome, i)` settles a verdict whose decisive probe
 * is `ex-<i>`.
 */
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceProof } from '../../src/server/core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { recordProveVerdict } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'

export function verdictRecorder(o: {
  readonly origin: string
  readonly actor: string
  readonly n: number
  /** The headers each probe was recorded with (default: none recorded). */
  readonly requestHeaders?: Readonly<Record<string, string>>
}) {
  const ledger = new RunSurfaceLedger()
  const counters: Record<string, number> = {}
  const pathOf = (i: number): string => `/api/o${i}/items`
  const factLog = new HostFactLog()
  for (let i = 0; i < o.n; i++)
    factLog.recordExchange({
      ...{ exchangeId: `ex-${i}`, origin: o.origin, method: 'GET', pathAndQuery: pathOf(i) },
      ...{ status: 200, actor: o.actor },
      ...(o.requestHeaders === undefined ? {} : { requestHeaders: o.requestHeaders }),
    })
  const bump = (name: string): void => void (counters[name] = (counters[name] ?? 0) + 1)
  /** The probe facts the prove host attaches to a verdict on `ex-<i>`. */
  const probed = (outcome: ProofScriptOutcome, i: number): ProofScriptOutcome =>
    outcome.confirmed
      ? { ...outcome, probeMethod: 'GET', pathTemplate: pathOf(i) }
      : {
          ...outcome,
          decisive: {
            probe: {
              probeMethod: 'GET',
              dispatch: '',
              wireRoute: pathOf(i),
              probeAnchor: 'tagged',
              persona: o.actor,
              protocolOp: null,
              accessDecision: 'observed',
            },
          },
        }
  const proofsOf = (i: number): readonly SurfaceProof[] =>
    ledger.snapshot().operations.find(op => op.identity.operation.template === pathOf(i))?.proofs ??
    []
  return {
    ledger,
    counters,
    proofsOf,
    record: (outcome: ProofScriptOutcome, i: number): void =>
      recordProveVerdict(
        { ledger, factLog, servedIdParamsOf: () => [], bump },
        probed(outcome, i),
        `ex-${i}`,
      ),
    /** Rounds the ledger counts per probe operation. */
    attempts: (): number[] =>
      Array.from({ length: o.n }, (_, i) => proofsOf(i).reduce((n, p) => n + p.attempts, 0)),
  }
}
