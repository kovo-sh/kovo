/** A kernel-confirmed outcome for the run's real `FindingSink`, citing the exchanges its rounds confirmed on. */
import {
  buildConfirmedProbeReplaySpec,
  kernelCustodyReceiptRow,
} from '../../src/server/verify/confirmed-finding-copy.ts'
import type { ConfirmedOutcome } from '../../src/server/verify/finding-sink.ts'
import { ORIGIN } from './review-lead-premise-fixture.ts'

export function committedFinding(over: {
  readonly path: string
  readonly exchangeIds: readonly string[]
  readonly opId?: string
  readonly vulnClass?: string
  readonly method?: 'GET' | 'POST'
}): ConfirmedOutcome {
  const { path, exchangeIds, opId, vulnClass = 'intra_tenant_rbac_bfla', method = 'POST' } = over
  const copy = {
    ...{ title: `Role bypass on ${method} ${path}`, category: 'access_control', cwe: 'CWE-285' },
    severity: 'high',
    impact: 'A member runs an owner-only action.',
    remediation: 'Check the role.',
  } as const
  const replaySpec = buildConfirmedProbeReplaySpec({
    ...{ ...copy, origin: ORIGIN, method, pathAndQuery: path },
    ...{ stepDescription: 'probe', severityRationale: 'kernel', recheckInstructions: 'Re-run.' },
  })
  return {
    ...{ kind: 'kernel', origin: ORIGIN, method, path, vulnClass },
    ...(opId === undefined ? {} : { opId }),
    mutation: { kind: 'whole_operation' },
    dispatch: '',
    sourceOrigins: [ORIGIN],
    receipt: kernelCustodyReceiptRow({
      vulnClass,
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds,
      oobEventIds: [],
      actor: { kind: 'unattested' },
      tenancy: { kind: 'not_crossed' },
      confirmed: true,
      ...{ rule: 'coding_prove:test', reason: 'confirmed', observed: 'confirmed' },
    }),
    artifact: { title: 'receipt', payload: { exchangeIds } },
    replaySpec,
    finding: {
      ...copy,
      ...{ status: 'confirmed', reason: 'confirmed', recheck: 'Re-run.', confidence: 'high' },
      ...{ verificationTier: 'runtime_confirmed', exchangeIds: [...exchangeIds] },
    },
  }
}
