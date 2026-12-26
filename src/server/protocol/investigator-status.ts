/**
 * NON-KERNEL investigator views over the Operation IR (engine hints, negative cache, session liveness, `ctx.prove`
 * arm documents). Split from `operation-ir.ts` so the confirmation-kernel surface never carries the caller-trusting
 * status fold: kernel code re-folds raw exchanges via `kernel/support/typed-outcome.ts` (`tests/typed-outcome.test.ts`).
 */
import { isRecord } from './wire-error.ts'
import type { HostCeilingFacts, OutcomeFacts, ProtocolRequestInput } from './operation-types.ts'
import { assertNever } from '../../shared/run-status.ts'

/** A normalized `ctx.prove` arm (`{ origin?, method?, path, headers?, body? }`, wire-text body) as a request input. */
export function protocolRequestOfArm(arm: Readonly<Record<string, unknown>>): ProtocolRequestInput {
  const s = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined)
  const headers = isRecord(arm.headers) ? (arm.headers as Record<string, string>) : undefined
  return {
    origin: s(arm.origin),
    method: s(arm.method)?.trim() || 'GET',
    path: s(arm.path) ?? '/',
    headers,
    body: s(arm.body),
  }
}

/**
 * NON-KERNEL investigator status view (engine hints / negative cache only): a decoded `2xx` reads `denied` -> `403`
 * (`401` when its denial kind is `unauthenticated`), `not_found` -> `404`, `invalid` -> `400`,
 * `error` -> `500`; else the wire status (a reply past a host read ceiling states no other). Kernel code MUST NOT call
 * this: it re-folds raw exchanges via `kernel/support/typed-outcome.ts`
 * (`tests/typed-outcome.test.ts` guards it).
 */
export function semanticHttpStatus(
  status: number,
  decoded: OutcomeFacts | HostCeilingFacts,
): number {
  if (status < 200 || status >= 300) return status
  switch (decoded.outcome) {
    case 'denied':
      return decoded.denial.kind === 'unauthenticated' ? 401 : 403
    case 'not_found':
      return 404
    case 'invalid':
      return 400
    case 'error':
      return 500
    case 'ok':
    case 'host_ceiling':
      return status
    default:
      return assertNever(decoded)
  }
}
