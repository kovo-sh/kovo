/**
 * The sealed facts of an exchange-family capture (flow / tenancy / RBAC): one kernel exchange view as its `KisFact`, and the
 * facts and personas of a whole kernel input. Split from `kernel-input-snapshot.ts`. Pure, zero I/O.
 */
import type { KisFact, KisPersona, OracleExchange } from './kernel-input-snapshot.ts'
import { windowStamps } from './kernel-input-snapshot-hydrator.ts'
import { kisCapturedArmIdentityOf } from './kis-arm-identity.ts'
import { captureLosslessQueryPlane, queryFieldsOf } from './kis-query-plane.ts'

/** The sealed fact of one kernel exchange view (every capture's one projection). */
export function kisFactOf(ex: OracleExchange): KisFact {
  return {
    exchangeId: ex.exchangeId,
    seq: typeof ex.seq === 'number' ? ex.seq : null,
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    ...queryFieldsOf(captureLosslessQueryPlane(ex.path, ex.query)),
    ...(ex.requestHeaders ? { requestHeaders: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: { ...ex.responseHeaders } } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    ...('responseBinary' in ex && ex.responseBinary
      ? { responseBinary: { ...ex.responseBinary } }
      : {}),
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    ...('actorRole' in ex && ex.actorRole !== undefined ? { actorRole: ex.actorRole } : {}),
    ...('credentialFingerprint' in ex && ex.credentialFingerprint !== undefined
      ? { credentialFingerprint: ex.credentialFingerprint }
      : {}),
    ...('wireAuthCustody' in ex && ex.wireAuthCustody !== undefined
      ? { wireAuthCustody: ex.wireAuthCustody }
      : {}),
    ...kisCapturedArmIdentityOf(ex),
    ...('isShareOrGrantMutation' in ex && ex.isShareOrGrantMutation !== undefined
      ? { isShareOrGrantMutation: ex.isShareOrGrantMutation }
      : {}),
    ...(typeof ex.sentOrder === 'number' ? { sentOrder: ex.sentOrder } : {}),
    ...(typeof ex.doneOrder === 'number' ? { doneOrder: ex.doneOrder } : {}),
    ...windowStamps(ex),
  }
}
/** What two recordings of one hop always share: a masked and a raw view differ in headers and bodies, never here. */
const requestIdentityOf = (ex: OracleExchange): string =>
  JSON.stringify([ex.origin, ex.method, ex.path.split('?', 1)[0], ex.status, ex.actorPersona])

/**
 * First-seen wins (stable fact order = kernel input order). Claims cite facts by exchange id, so two different exchanges
 * under one id have no capsule: dropping either would replay evidence the live kernel did not judge. The capture throws,
 * which the live tap reports as `persist_failed`.
 */
export function collectFacts(
  groups: ReadonlyArray<ReadonlyArray<OracleExchange | undefined>>,
): KisFact[] {
  const out = new Map<string, { readonly identity: string; readonly fact: KisFact }>()
  for (const ex of groups.flat()) {
    if (!ex) continue
    const identity = requestIdentityOf(ex)
    const first = out.get(ex.exchangeId)
    if (first === undefined) out.set(ex.exchangeId, { identity, fact: kisFactOf(ex) })
    else if (first.identity !== identity) throw new KisExchangeIdCollisionError(ex.exchangeId)
  }
  return [...out.values()].map(({ fact }) => fact)
}
/** Two different exchanges of one kernel input share an exchange id. */
class KisExchangeIdCollisionError extends TypeError {
  constructor(exchangeId: string) {
    super(`KIS capture: two different exchanges share the exchange id ${exchangeId}`)
    this.name = 'KisExchangeIdCollisionError'
  }
}
export function personasFromFacts(
  facts: readonly KisFact[],
  extra: readonly KisPersona[] = [],
): KisPersona[] {
  const out = new Map<string, KisPersona>(extra.map(p => [p.handle, p]))
  for (const f of facts) {
    if (!f.actorPersona || out.has(f.actorPersona)) continue
    out.set(f.actorPersona, {
      handle: f.actorPersona,
      tenantRef: f.actorTenant,
      role: f.actorRole ?? null,
    })
  }
  return [...out.values()]
}
