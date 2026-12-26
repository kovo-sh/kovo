/**
 * L9-05 K1: the custody seal of the host fact log. The host custody fields are signed into every host entry and come
 * back from a transcript only through the source entry's verified host signature; a scoped projection edits entries
 * through one closed edit type and re-signs only what verified before the edit. The signing key never enters this leaf:
 * the log that holds it passes its two operations.
 */
import { freezeHostArmIdentity, type HostArmIdentity } from './core/ports/arm-identity-port.ts'
import { freezeJarLineage, type JarLineage } from './core/ports/kernel-host-ports.ts'
import {
  freezeSessionCustody,
  freezeWireFraming,
  type SessionCustody,
  type WireFraming,
} from './core/ports/session-custody-port.ts'

/** Signed into every host entry; rebuilt only through signature verification. */
export const HOST_CUSTODY_SEAL_KEYS = ['jarLineage', 'sessionCustody', 'wireFraming'] as const

interface CustodyFields {
  readonly jarLineage: Readonly<JarLineage> | undefined
  readonly sessionCustody: Readonly<SessionCustody> | undefined
  readonly wireFraming: Readonly<WireFraming> | undefined
}
type RawCustodyFields = { readonly [K in (typeof HOST_CUSTODY_SEAL_KEYS)[number]]?: unknown }

const UNBOUND = Object.freeze({ kind: 'unattested', reason: 'fact_log_unbound' } as const)
export const UNBOUND_SESSION_CUSTODY: Readonly<SessionCustody> = UNBOUND

export const sealSessionCustody = (raw: unknown): Readonly<SessionCustody> | undefined =>
  raw === undefined ? undefined : freezeSessionCustody(raw)

/** The custody fields re-decoded by their fail-closed codecs into frozen copies (absent stays absent). */
export const sealCustodyFields = (raw: RawCustodyFields): CustodyFields => ({
  jarLineage: raw.jarLineage === undefined ? undefined : freezeJarLineage(raw.jarLineage),
  sessionCustody: sealSessionCustody(raw.sessionCustody),
  wireFraming: raw.wireFraming === undefined ? undefined : freezeWireFraming(raw.wireFraming),
})

/**
 * The custody a rebuilt entry may carry: its recorded values when the entry's host signature `verified`, else every
 * recorded one reads `unattested` (`fact_log_unbound`). An absent field stays absent.
 */
export function rebuiltCustodyFields(
  entry: RawCustodyFields & { readonly armIdentity?: unknown },
  verified: boolean,
): CustodyFields & { readonly armIdentity: Readonly<HostArmIdentity> | undefined } {
  const admit = (raw: unknown): unknown => (raw === undefined || verified ? raw : UNBOUND)
  const armIdentity = admit(entry.armIdentity)
  return {
    armIdentity: armIdentity === undefined ? undefined : freezeHostArmIdentity(armIdentity),
    ...sealCustodyFields({
      jarLineage: admit(entry.jarLineage),
      sessionCustody: admit(entry.sessionCustody),
      wireFraming: admit(entry.wireFraming),
    }),
  }
}

/**
 * Every edit a scoped projection may make, keyed by exchange id. It cannot express `cleanSession: true`, an identity, a
 * lineage, framing, a capability or an injected digest.
 */
export interface ScopeEdits {
  /** Decoys: `step.arm` becomes `control`. */
  readonly controlArms: ReadonlySet<string>
  /** `cleanSession` becomes `false`. */
  readonly tainted: ReadonlySet<string>
  /** Correlation ids added to the recorded ones. */
  readonly correlations: ReadonlyMap<string, readonly string[]>
  /** An `entityId`, only where none is recorded. */
  readonly entities: ReadonlyMap<string, string>
  /** Host-derived session custody; a recorded `poisoned` stamp is never replaced. */
  readonly sessionCustody: ReadonlyMap<string, SessionCustody>
}

interface ScopedEntry {
  readonly exchangeId: string
  readonly step: { readonly arm: string }
  readonly cleanSession?: boolean
  readonly correlationIds?: readonly string[]
  readonly entityId?: string
  readonly hostSignature?: string
  readonly sessionCustody?: Readonly<SessionCustody>
}

/** The key holder's two operations over one host entry. */
export interface HostEntrySigner<E> {
  readonly verify: (entry: E) => boolean
  readonly sign: (entry: Omit<E, 'hostSignature'>) => string
}

/** `source` under `edits`, or `source` itself (same reference) when no edit changes it. */
function applyScopeEdits<E extends ScopedEntry>(source: E, edits: ScopeEdits): E {
  const id = source.exchangeId
  const known = source.correlationIds ?? []
  const added = (edits.correlations.get(id) ?? []).filter(c => !known.includes(c))
  const entity = source.entityId === undefined ? edits.entities.get(id) : undefined
  const custody =
    source.sessionCustody?.kind === 'poisoned'
      ? undefined
      : sealSessionCustody(edits.sessionCustody.get(id))
  const patch = {
    ...(edits.controlArms.has(id) && source.step.arm !== 'control'
      ? { step: { ...source.step, arm: 'control' as const } }
      : {}),
    ...(edits.tainted.has(id) && source.cleanSession !== false ? { cleanSession: false } : {}),
    ...(added.length > 0 ? { correlationIds: [...new Set([...known, ...added])] } : {}),
    ...(entity === undefined ? {} : { entityId: entity }),
    ...(custody === undefined ? {} : { sessionCustody: custody }),
  }
  return Object.keys(patch).length === 0 ? source : { ...source, ...patch }
}

/**
 * One entry of a scoped projection. The source signature is checked BEFORE the edit: only an entry `signer` verified is
 * re-signed; an edited entry it did not verify, or any edit without a signer, loses its stale signature. An untouched
 * entry passes unchanged.
 */
export function projectScopedEntry<E extends ScopedEntry>(
  source: E,
  edits: ScopeEdits,
  signer: HostEntrySigner<E> | null,
): E | Omit<E, 'hostSignature'> {
  const edited = applyScopeEdits(source, edits)
  if (edited === source) return source
  const { hostSignature: _stale, ...unsigned } = edited
  if (signer === null || !signer.verify(source)) return unsigned
  return { ...unsigned, hostSignature: signer.sign(unsigned) }
}
