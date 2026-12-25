/**
 * C27-E14 generic multi-tenant persona & custody-sentinel provisioner for local-lab targets.
 *
 *   1. After seeding, `provisionLabPersonasAndCustody` joins the seeded personas with the per-run FS custody
 *      sentinels, records counts-only provenance metadata for the run, and emits
 *      `lab.oss_onboard.personas_and_custody_seeded`.
 *   2. `SessionStaticSurface` reads that metadata (`readLabProvisioning`) on lab runs.
 *
 * Secret-free: metadata carries counts and sha256 fingerprints only (never persona secrets, canaries, or sentinels).
 * Entries live exactly as long as the lab target: `LabRunner` forgets them on stop and on failed starts.
 */
import { createHash } from 'node:crypto'
import type { LabFsSentinelMount, SeededPersonaSummary } from './lab-runner-types.ts'

export interface LabProvisioningMetadata {
  readonly personas: number
  /** Distinct attested `tenantRef`s (unattributed personas never count as a tenant). */
  readonly tenants: number
  readonly roles: number
  /** Personas whose seed recipe attested no `tenantRef`: never given a synthetic tenant. */
  readonly unattributedPersonas: number
  /** FS custody sentinels mounted for the run (read file + writable dir). */
  readonly fsCustodySentinels: number
  /** sha256 prefixes of the custody sentinel secrets (provenance only). */
  readonly custodyFingerprints: readonly string[]
}

/** Lab-scoped provenance store: one entry per LIVE lab target, dropped by `LabRunner` on stop / failed start. */
class LabProvisioningStore {
  private readonly byLab = new Map<string, LabProvisioningMetadata>()

  set(runId: string, metadata: LabProvisioningMetadata): void {
    this.byLab.set(runId, metadata)
  }

  get(runId: string): LabProvisioningMetadata | undefined {
    return this.byLab.get(runId)
  }

  forget(runId: string): void {
    this.byLab.delete(runId)
  }
}

const liveLabProvisioning = new LabProvisioningStore()

function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 16)
}

/** Tenant / role counts computed strictly from attested `(tenantRef, roleLabel)`. */
function attestedPersonaTopology(
  seeded: readonly SeededPersonaSummary[],
): Pick<LabProvisioningMetadata, 'tenants' | 'roles' | 'unattributedPersonas'> {
  const attributed = seeded.filter(p => p.tenantRef !== null)
  return {
    tenants: new Set(attributed.map(p => p.tenantRef)).size,
    roles: new Set(seeded.map(p => p.roleLabel)).size,
    unattributedPersonas: seeded.length - attributed.length,
  }
}

/** Join seeded personas with the FS custody sentinels, record run metadata, and emit the provenance event. */
export function provisionLabPersonasAndCustody(input: {
  runId: string
  seeded: readonly SeededPersonaSummary[]
  fsSentinel?: LabFsSentinelMount
  emit?: (kind: string, message: string, detail: Record<string, unknown>) => void
}): LabProvisioningMetadata {
  const topology = attestedPersonaTopology(input.seeded)
  const custodyFingerprints = input.fsSentinel ? [fingerprint(input.fsSentinel.readSecret)] : []
  const metadata: LabProvisioningMetadata = {
    personas: input.seeded.length,
    ...topology,
    fsCustodySentinels: input.fsSentinel ? 2 : 0,
    custodyFingerprints,
  }
  liveLabProvisioning.set(input.runId, metadata)
  input.emit?.(
    'lab.oss_onboard.personas_and_custody_seeded',
    `Lab seeded ${metadata.personas} persona(s) across ${metadata.tenants} tenant(s); ` +
      `${metadata.fsCustodySentinels} FS custody sentinel(s) mounted.`,
    { ...metadata, custodyFingerprints: [...custodyFingerprints] },
  )
  return metadata
}

/** Provisioning metadata of a live lab run (`undefined` on non-lab runs or once the lab stopped). */
export function readLabProvisioning(runId: string): LabProvisioningMetadata | undefined {
  return liveLabProvisioning.get(runId)
}

/** Drop a run's metadata (lab stop / failed start). */
export function forgetLabProvisioning(runId: string): void {
  liveLabProvisioning.forget(runId)
}
