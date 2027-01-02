/**
 * C27-E14 generic multi-tenant persona & custody-sentinel provisioner for local-lab targets.
 *
 *   1. After seeding, `provisionLabPersonasAndCustody` joins the seeded personas with the per-run FS custody
 *      sentinels, records counts-only provenance metadata for the run, and emits
 *      `lab.oss_onboard.personas_and_custody_seeded`.
 *   2. The same call records who belongs to which organisation (`account-standing.ts`); the run's prove host reads it
 *      (`readAccountStanding`). The event names only whether that record is complete, or why not.
 *   3. `SessionStaticSurface` reads that metadata (`readLabProvisioning`) on lab runs.
 *
 * Secret-free: metadata carries counts and sha256 fingerprints only (never persona secrets, canaries, or sentinels).
 * Entries live exactly as long as the lab target: `LabRunner` forgets them on stop and on failed starts.
 */
import { createHash } from 'node:crypto'
import { type AccountStanding, incompleteStanding, standingOfRun } from './account-standing.ts'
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

interface LabProvisioningEntry {
  readonly metadata: LabProvisioningMetadata
  readonly standing: AccountStanding
}

/** Lab-scoped provenance store: one entry per LIVE lab target, dropped by `LabRunner` on stop / failed start. */
class LabProvisioningStore {
  private readonly byLab = new Map<string, LabProvisioningEntry>()

  set(runId: string, entry: LabProvisioningEntry): void {
    this.byLab.set(runId, entry)
  }

  get(runId: string): LabProvisioningEntry | undefined {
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
  /** What the seeding read of the seeded accounts' organisations. */
  seededStanding: AccountStanding
  /** Accounts of the run that its operator supplied. */
  operatorAccounts: number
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
  const standing = standingOfRun({
    seeded: input.seededStanding,
    seededAccounts: input.seeded.map(p => p.handle),
    operatorAccounts: input.operatorAccounts,
  })
  liveLabProvisioning.set(input.runId, { metadata, standing })
  input.emit?.(
    'lab.oss_onboard.personas_and_custody_seeded',
    `Lab seeded ${metadata.personas} persona(s) across ${metadata.tenants} tenant(s); ` +
      `${metadata.fsCustodySentinels} FS custody sentinel(s) mounted.`,
    {
      ...metadata,
      custodyFingerprints: [...custodyFingerprints],
      accountStanding: standing.kind === 'complete' ? standing.kind : standing.why,
    },
  )
  return metadata
}

/** Provisioning metadata of a live lab run (`undefined` on non-lab runs or once the lab stopped). */
export function readLabProvisioning(runId: string): LabProvisioningMetadata | undefined {
  return liveLabProvisioning.get(runId)?.metadata
}

/** Who belongs to which organisation in a live run; a run nothing was set up for is `incomplete`. */
export function readAccountStanding(runId: string): AccountStanding {
  return liveLabProvisioning.get(runId)?.standing ?? incompleteStanding('no_set_up_record')
}

/** Drop a run's metadata (lab stop / failed start). */
export function forgetLabProvisioning(runId: string): void {
  liveLabProvisioning.forget(runId)
}
