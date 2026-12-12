/**
 * Scan-time `--seed-manifest` intake: the verified `kovo seed apply` generation's canary-free manifest reaches the
 * workers ONLY as `/kovo-shared/seed-manifest.json` (`publishSeedManifest` via `createSeamSurface`).
 *
 * `scripts/cli.ts` verifies the generation (live boot admission, custody/manifest pairing) and projects it onto the
 * worker-visible shape ({@link projectSeedManifestIntake}, before any SQLite write), then
 * {@link stampSeedManifestIntake} writes the durable `run.seed_manifest_intake` run event before the run starts. The live seam reads it back with
 * {@link readSeedManifestIntake} (`live-adapters.ts`), so a woken / resumed run republishes exactly the stamped
 * manifest. Both sides fail closed: a host canary marker or a `foreignReadAtSeed` key is refused before the stamp is
 * written (never in `kovo.sqlite`), and a malformed stamp throws instead of silently publishing nothing.
 */
import { z } from 'zod'
import { personaAuthKinds, personaPrivileges } from '../../../domain/persona.ts'
import type { SeedManifest as LabSeedManifest } from '../../runtime/lab/lab-seed-orchestrator.ts'
import type { Store } from '../../store.ts'
import {
  countHostMarkers,
  projectSeedManifest,
  type SeedManifest,
  SeedManifestRefusal,
} from './shared-plane-surface.ts'

export const SEED_MANIFEST_INTAKE_EVENT = 'run.seed_manifest_intake'

const planeManifestSchema = z.strictObject({
  personas: z.array(
    z.strictObject({
      handle: z.string().min(1),
      tenantRef: z.string().nullable(),
      roleLabel: z.string(),
      privilege: z.enum(personaPrivileges).nullable(),
      authKind: z.enum(personaAuthKinds),
    }),
  ),
  objects: z.array(
    z.strictObject({
      slot: z.string().min(1),
      ownerHandle: z.string().min(1),
      tenantRef: z.string().nullable(),
      visibility: z.enum(['private', 'shared']),
      objectId: z.string().min(1),
      readPath: z.string().min(1),
      uses: z.array(z.string()),
    }),
  ),
  featureFlags: z.array(z.string()),
  mockServices: z.array(z.string()),
  recipePinDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
})

/**
 * Field-by-field projection of the verified generation manifest onto the worker-visible plane shape. Every value is
 * one the seed apply verified: an object's tenant is its owner persona's attested tenant, its address is the
 * interpolated owner-readback path (the recipe declares no separate id capture, so `objectId` names that verified
 * address), `uses` carries the recipe's finite-use declaration, and the pin digest is the seeded recipe's sha256. The
 * recipe declares no feature flags or mock-service hostnames, so none are claimed.
 */
function planeSeedManifestOf(manifest: LabSeedManifest): SeedManifest {
  const tenantOf = new Map(manifest.personas.map(p => [p.handle, p.tenantRef]))
  return projectSeedManifest({
    personas: manifest.personas.map(p => ({
      handle: p.handle,
      tenantRef: p.tenantRef,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      authKind: p.authKind,
    })),
    objects: manifest.objects.map(o => {
      const tenantRef = tenantOf.get(o.ownerHandle)
      if (tenantRef === undefined)
        throw new SeedManifestRefusal(
          'SEED_MANIFEST_INVALID',
          `object slot ${JSON.stringify(o.slug)} is owned by an undeclared persona`,
        )
      return {
        slot: o.slug,
        ownerHandle: o.ownerHandle,
        tenantRef,
        visibility: o.visibility,
        objectId: o.readback.path,
        readPath: o.readback.path,
        uses: o.uses === null ? [] : [`${o.readback.method} x${o.uses}`],
      }
    }),
    featureFlags: [],
    mockServices: [],
    recipePinDigest: `sha256:${manifest.recipeSha256}`,
  })
}

/** Refuses a projection that would carry a host canary marker or host-only telemetry (nothing is stamped). */
function assertCanaryFree(manifest: SeedManifest): string {
  const body = JSON.stringify(manifest)
  const markers = countHostMarkers(body)
  if (markers > 0)
    throw new SeedManifestRefusal(
      'SEED_MANIFEST_CANARY_LEAK',
      `${markers} host canary marker(s) in the seed manifest intake; nothing stamped`,
    )
  if (body.includes('"foreignReadAtSeed"'))
    throw new SeedManifestRefusal(
      'SEED_MANIFEST_HOST_FIELD_LEAK',
      'foreignReadAtSeed in the seed manifest intake; nothing stamped',
    )
  return body
}

/** The verified generation manifest as its canary-free plane projection; refuses before any run row is written. */
export function projectSeedManifestIntake(manifest: LabSeedManifest): SeedManifest {
  const plane = planeSeedManifestOf(manifest)
  assertCanaryFree(plane)
  return plane
}

/** Durably stamp the run's projected, canary-free seed manifest as a run event (before the run starts). */
export function stampSeedManifestIntake(
  storage: Pick<Store, 'event'>,
  runId: string,
  plane: SeedManifest,
): void {
  assertCanaryFree(plane)
  storage.event(
    runId,
    SEED_MANIFEST_INTAKE_EVENT,
    `Seed manifest intake (${plane.personas.length} personas, ${plane.objects.length} objects) at ` +
      '/kovo-shared/seed-manifest.json',
    { manifest: plane },
  )
}

/** The run's stamped seed manifest, or `null` when the scan had no `--seed-manifest`; a malformed stamp throws. */
export function readSeedManifestIntake(
  storage: Pick<Store, 'client'>,
  runId: string,
): SeedManifest | null {
  const row = storage.client
    .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`)
    .get(runId, SEED_MANIFEST_INTAKE_EVENT) as { detail?: string } | undefined
  if (row === undefined) return null
  const detail = z
    .strictObject({ manifest: planeManifestSchema })
    .safeParse(JSON.parse(row.detail ?? 'null') as unknown)
  if (!detail.success)
    throw new Error(`${SEED_MANIFEST_INTAKE_EVENT}: malformed seed manifest stamp for run ${runId}`)
  assertCanaryFree(detail.data.manifest)
  return detail.data.manifest
}
