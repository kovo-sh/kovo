/**
 * Seed generation admission: read a published `kovo seed apply` generation fail-closed and vault its verified personas
 * into a project (the one admission path for seeded personas; `scripts/cli.ts` `--seed-manifest` scans use it).
 *
 * The custody file `personas.json` must be a mode-`0600` regular file; every persona must be bound to exactly one scan
 * origin; the manifest must belong to the boot generation read LIVE from that origin's lab (never the generation's
 * own claim); custody and manifest must come from one apply. Each verified persona is vaulted with its live seeded
 * session (cookie jar, else one header), its private canaries and its host-attested DB-planted row handles; the
 * returned summaries carry handles, tenants and vault ids only, never a credential.
 */
import { createHash, randomUUID } from 'node:crypto'
import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import {
  type createPersona,
  type PersonaPlantedRow,
  type PersonaPrivilege,
  personaPlantedRow,
  personaPlatformScopeSchema,
} from '../../../domain/persona.ts'
import { labAssetOrigin, publicAssetOrigin } from '../../../domain/project-inputs.ts'
import { createProjectPersona } from '../../boundary/custody/vault.ts'
import { projectSeedManifestIntake } from '../../engine/coding-swarm/seed-manifest-intake.ts'
import type { SeedManifest } from '../../engine/coding-swarm/shared-plane-surface.ts'
import { assertLocalLabAllowed } from '../../runtime/lab/lab-runner-base.ts'
import {
  type AccountStanding,
  seedCustodyStandingSchema,
} from '../../runtime/lab/account-standing.ts'
import type { SeededPersonaSummary } from '../../runtime/lab/lab-runner-types.ts'
import { readSeedManifest } from '../../runtime/lab/lab-seed-orchestrator.ts'
import { SeedApplyDriftError } from '../../runtime/lab/seed-apply-drift.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import type { Store } from '../../store.ts'

/** The live session the vault replays for a seeded persona: its seeded cookie jar, else one resolved header. */
type SeededSessionCredential =
  | {
      readonly authKind: 'cookie'
      readonly secret: string
      readonly headers: Record<string, string>
    }
  | {
      readonly authKind: 'header'
      readonly headerName: string
      readonly secret: string
      readonly headers: Record<string, string>
    }

/** A verified seeded persona as the vault admits it (host custody; never leaves the server). */
type SeededPersonaConfig = SeededSessionCredential & {
  readonly handle: string
  readonly roleLabel: string
  readonly tenantRef: string | null
  readonly privilege: PersonaPrivilege | null
  /** Custody-attested platform scope (`personas.json`; absent = `false`): the vault's canonical `superadmin`. */
  readonly platformScope: boolean
  readonly originAllowlist: string[]
  readonly canaryMarkers: string[]
  readonly plantedRows: PersonaPlantedRow[]
}

/** A seed origin admitted under the scan environment (the local-lab consent gate runs first for a local lab). */
function seededOrigin(raw: string, localLab: boolean): string {
  if (localLab) assertLocalLabAllowed('local-lab')
  return (localLab ? labAssetOrigin : publicAssetOrigin).parse(raw)
}

/**
 * Live boot generation of the lab serving a seeded origin, read independently of the published generation (production:
 * the Docker container publishing the origin, `observeSeedOriginBootGeneration`); a restarted lab yields a new id.
 */
export type CliSeedBootObserver = (origin: string) => Promise<string>

/** A verified `kovo seed apply` generation, staged for single-`runId` admission (vault + scope + lab provisioning). */
export interface CliSeedGeneration {
  readonly bootGenerationId: string
  readonly personas: ReadonlyArray<{
    readonly config: SeededPersonaConfig
    readonly summary: SeededPersonaSummary
  }>
  /** Who belongs to which organisation, as the apply read it after seeding (host custody; never in the manifest). */
  readonly standing: AccountStanding
  /** The verified manifest's canary-free plane projection; stamped on the run, published as `/kovo-shared/seed-manifest.json`. */
  readonly manifest: SeedManifest
}

/** `personas.json` custody bytes: opened `O_NOFOLLOW` (a symlink fails), then a regular file of exactly mode 0600. */
function readSeedCustodyFile(custodyPath: string): string {
  let fd: number
  try {
    fd = openSync(custodyPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'open failed'
    throw new Error(
      `--seed-manifest: ${custodyPath} must be a regular file with mode 0600 (${code}).`,
    )
  }
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600)
      throw new Error(`--seed-manifest: ${custodyPath} must be a regular file with mode 0600.`)
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

const dbPlantedCanaryEnvelope = z.looseObject({
  provenance: z.literal('db_plant'),
  ownerHandle: z.string(),
  canary: z.string(),
})

const seedCustodySchema = z.object({
  bootGenerationId: z.string().min(1),
  recipeSha256: z.string(),
  personas: z.array(
    z.object({
      handle: z.string().min(1),
      origin: z.string().min(1),
      platformScope: personaPlatformScopeSchema,
      cookies: z.array(z.object({ name: z.string(), value: z.string() })),
      headers: z.record(z.string(), z.string()),
    }),
  ),
  // A DB-planted canary must carry its host-attested row handle (fail closed otherwise); recipe canaries carry a slug.
  canaries: z.array(
    z.union([
      dbPlantedCanaryEnvelope.transform(dbPlantedCanaryRow),
      z.object({ slug: z.string(), ownerHandle: z.string(), canary: z.string() }),
    ]),
  ),
  standing: seedCustodyStandingSchema,
})

/**
 * C106 W1: a DB-planted custody canary's row handle rides WHOLE into the vault: everything beside the canary envelope
 * (`provenance`, `ownerHandle`, the informational `tenant`, `canary`) is the row, parsed strictly by the domain
 * `personaPlantedRow` (the lossless `PlantedRowCustody`, or a legacy `{ table, pk }`), so a partial row or a stray field
 * fails closed and no column / FK edge is ever dropped.
 */
function dbPlantedCanaryRow(
  {
    provenance,
    ownerHandle,
    canary,
    tenant: _tenant,
    ...row
  }: z.infer<typeof dbPlantedCanaryEnvelope>,
  ctx: z.RefinementCtx,
) {
  const parsed = personaPlantedRow.safeParse({ plaintext: canary, ...row })
  if (parsed.success) return { provenance, ownerHandle, canary, row: parsed.data }
  ctx.addIssue({
    code: 'custom',
    message: `malformed DB-planted row handle: ${parsed.error.message}`,
  })
  return z.NEVER
}

/** The live session the vault replays: the seeded cookie jar, else the first (sorted) resolved header. */
function seededSessionCredential(
  handle: string,
  cookies: ReadonlyArray<{ name: string; value: string }>,
  headers: Readonly<Record<string, string>>,
): SeededSessionCredential {
  if (cookies.length > 0)
    return {
      authKind: 'cookie',
      secret: cookies.map(c => `${c.name}=${c.value}`).join('; '),
      headers: { ...headers },
    }
  const [first, ...rest] = Object.entries(headers).sort(([a], [b]) => a.localeCompare(b))
  if (!first)
    throw new Error(
      `--seed-manifest: persona "${handle}" has no seeded cookie jar or header session.`,
    )
  return {
    authKind: 'header',
    headerName: first[0],
    secret: first[1],
    headers: Object.fromEntries(rest),
  }
}

/**
 * Read a published generation fail-closed: `personas.json` must be a 0600 regular file, every persona must be bound
 * to one scan origin, the manifest must belong to the boot generation `observeBoot` reads LIVE from that origin's lab
 * (`readSeedManifest`; never the generation's own claim), custody and manifest must come from one apply, and an
 * optional recipe must match the seeded `recipeSha256`. Returns 100% of the manifest's verified personas or throws.
 */
export async function loadCliSeedGeneration(input: {
  dir: string
  recipePath?: string
  observeBoot: CliSeedBootObserver
  origins: readonly string[]
  localLab: boolean
}): Promise<CliSeedGeneration> {
  const custodyPath = join(input.dir, 'personas.json')
  const custody = seedCustodySchema.parse(JSON.parse(readSeedCustodyFile(custodyPath)) as unknown)
  const originOf = new Map(
    custody.personas.map(p => {
      const origin = seededOrigin(p.origin, input.localLab)
      if (!input.origins.includes(origin))
        throw new Error(
          `--seed-manifest: persona "${p.handle}" was seeded against ${origin}, which is not a scan --origin.`,
        )
      return [p.handle, origin] as const
    }),
  )
  const [labOrigin, ...otherOrigins] = [...new Set(originOf.values())]
  if (labOrigin === undefined || otherOrigins.length > 0)
    throw new Error('--seed-manifest: a generation must be seeded against exactly one lab origin.')
  const read = await readSeedManifest(input.dir, await input.observeBoot(labOrigin))
  const manifest = unwrapOrThrow(read, drift => new SeedApplyDriftError(drift))
  if (
    manifest.recipeSha256 !== custody.recipeSha256 ||
    manifest.bootGenerationId !== custody.bootGenerationId
  )
    throw new Error(
      '--seed-manifest: personas.json and seed-manifest.json come from different seed applies.',
    )
  if (input.recipePath) {
    const recipeSha256 = createHash('sha256').update(readFileSync(input.recipePath)).digest('hex')
    if (recipeSha256 !== manifest.recipeSha256)
      throw new Error(
        '--seed-recipe: the --seed-manifest generation was seeded from another recipe.',
      )
  }
  const custodyOf = new Map(custody.personas.map(p => [p.handle, p]))
  const personas = manifest.personas.map(m => {
    const held = custodyOf.get(m.handle)
    if (!held)
      throw new Error(
        `--seed-manifest: verified persona "${m.handle}" has no custody entry in personas.json.`,
      )
    const config: SeededPersonaConfig = {
      handle: m.handle,
      roleLabel: m.roleLabel,
      tenantRef: m.tenantRef,
      privilege: m.privilege,
      platformScope: held.platformScope ?? false,
      originAllowlist: [labOrigin],
      canaryMarkers: custody.canaries.filter(c => c.ownerHandle === m.handle).map(c => c.canary),
      plantedRows: custody.canaries.flatMap(c =>
        'row' in c && c.ownerHandle === m.handle ? [c.row] : [],
      ),
      ...seededSessionCredential(m.handle, held.cookies, held.headers),
    }
    const summary: SeededPersonaSummary = {
      handle: m.handle,
      roleLabel: m.roleLabel,
      authKind: config.authKind,
      tenantRef: m.tenantRef,
      privilege: m.privilege,
    }
    return { config, summary }
  })
  return {
    bootGenerationId: manifest.bootGenerationId,
    personas,
    standing: custody.standing,
    manifest: projectSeedManifestIntake(manifest),
  }
}

/** Vault every seeded persona into the project; the returned summaries carry the vault ids for the run scope. */
export function admitCliSeedPersonas(
  storage: Store,
  projectId: string,
  generation: CliSeedGeneration,
): SeededPersonaSummary[] {
  return generation.personas.map(({ config, summary }) => {
    const created = createProjectPersona(
      storage,
      seededPersonaCreateInput(config, projectId),
      config.headers,
      undefined,
      config.plantedRows,
    )
    return { ...summary, personaId: created.id }
  })
}

/** The vault create input of a seeded persona (a static session credential: no login config). */
function seededPersonaCreateInput(
  config: SeededPersonaConfig,
  projectId: string,
): z.output<typeof createPersona> {
  const base = {
    requestId: randomUUID(),
    projectId,
    handle: config.handle,
    roleLabel: config.roleLabel,
    tenantRef: config.tenantRef,
    privilege: config.privilege,
    platformScope: config.platformScope,
    originAllowlist: config.originAllowlist,
    secret: config.secret,
    canaryMarkers: config.canaryMarkers,
  }
  return config.authKind === 'header'
    ? { ...base, authKind: 'header', headerName: config.headerName }
    : { ...base, authKind: 'cookie' }
}
