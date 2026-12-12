/**
 * c57 lab seed orchestrator: `applySeedRecipe` -> `verifySeededState` -> atomic generation publish.
 *
 * A generation is one directory bound to the lab's `bootGenerationId`, holding `personas.json` (host custody:
 * minted credentials, cookie jars, private canaries), `seed-manifest.json` (canary-free, no host-only telemetry), and
 * `ext-host-state.json` (the external-mock state). All three are staged `0600` in a sibling `0700` directory and
 * appear together through one `rename`, and only after the verification triad passed: any failure leaves zero files.
 * {@link readSeedManifest} rejects a manifest whose `bootGenerationId` is not the lab's current boot (stale seeds
 * fail closed). {@link rebuildLabWithPatch} is the one patch-rebuild path; it keeps seeded object ids valid across it.
 */
import { createHash, randomBytes } from 'node:crypto'
import { chmod, lstat, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve, sep } from 'node:path'
import { z } from 'zod'
import { personaAuthKinds, personaPrivileges } from '../../../domain/persona.ts'
import { collectRecipeRefs, containsHostMarkerLiteral } from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  type LabVolumeRestore,
  type LabVolumeSwap,
  remapSeedCaptureIds,
  snapshotAndRestoreLabVolume,
} from './lab-seed-reset.ts'
import {
  applySeedRecipe,
  interpolate,
  personaHeaders,
  type SeedApplyInput,
  type SeedApplyState,
  seedDrift,
} from './seed-apply.ts'
import {
  type ForeignReadAtSeed,
  type SeedForeignReadMode,
  type SeedVerifyReport,
  verifySeededState,
} from './seed-verify.ts'

const PERSONAS_FILE = 'personas.json'
const MANIFEST_FILE = 'seed-manifest.json'
const EXT_HOST_STATE_FILE = 'ext-host-state.json'

const manifestSchema = z.strictObject({
  version: z.literal(1),
  bootGenerationId: z.string().min(1),
  recipeSha256: z.string().regex(/^[0-9a-f]{64}$/),
  pin: z.json(),
  personas: z.array(
    z.strictObject({
      handle: z.string().min(1),
      roleLabel: z.string(),
      authKind: z.enum(personaAuthKinds),
      tenantRef: z.string().nullable(),
      privilege: z.enum(personaPrivileges).nullable(),
      principalId: z.string(),
    }),
  ),
  objects: z.array(
    z.strictObject({
      slug: z.string().min(1),
      visibility: z.enum(['private', 'shared']),
      ownerHandle: z.string().min(1),
      audience: z.array(z.string()),
      uses: z.int().positive().nullable(),
      readback: z.strictObject({ as: z.string(), method: z.string(), path: z.string() }),
    }),
  ),
  counters: z.record(z.string(), z.number()),
})

/** Published, canary-free `seed-manifest.json`. */
export type SeedManifest = z.infer<typeof manifestSchema>

export interface LabSeedGenerationInput extends SeedApplyInput {
  /** Boot generation of the running lab; the published manifest is bound to it. */
  readonly bootGenerationId: string
  /** Generation directory to publish (must not exist yet). */
  readonly generationDir: string
  /** Where `extHost` persists its state (outside `generationDir`); copied into the generation on publish. */
  readonly extHostStatePath: string
  readonly foreignRead: SeedForeignReadMode
}

export interface LabSeedGeneration {
  readonly generationDir: string
  readonly manifest: SeedManifest
  /** Apply + verify counters (also published in the manifest). */
  readonly counters: Readonly<Record<string, number>>
  /** In-memory only: live captures (object ids, principals) for the re-apply id remap. */
  readonly captures: ReadonlyMap<string, string>
  /** In-memory only: sha256 fingerprint of the apply key, so a re-apply can prove it reused the same key. */
  readonly applyKeyFingerprint: string
  /** Host-only telemetry; never written to the published generation. */
  readonly hostTelemetry: { readonly foreignReadAtSeed: readonly ForeignReadAtSeed[] }
}

async function pathExists(path: string): Promise<boolean> {
  return lstat(path).then(
    () => true,
    (err: NodeJS.ErrnoException) => (err.code === 'ENOENT' ? false : Promise.reject(err)),
  )
}

function applyKeyFingerprint(applyKey: string): string {
  return createHash('sha256').update(`kovo-seed-apply-key/v1\0${applyKey}`).digest('hex')
}

function principalOf(report: SeedVerifyReport, handle: string): string {
  const principal = report.principals.get(handle)
  if (principal === undefined)
    throw seedDrift(
      'whoami',
      'CAPTURE_UNRESOLVED',
      `$.personas[${handle}]`,
      'persona has no verified principal',
    )
  return principal
}

function buildManifest(
  state: SeedApplyState,
  report: SeedVerifyReport,
  bootGenerationId: string,
): SeedManifest {
  const manifest: SeedManifest = {
    version: 1,
    bootGenerationId,
    recipeSha256: state.recipeSha256,
    pin: state.recipe.pin,
    personas: state.recipe.personas.map(p => ({
      handle: p.handle,
      roleLabel: p.roleLabel,
      authKind: p.authKind,
      tenantRef: p.tenantRef,
      privilege: p.privilege,
      principalId: principalOf(report, p.handle),
    })),
    objects: state.recipe.objects.map((o, i) => ({
      slug: o.slug,
      visibility: o.visibility,
      ownerHandle: o.ownerHandle,
      audience: o.visibility === 'shared' ? o.audience : [],
      uses: o.uses ?? null,
      readback: {
        as: o.readback.as,
        method: o.readback.method,
        path: interpolate(
          state,
          o.readback.path,
          `$.objects[${i}].readback.path`,
          'owner_readback',
        ),
      },
    })),
    counters: { ...state.counters, ...report.counters },
  }
  if (containsHostMarkerLiteral(manifest))
    throw seedDrift(
      'secret_leak',
      'MANIFEST_MARKER_LEAK',
      '$manifest',
      'a host marker would reach seed-manifest.json',
    )
  return manifest
}

/** Host-custody `personas.json`: minted credentials, live jars/headers, and the private canary ledger. */
function buildPersonasFile(
  state: SeedApplyState,
  report: SeedVerifyReport,
  bootGenerationId: string,
): unknown {
  const owners = new Map(state.recipe.objects.map(o => [o.slug, o.ownerHandle]))
  const canaries = new Map<
    string,
    { tenant: string; slug: string; ownerHandle: string; canary: string }
  >()
  for (const { ref } of collectRecipeRefs(state.recipe)) {
    if (ref.kind !== 'mint' || ref.mint.kind !== 'canary' || canaries.has(ref.raw)) continue
    const { tenant, slug } = ref.mint
    const canary = state.minted.get(ref.raw)
    const ownerHandle = owners.get(slug)
    if (canary === undefined || ownerHandle === undefined)
      throw seedDrift(
        'canary_partition',
        'REF_UNRESOLVED',
        '$personas.canaries',
        `canary ${slug} was not minted`,
      )
    canaries.set(ref.raw, { tenant, slug, ownerHandle, canary })
  }
  return {
    version: 1,
    bootGenerationId,
    recipeSha256: state.recipeSha256,
    personas: state.recipe.personas.map(p => ({
      handle: p.handle,
      roleLabel: p.roleLabel,
      authKind: p.authKind,
      tenantRef: p.tenantRef,
      privilege: p.privilege,
      principalId: principalOf(report, p.handle),
      origin: state.baseOrigin,
      cookies: [...(state.jars.get(p.handle) ?? new Map<string, string>())].map(
        ([name, value]) => ({
          name,
          value,
        }),
      ),
      headers: personaHeaders(state, p.handle, 'strict', 'whoami'),
      secret: state.minted.get(`$ref(mint:secret:${p.handle})`) ?? null,
      email: state.minted.get(`$ref(mint:email:${p.handle})`) ?? null,
    })),
    canaries: [...canaries.values()],
  }
}

/** Stages every file `0600` in a `0700` sibling directory, then publishes the whole generation with one rename. */
async function publishGeneration(
  dir: string,
  files: ReadonlyArray<readonly [string, string | Buffer]>,
): Promise<void> {
  if (await pathExists(dir))
    throw seedDrift('pin', 'GENERATION_EXISTS', dir, 'generation already published')
  await mkdir(dirname(dir), { recursive: true, mode: 0o700 })
  const staging = `${dir}.staging-${randomBytes(6).toString('hex')}`
  await mkdir(staging, { mode: 0o700 })
  try {
    for (const [name, bytes] of files) {
      const path = join(staging, name)
      await writeFile(path, bytes, { mode: 0o600, flag: 'wx' })
      await chmod(path, 0o600)
    }
    await rename(staging, dir)
  } catch (err) {
    await rm(staging, { recursive: true, force: true })
    throw err
  }
}

/** Reads a published manifest; a manifest from another boot generation fails closed. */
export async function readSeedManifest(
  generationDir: string,
  bootGenerationId: string,
): Promise<SeedManifest> {
  const text = await readFile(join(generationDir, MANIFEST_FILE), 'utf8')
  const manifest = manifestSchema.parse(JSON.parse(text) as unknown)
  if (manifest.bootGenerationId !== bootGenerationId)
    throw seedDrift(
      'pin',
      'GENERATION_MISMATCH',
      generationDir,
      'seed manifest belongs to a different lab boot',
    )
  return manifest
}

/** Apply -> verify -> atomic publish. Throws typed `SEED_RECIPE_DRIFT` with zero files written on any failure. */
export async function runLabSeedGeneration(
  input: LabSeedGenerationInput,
): Promise<LabSeedGeneration> {
  const generationDir = resolve(input.generationDir)
  if (resolve(input.extHostStatePath).startsWith(`${generationDir}${sep}`))
    throw new Error('lab seed: extHostStatePath must live outside the generation directory')
  if (await pathExists(generationDir))
    throw seedDrift('pin', 'GENERATION_EXISTS', generationDir, 'generation already published')
  const state = await applySeedRecipe(input)
  const report = await verifySeededState(state, input.foreignRead)
  const manifest = buildManifest(state, report, input.bootGenerationId)
  const personas = buildPersonasFile(state, report, input.bootGenerationId)
  await input.extHost.persist()
  const extHostState = await readFile(input.extHostStatePath)
  await publishGeneration(generationDir, [
    [PERSONAS_FILE, JSON.stringify(personas)],
    [MANIFEST_FILE, JSON.stringify(manifest)],
    [EXT_HOST_STATE_FILE, extHostState],
  ])
  return {
    generationDir,
    manifest: await readSeedManifest(generationDir, input.bootGenerationId),
    counters: manifest.counters,
    captures: new Map(state.captures),
    applyKeyFingerprint: applyKeyFingerprint(input.applyKey),
    hostTelemetry: { foreignReadAtSeed: report.hostOnly.foreignReadAtSeed },
  }
}

/**
 * Docker named-volume swap (named volumes are not host directories, so the snapshot is a docker-native clone). The
 * run's first patch rebuild freezes the live volume as the baseline; every patched container boots on a fresh clone of
 * that baseline, so a Gate-6 rollback never inherits a trial's dirty writes. A failed swap discards the clone and
 * resumes the previous container on its own volume.
 */
export interface LabVolumeCloneSwap {
  /** Volume the previous (still running) container mounts. */
  readonly liveVolume: string
  /** Frozen pre-patch volume; `null` on the run's first patch rebuild (the live volume becomes the baseline). */
  readonly baselineVolume: string | null
  /** Stops the previous container (sole writer of `liveVolume`). */
  quiesce(): Promise<void>
  /** Creates a fresh volume holding a copy of `baseline`; removes its own partial volume on failure. */
  cloneVolume(baseline: string): Promise<string>
  /** Boots the patched container on `volume`; removes its own container on failure. */
  rebuild(volume: string): Promise<void>
  /** Restarts the previous container on `liveVolume` (failed-swap rollback). */
  resume(): Promise<void>
  /** Removes the previous (stopped) container after a successful swap, so its trial volume can be discarded. */
  retirePrevious(): Promise<void>
  /** Removes a volume no container mounts any more. */
  removeVolume(volume: string): Promise<void>
}

export type LabPatchRebuildPlan =
  | { readonly kind: 'volume_snapshot'; readonly swap: LabVolumeSwap }
  | { readonly kind: 'volume_clone'; readonly swap: LabVolumeCloneSwap }
  | {
      readonly kind: 'recipe_reapply'
      readonly previous: LabSeedGeneration
      /** Re-seed of the patched lab; must reuse the previous apply key. */
      readonly next: LabSeedGenerationInput
      rebuild(): Promise<void>
    }
  | {
      /** No re-appliable seed generation is bound: `tmpfs` state resets with its container, `none` holds no state. */
      readonly kind: 'container_swap'
      readonly data: 'tmpfs' | 'none'
      rebuild(): Promise<void>
    }

export type LabPatchRebuildOutcome =
  | { readonly kind: 'volume_restored'; readonly restore: LabVolumeRestore }
  | {
      readonly kind: 'volume_cloned'
      readonly baselineVolume: string
      /** Volume the patched container mounts. */
      readonly volume: string
      /** Previous trial volume removed by this swap (`null` when the previous volume is the baseline). */
      readonly discardedVolume: string | null
    }
  | {
      readonly kind: 'recipe_reapplied'
      readonly generation: LabSeedGeneration
      /** `old captured value -> new captured value` for Verify-Fix exchange rewriting. */
      readonly idRemap: ReadonlyMap<string, string>
    }
  | { readonly kind: 'state_reset' }
  | { readonly kind: 'stateless' }

function rollbackError(original: unknown, cleanup: readonly unknown[]): unknown {
  if (cleanup.length === 0) return original
  const reason = (err: unknown): string => (err instanceof Error ? err.message : String(err))
  return new AggregateError(
    [original, ...cleanup],
    `lab patch rebuild failed (${reason(original)}) and its rollback also failed: ${cleanup.map(reason).join('; ')}`,
  )
}

async function swapOnBaselineClone(
  swap: LabVolumeCloneSwap,
): Promise<LabPatchRebuildOutcome & { readonly kind: 'volume_cloned' }> {
  const baselineVolume = swap.baselineVolume ?? swap.liveVolume
  let clone: string | null = null
  try {
    await swap.quiesce()
    clone = await swap.cloneVolume(baselineVolume)
    await swap.rebuild(clone)
  } catch (err) {
    const cleanup: unknown[] = []
    if (clone !== null) await swap.removeVolume(clone).catch((e: unknown) => cleanup.push(e))
    await swap.resume().catch((e: unknown) => cleanup.push(e))
    throw rollbackError(err, cleanup)
  }
  await swap.retirePrevious()
  const discardedVolume = swap.liveVolume === baselineVolume ? null : swap.liveVolume
  if (discardedVolume !== null) await swap.removeVolume(discardedVolume)
  return { kind: 'volume_cloned', baselineVolume, volume: clone, discardedVolume }
}

/**
 * The one patch-rebuild path (`LabRunner.rebuildWithPatch` and seed re-apply callers): host-directory volume
 * snapshot/restore, docker named-volume baseline clone, explicit typed recipe re-apply, or a bare container swap.
 */
export async function rebuildLabWithPatch(
  plan: LabPatchRebuildPlan,
): Promise<LabPatchRebuildOutcome> {
  switch (plan.kind) {
    case 'volume_snapshot':
      return { kind: 'volume_restored', restore: await snapshotAndRestoreLabVolume(plan.swap) }
    case 'volume_clone':
      return swapOnBaselineClone(plan.swap)
    case 'recipe_reapply': {
      if (applyKeyFingerprint(plan.next.applyKey) !== plan.previous.applyKeyFingerprint)
        throw new Error('lab seed: recipe re-apply must reuse the previous apply key')
      await plan.rebuild()
      const generation = await runLabSeedGeneration(plan.next)
      return {
        kind: 'recipe_reapplied',
        generation,
        idRemap: remapSeedCaptureIds(plan.previous.captures, generation.captures),
      }
    }
    case 'container_swap':
      await plan.rebuild()
      return { kind: plan.data === 'tmpfs' ? 'state_reset' : 'stateless' }
    default:
      return assertNever(plan, 'Unhandled lab patch rebuild plan')
  }
}
