/**
 * Model and key custody of every live eval: operator profile ROWS read through a `VACUUM INTO` copy, keys read in place
 * from the operator's `credentials/` dir and never copied, and the profiles a live eval may call: the locked model, or
 * those of the preset its `--model-preset` names.
 */
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { DEFAULT_PROVIDER, isOpenRouterOrigin } from '../../src/domain.ts'
import {
  CREDENTIALS_DIR_ENV,
  resolveCredentialsDir,
} from '../../src/server/runtime/llm/model-settings-credentials.ts'
import type {
  ModelProfileLoadResult,
  ResolvedModelProfile,
} from '../../src/server/runtime/llm/model-settings.ts'
import type { ModelProfileRow } from '../../src/server/storage/repos/model-profiles.ts'
import type { ModelProviderRow } from '../../src/server/storage/repos/model-providers.ts'
import {
  assertPresetKeys,
  type ModelPreset,
  ModelPresetError,
  readModelPreset,
  resolvePresetRows,
} from './model-presets.mts'

type SeedProfile = {
  readonly id: string
  readonly values: Omit<ModelProfileRow, 'id' | 'workspaceId'>
}

/** The provider row (endpoint, protocol, key's credential id) a seeded profile references; key health reset. */
type SeedProvider = {
  readonly id: ModelProviderRow['id']
  readonly values: Omit<ModelProviderRow, 'id' | 'workspaceId'>
}

/** Operator profile ROWS (never keys) plus the operator `credentials/` dir the scans read keys from in place. */
export interface ModelCustody {
  readonly credentialsDir: string
  readonly providers: readonly SeedProvider[]
  readonly profiles: readonly SeedProfile[]
}

/**
 * Read the operator store's enabled profile rows through a read-only `VACUUM INTO` copy under `scratchRoot` (a live
 * server may hold the store lock), removed at once. Keys stay in `KOVO_CREDENTIALS_DIR` when it is set, else in
 * `<dataDir>/credentials` (the scan's own resolver). Fails closed without that dir or any enabled profile.
 *
 * With `modelPreset`, the rows are that preset's profiles instead, enabled or not in the operator store, and it fails closed
 * unless each of them has a usable key file.
 */
export async function operatorModelCustody(
  dataDir: string,
  scratchRoot: string,
  { modelPreset = null }: { readonly modelPreset?: string | null } = {},
): Promise<ModelCustody> {
  const db = join(dataDir, 'kovo.sqlite')
  if (!existsSync(db))
    throw new Error(`operator data dir ${dataDir} has no kovo.sqlite (pass --data-dir)`)
  const { dir: credentialsDir } = resolveCredentialsDir(dataDir, process.env)
  if (!existsSync(credentialsDir))
    throw new Error(
      `operator data dir ${dataDir} has no credentials/ (pass --data-dir or set KOVO_CREDENTIALS_DIR)`,
    )
  const preset = modelPreset === null ? null : readModelPreset(dataDir, modelPreset)
  mkdirSync(scratchRoot, { recursive: true, mode: 0o700 })
  const copyDir = mkdtempSync(join(scratchRoot, 'operator-profiles-'))
  try {
    const src = new DatabaseSync(db, { readOnly: true })
    try {
      src.exec(`VACUUM INTO '${join(copyDir, 'kovo.sqlite').replaceAll("'", "''")}'`)
    } finally {
      src.close()
    }
    const { Store } = await import('../../src/server/store.ts')
    const copy = new Store(copyDir, { autoRecover: false })
    let rows: ModelProfileRow[]
    let providerRows: ModelProviderRow[]
    try {
      rows =
        preset === null
          ? copy.modelProfileRows.list({ enabledOnly: true })
          : presetRowsOf(preset, copy.modelProfileRows.list())
      providerRows = copy.modelProviderRows
        .list()
        .filter(provider => rows.some(row => row.providerId === provider.id))
    } finally {
      copy.close()
    }
    if (!rows.length) throw new Error(`operator store ${db} has no enabled model profile`)
    if (preset !== null) {
      const keys = new Map(providerRows.map(({ id, credentialId }) => [id, credentialId]))
      const members = rows.map(({ name, providerId }) => {
        const credentialId = keys.get(providerId)
        if (credentialId === undefined)
          throw new ModelPresetError(
            `model preset "${preset.name}": the provider of "${name}" is missing`,
          )
        return { name, credentialId }
      })
      assertPresetKeys(preset, members, credentialsDir)
    }
    const profiles = rows.map(({ id, workspaceId: _ws, ...values }) => ({
      id,
      values: { ...values, healthState: 'closed' as const, cooldownUntil: null, lastError: null },
    }))
    const providers = providerRows.map(({ id, workspaceId: _ws, ...values }) => ({
      id,
      values: { ...values, keyHealth: 'ok' as const, keyError: null, keyHealthAt: null },
    }))
    return { credentialsDir, providers, profiles }
  } finally {
    rmSync(copyDir, { recursive: true, force: true })
  }
}

const presetRowsOf = (preset: ModelPreset, rows: readonly ModelProfileRow[]): ModelProfileRow[] =>
  resolvePresetRows(preset, rows).map(row => ({ ...row, enabled: true }))

export async function seedScanStore(custody: ModelCustody, storeDir: string): Promise<void> {
  mkdirSync(storeDir, { recursive: true, mode: 0o700 })
  const { Store } = await import('../../src/server/store.ts')
  const store = new Store(storeDir, { autoRecover: false })
  try {
    for (const p of custody.providers) store.modelProviderRows.insert(p.id, p.values)
    for (const p of custody.profiles) store.modelProfileRows.insert(p.id, p.values)
  } finally {
    store.close()
  }
}

declare const lockedFlash: unique symbol

/** The operator's OpenRouter profile of `DEFAULT_PROVIDER.model`, minted only by {@link lockedFlashProfile}. */
export type LockedFlashProfile = ResolvedModelProfile & { readonly [lockedFlash]: true }

/** Whether a profile serves the locked model, wherever it is served from. Tier 2 is never reviewed by another. */
export const isLockedModel = ({ model }: Pick<ResolvedModelProfile, 'model'>): boolean =>
  model === DEFAULT_PROVIDER.model

const isLockedFlash = (p: ResolvedModelProfile): p is LockedFlashProfile =>
  isLockedModel(p) && isOpenRouterOrigin(new URL(p.endpoint).origin)

/**
 * The enabled profile, highest priority first, that serves the locked model through OpenRouter, with its key. Fails
 * closed with the reason each unreadable profile was skipped; another model is never used instead.
 */
export async function lockedFlashProfile(
  dataDir: string,
  scratchRoot: string,
): Promise<LockedFlashProfile> {
  const custody = await operatorModelCustody(dataDir, scratchRoot)
  const storeDir = mkdtempSync(join(scratchRoot, 'locked-flash-'))
  try {
    await seedScanStore(custody, storeDir)
    const { profiles, errors } = await loadProfiles(storeDir, custody.credentialsDir)
    const [locked] = profiles.filter(isLockedFlash).sort((a, b) => b.priority - a.priority)
    if (locked !== undefined) return locked
    const skipped = errors.length === 0 ? '' : ` (skipped: ${errors.join('; ')})`
    throw new Error(
      `operator data dir ${dataDir} has no usable OpenRouter profile of ${DEFAULT_PROVIDER.model}${skipped}`,
    )
  } finally {
    rmSync(storeDir, { recursive: true, force: true })
  }
}

/**
 * The profiles of a store seeded from a preset's custody, first choice first. Throws when one did not load: a scan would
 * silently go on without it, and the run would not be the preset it is named after.
 */
export function everyPresetProfile(
  { profiles, errors }: ModelProfileLoadResult,
  custody: ModelCustody,
  presetName: string,
): ResolvedModelProfile[] {
  if (errors.length > 0 || profiles.length !== custody.profiles.length)
    throw new ModelPresetError(
      `model preset "${presetName}" loaded ${profiles.length} of ${custody.profiles.length} profiles: ${errors.join('; ')}`,
    )
  return profiles.toSorted((a, b) => b.priority - a.priority)
}

/** Every profile of the preset with its key, first choice first, whatever the operator store has enabled. */
export async function presetProfiles(
  dataDir: string,
  scratchRoot: string,
  presetName: string,
): Promise<ResolvedModelProfile[]> {
  const custody = await operatorModelCustody(dataDir, scratchRoot, { modelPreset: presetName })
  const storeDir = mkdtempSync(join(scratchRoot, 'preset-'))
  try {
    await seedScanStore(custody, storeDir)
    return everyPresetProfile(
      await loadProfiles(storeDir, custody.credentialsDir),
      custody,
      presetName,
    )
  } finally {
    rmSync(storeDir, { recursive: true, force: true })
  }
}

/** The store's profiles with the keys of `credentialsDir`: the production loader only takes that dir from the env. */
async function loadProfiles(storeDir: string, credentialsDir: string) {
  const { Store } = await import('../../src/server/store.ts')
  const { inspectModelProfileLoad } = await import('../../src/server/runtime/llm/model-settings.ts')
  const store = new Store(storeDir, { autoRecover: false })
  const before = process.env[CREDENTIALS_DIR_ENV]
  try {
    process.env[CREDENTIALS_DIR_ENV] = credentialsDir // restored below before anything else can run: the load is sync
    return inspectModelProfileLoad(store)
  } finally {
    if (before === undefined) delete process.env[CREDENTIALS_DIR_ENV]
    else process.env[CREDENTIALS_DIR_ENV] = before
    store.close()
  }
}
