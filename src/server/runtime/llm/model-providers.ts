/**
 * Model providers own the API key (decision PROVIDER-KEYS a): one `model_providers` row per provider account holds the
 * endpoint, the wire protocol and the one key file (`credentials/model-<uuid>`, mode 0600, pinned to the
 * `(endpoint, protocol)` pair). Model profiles reference a provider, so a second model on the same provider never asks
 * for the key again, and rotating the key once updates every model that uses it.
 */
import { randomUUID } from 'node:crypto'
import { join, resolve } from 'node:path'
import type { z } from 'zod'
import {
  providerRemoveInput,
  providerRotateKeyInput,
  providerSaveInput,
  type ProviderKeyCheck,
  type ProviderKeyHealth,
  type ProviderProtocol,
  type PublicModelProvider,
} from '../../../domain.ts'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import {
  assertNotSymlinkIfExists,
  assertSafeCredentialId,
  credentialPathInDir,
  readCredentialKey,
} from '../../core/fs/credential-file.ts'
import { writeFileDurable } from '../../core/fs/durable-file.ts'
import {
  newProviderAccountId,
  providerAccountIdText,
  readProviderAccountId,
  type ProviderAccountId,
} from '../../core/ids/provider-account-id.ts'
import { defaultStore } from '../../core/ports/storage-boundary-ports.ts'
import { redact } from '../../redact.ts'
import type { ModelProfileRow } from '../../storage/repos/model-profiles.ts'
import type { ModelProviderRow } from '../../storage/repos/model-providers.ts'
import type { Store } from '../../store.ts'
import {
  computeCredentialEndpointPin,
  ensureCredentialsDir,
  LOST_PIN,
  pinsEqual,
  readCredentialPinFromDir,
  readPinLedgerFromDir,
  removeCredentialArtifacts,
  resolveCredentialsDir,
  updatePinLedger,
  writeCredentialPin,
  type ResolvedCredentialsDir,
} from './model-settings-credentials.ts'
import type { ProviderFailureCode } from './retry-backoff.ts'

// --- Pinned key reads -------------------------------------------------------------------------------------------

/** Reads provider keys under one resolved credentials dir + pin ledger snapshot (one per profile-pool load). */
export interface ProviderKeyReader {
  read(provider: ModelProviderRow): string
}

/**
 * Open a key reader. Throws (fail closed) when the credentials dir or `KOVO_CREDENTIALS_DIR` override is a symlink,
 * mispermissioned or missing, or when the HMAC pin ledger is tampered.
 */
export function openProviderKeyReader(storage: Store): ProviderKeyReader {
  const credTarget = resolveCredentialsDir(storage.directory)
  const ledger = readPinLedgerFromDir(credTarget.dir)
  const localCredDir = resolve(kovoCredentialsDir(storage.directory))
  const localLedger =
    credTarget.isOverride && localCredDir !== credTarget.dir
      ? readPinLedgerFromDir(localCredDir)
      : null
  return { read: provider => readPinnedKey(storage, credTarget, ledger, localLedger, provider) }
}

const PIN_LOST =
  'Kovo no longer knows which provider this key is for. Enter it again in Settings > Providers.'
const pinnedElsewhere = (detail: string) =>
  `Stored API key is pinned to a different endpoint or protocol (${detail}). Re-enter the API key to continue.`

/**
 * M-15 / H-7: a stored key is bound to `(normalizedEndpoint, protocol)` and is never sent anywhere else. A legacy key
 * with neither `.pin` sidecar nor ledger entry is bound into the HMAC ledger on first observation (the local workspace
 * ledger under a read-only `KOVO_CREDENTIALS_DIR` override), so later SQLite tampering fails closed.
 */
function readPinnedKey(
  storage: Store,
  credTarget: ResolvedCredentialsDir,
  ledger: Map<string, string>,
  localLedger: Map<string, string> | null,
  provider: ModelProviderRow,
): string {
  const expectedPin = computeCredentialEndpointPin(provider.endpoint, provider.protocol)
  const safeId = assertSafeCredentialId(provider.credentialId)
  const pin = readCredentialPinFromDir(credTarget.dir, safeId)
  if (pin.kind === 'pinned') {
    if (!pinsEqual(pin.pinSha256, expectedPin)) throw new Error(pinnedElsewhere('pin mismatch'))
  } else {
    const ledgerPin = ledger.get(safeId)
    if (ledgerPin === LOST_PIN || (ledgerPin === undefined && pin.kind === 'lost'))
      throw new Error(PIN_LOST)
    if (ledgerPin !== undefined) {
      if (!pinsEqual(ledgerPin, expectedPin))
        throw new Error(pinnedElsewhere('pin ledger mismatch'))
    } else if (credTarget.isOverride) {
      // Read-only host-side override: never write to it. Validate the host credential, then bind it in this
      // workspace's own local ledger.
      credentialPathInDir(credTarget.dir, safeId)
      if (localLedger) {
        const localPin = localLedger.get(safeId)
        if (localPin !== undefined) {
          if (!pinsEqual(localPin, expectedPin))
            throw new Error(pinnedElsewhere('local workspace pin ledger mismatch'))
        } else {
          updatePinLedger(storage.directory, pins => {
            if (!pins.has(safeId)) pins.set(safeId, expectedPin)
          })
          localLedger.set(safeId, expectedPin)
        }
      }
    } else {
      credentialPathInDir(credTarget.dir, safeId)
      updatePinLedger(storage.directory, pins => {
        if (!pins.has(safeId)) pins.set(safeId, expectedPin)
      })
      ledger.set(safeId, expectedPin)
    }
  }
  return readCredentialKey(credTarget.dir, safeId)
}

/** The provider's stored key (pin-checked); throws when it cannot be read. */
function readStoredProviderKey(storage: Store, provider: ModelProviderRow): string {
  return openProviderKeyReader(storage).read(provider)
}

type StoredKeyRead =
  | { readonly kind: 'key'; readonly key: string }
  | { readonly kind: 'unreadable'; readonly reason: string }

function tryReadStoredProviderKey(storage: Store, provider: ModelProviderRow): StoredKeyRead {
  try {
    return { kind: 'key', key: readStoredProviderKey(storage, provider) }
  } catch (error) {
    return { kind: 'unreadable', reason: error instanceof Error ? error.message : String(error) }
  }
}

// --- Key file writes --------------------------------------------------------------------------------------------

interface MintedCredential {
  readonly credentialId: string
  /** Undo the mint when the row write that would reference it fails. */
  discard(): void
}

function mintProviderCredential(
  storage: Store,
  key: string,
  endpoint: string,
  protocol: ProviderProtocol,
): MintedCredential {
  const directory = ensureCredentialsDir(storage.directory)
  const credentialId = 'model-' + randomUUID()
  const path = join(directory, credentialId)
  assertNotSymlinkIfExists(path, 'credential')
  writeFileDurable(path, key)
  writeCredentialPin(storage.directory, credentialId, endpoint, protocol)
  return { credentialId, discard: () => removeCredentialArtifacts(storage.directory, credentialId) }
}

/** Unlink a replaced key file once no provider (in any workspace of this data dir) references it any more. */
function retireCredential(storage: Store, credentialId: string): void {
  const safeId = assertSafeCredentialId(credentialId)
  if (storage.modelProviderRows.credentialReferenced(safeId)) return
  removeCredentialArtifacts(storage.directory, safeId)
}

/**
 * Run `write` (row changes referencing `minted`) in one transaction; a failed write never leaves the new key file. The rows are on the
 * disk when it returns: the command line then deletes its own copy of the key, and the key file that was replaced goes.
 */
function commitWithCredential<T>(
  storage: Store,
  minted: MintedCredential | null,
  write: () => T,
): T {
  try {
    return storage.transaction(write, { durable: true })
  } catch (error) {
    if (!minted) throw error
    try {
      minted.discard()
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        'Saving the provider failed, and removing its new key file failed.',
      )
    }
    throw error
  }
}

const sameEndpoint = (
  provider: Pick<ModelProviderRow, 'endpoint' | 'protocol'>,
  endpoint: string,
  protocol: ProviderProtocol,
) =>
  pinsEqual(
    computeCredentialEndpointPin(provider.endpoint, provider.protocol),
    computeCredentialEndpointPin(endpoint, protocol),
  )

function providerNameForEndpoint(endpoint: string): string {
  try {
    return new URL(endpoint).host || endpoint
  } catch {
    return endpoint
  }
}

function uniqueProviderName(
  storage: Store,
  requested: string,
  excludeId: ProviderAccountId | null,
): string {
  const base = requested.trim().slice(0, 150)
  const taken = new Set(
    storage.modelProviderRows
      .listNames()
      .filter(row => row.id !== excludeId)
      .map(row => row.name.trim().toLowerCase()),
  )
  let name = base
  for (let n = 2; taken.has(name.toLowerCase()); n += 1) name = `${base} (${n})`
  return name
}

/**
 * Replace a provider's key (and optionally its name / endpoint / protocol); every model on it uses the new key. The
 * provider row is re-read at call time and again inside the transaction, so a plan made before an `await` never
 * retires a key file another save already swapped in (the key file retired is the one the committed row replaced).
 */
function replaceProviderKey(
  storage: Store,
  accountId: ProviderAccountId,
  nextOf: (current: ModelProviderRow) => {
    name: string
    endpoint: string
    protocol: ProviderProtocol
    key: string
  },
  writeAlso: () => void = () => {},
): void {
  const planned = nextOf(requireProvider(storage, accountId))
  const minted = mintProviderCredential(storage, planned.key, planned.endpoint, planned.protocol)
  const replaced = commitWithCredential(storage, minted, () => {
    // Re-read inside the transaction: the row this commit replaces, not a snapshot taken before an `await`.
    const current = requireProvider(storage, accountId)
    const next = nextOf(current)
    // The minted key file is pinned to the planned endpoint + protocol: never bind it to another host.
    if (next.endpoint !== planned.endpoint || next.protocol !== planned.protocol)
      throw new Error('That model provider changed while saving. Reload settings and try again.')
    storage.modelProviderRows.update(accountId, {
      name: next.name,
      endpoint: next.endpoint,
      protocol: next.protocol,
      credentialId: minted.credentialId,
      keyHealth: 'ok',
      keyError: null,
      keyHealthAt: null,
      updatedAt: Date.now(),
    })
    storage.modelProfileRows.resetHealthForProvider(accountId)
    writeAlso()
    return current.credentialId
  })
  retireCredential(storage, replaced)
}

// --- Provider target of a model save ----------------------------------------------------------------------------

/** How a model save found its provider (returned to the caller of `saveModel`). */
export type ProviderResolution =
  | { readonly kind: 'attached'; readonly providerId: string } // explicit `providerId`
  | { readonly kind: 'kept'; readonly providerId: string } // no key sent: the model's provider and stored key
  | { readonly kind: 'matched'; readonly providerId: string } // the key sent equals a provider's stored key
  | { readonly kind: 'rotated'; readonly providerId: string } // explicit rotate: the key replaced the provider's key
  | { readonly kind: 'created'; readonly providerId: string } // no provider on this endpoint + protocol holds the key

/**
 * What a model save names: a provider, a provider whose key it explicitly rotates, or the endpoint + key convenience
 * shape (which reuses the provider holding that exact key or creates one; it never replaces a stored key).
 */
export type ModelProviderRef =
  | { readonly kind: 'provider'; readonly providerId: ProviderAccountId }
  | { readonly kind: 'rotate'; readonly providerId: ProviderAccountId; readonly key: string }
  | {
      readonly kind: 'endpoint'
      readonly endpoint: string
      readonly protocol: ProviderProtocol
      readonly key: string
    }

/** A provider decision made before any write; `key` is the key the model will use (for the connection check). */
export type ProviderPlan =
  | {
      readonly kind: 'use'
      readonly resolution: 'attached' | 'kept' | 'matched'
      readonly provider: ModelProviderRow
      readonly key: string
    }
  | { readonly kind: 'rotate'; readonly provider: ModelProviderRow; readonly key: string }
  | {
      readonly kind: 'create'
      readonly endpoint: string
      readonly protocol: ProviderProtocol
      readonly key: string
    }

export function planModelProvider(
  storage: Store,
  ref: ModelProviderRef,
  existing: ModelProfileRow | undefined,
): ProviderPlan {
  if (ref.kind === 'provider' || ref.kind === 'rotate') {
    const provider = storage.modelProviderRows.find(ref.providerId)
    if (!provider)
      throw new Error('That model provider no longer exists. Reload settings and pick a provider.')
    if (ref.kind === 'provider')
      return {
        kind: 'use',
        resolution: 'attached',
        provider,
        key: readStoredProviderKey(storage, provider),
      }
    const stored = tryReadStoredProviderKey(storage, provider)
    if (stored.kind === 'key' && stored.key === ref.key)
      return { kind: 'use', resolution: 'matched', provider, key: ref.key }
    return { kind: 'rotate', provider, key: ref.key }
  }
  const current = existing ? storage.modelProviderRows.find(existing.providerId) : undefined
  if (current && !ref.key && sameEndpoint(current, ref.endpoint, ref.protocol))
    return {
      kind: 'use',
      resolution: 'kept',
      provider: current,
      key: readStoredProviderKey(storage, current),
    }
  if (!ref.key) {
    throw new Error(
      existing
        ? 'Changing a model profile endpoint or protocol requires re-entering the API key.'
        : 'API key is required when adding a new model profile.',
    )
  }
  const candidates = storage.modelProviderRows.findByEndpoint(ref.endpoint, ref.protocol)
  const holder = candidates.find(provider => {
    const stored = tryReadStoredProviderKey(storage, provider)
    return stored.kind === 'key' && stored.key === ref.key
  })
  if (holder) return { kind: 'use', resolution: 'matched', provider: holder, key: ref.key }
  // A key no provider on this endpoint holds is another account: a new provider, never a silent rotation.
  return { kind: 'create', endpoint: ref.endpoint, protocol: ref.protocol, key: ref.key }
}

/**
 * Apply a provider plan together with the profile row write (one transaction). A minted key file is removed again
 * when the write fails; a replaced key file is unlinked only after the commit.
 */
export function commitModelWithProvider(
  storage: Store,
  plan: ProviderPlan,
  writeProfile: (accountId: ProviderAccountId) => void,
): ProviderResolution {
  switch (plan.kind) {
    case 'use': {
      const { provider } = plan
      // M-15 lazy-pin: a legacy key without a `.pin` sidecar (its ledger pin was just verified) is pinned on save.
      const credentialsDir = kovoCredentialsDir(storage.directory)
      if (readCredentialPinFromDir(credentialsDir, provider.credentialId).kind !== 'pinned')
        writeCredentialPin(
          storage.directory,
          provider.credentialId,
          provider.endpoint,
          provider.protocol,
        )
      commitWithCredential(storage, null, () => writeProfile(provider.id))
      return { kind: plan.resolution, providerId: providerAccountIdText(provider.id) }
    }
    case 'rotate': {
      const { provider } = plan
      replaceProviderKey(
        storage,
        provider.id,
        current => ({ ...current, key: plan.key }),
        () => writeProfile(provider.id),
      )
      return { kind: 'rotated', providerId: providerAccountIdText(provider.id) }
    }
    case 'create': {
      const accountId = newProviderAccountId()
      const minted = mintProviderCredential(storage, plan.key, plan.endpoint, plan.protocol)
      commitWithCredential(storage, minted, () => {
        storage.modelProviderRows.insert(accountId, {
          name: uniqueProviderName(storage, providerNameForEndpoint(plan.endpoint), null),
          endpoint: plan.endpoint,
          protocol: plan.protocol,
          credentialId: minted.credentialId,
          updatedAt: Date.now(),
        })
        writeProfile(accountId)
      })
      return { kind: 'created', providerId: providerAccountIdText(accountId) }
    }
    default:
      return assertNeverPlan(plan)
  }
}

function assertNeverPlan(plan: never): never {
  throw new Error(`Unhandled provider plan: ${JSON.stringify(plan)}`)
}

// --- Provider key health ----------------------------------------------------------------------------------------

function keyHealthOf(storage: Store, row: ModelProviderRow): ProviderKeyHealth {
  const stored = tryReadStoredProviderKey(storage, row)
  if (stored.kind === 'unreadable') return { state: 'unreadable', error: stored.reason }
  if (row.keyHealth === 'ok') return { state: 'ok' }
  return { state: row.keyHealth, error: row.keyError ?? '', at: row.keyHealthAt ?? row.updatedAt }
}

function setProviderKeyHealth(
  storage: Store,
  accountId: ProviderAccountId,
  health: { state: 'ok' } | { state: 'rejected' | 'no_credit'; error: string },
): void {
  storage.modelProviderRows.setKeyHealth(
    accountId,
    health.state === 'ok'
      ? { keyHealth: 'ok', keyError: null, keyHealthAt: Date.now() }
      : {
          keyHealth: health.state,
          keyError: redact(health.error),
          keyHealthAt: Date.now(),
        },
  )
}

/**
 * Record a key-level failure (HTTP 401/403 `auth` -> `rejected`, HTTP 402 `quota` -> `no_credit`) on the provider of
 * the failing model, so it shows once per provider. Other failure kinds are model health and stay on the profile.
 */
export function recordProviderKeyFailure(
  storage: Store,
  profileId: string,
  kind: ProviderFailureCode | null,
  message: string,
): void {
  const profile = storage.modelProfileRows.find(profileId)
  if (profile) recordProviderKeyFailureOn(storage, profile.providerId, kind, message)
}

/** `recordProviderKeyFailure` for a provider whose stored key failed (the model sheet's connection test). */
export function recordProviderKeyFailureOn(
  storage: Store,
  accountId: ProviderAccountId,
  kind: ProviderFailureCode | null,
  message: string,
): void {
  const state = kind === 'auth' ? 'rejected' : kind === 'quota' ? 'no_credit' : null
  if (state === null || !storage.modelProviderRows.find(accountId)) return
  setProviderKeyHealth(storage, accountId, { state, error: message })
}

/** A successful call through the model proves the provider key works again. */
export function recordProviderKeySuccess(storage: Store, profileId: string): void {
  const profile = storage.modelProfileRows.find(profileId)
  if (!profile) return
  const provider = storage.modelProviderRows.find(profile.providerId)
  if (!provider || provider.keyHealth === 'ok') return
  setProviderKeyHealth(storage, provider.id, { state: 'ok' })
}

/**
 * Record the save-time key check (`provider-key-check.ts`) on the provider, only while it still holds the checked key
 * file (`credentialId`). `unchecked` (network failure, non-key status) records nothing new.
 */
export function recordProviderKeyCheck(
  storage: Store,
  accountId: ProviderAccountId,
  credentialId: string,
  check: ProviderKeyCheck,
): void {
  const provider = storage.modelProviderRows.find(accountId)
  if (!provider || provider.credentialId !== credentialId) return
  switch (check.kind) {
    case 'unchecked':
      return
    case 'ok':
      return setProviderKeyHealth(storage, accountId, { state: 'ok' })
    case 'rejected':
    case 'no_credit':
      return setProviderKeyHealth(storage, accountId, { state: check.kind, error: check.error })
  }
}

// --- Provider RPCs ----------------------------------------------------------------------------------------------

export function listModelProviders(storage: Store = defaultStore()): PublicModelProvider[] {
  const modelsByProvider = new Map<ProviderAccountId, Array<{ id: string; name: string }>>()
  for (const profile of storage.modelProfileRows.list()) {
    const models = modelsByProvider.get(profile.providerId) ?? []
    models.push({ id: profile.id, name: profile.name })
    modelsByProvider.set(profile.providerId, models)
  }
  return storage.modelProviderRows.list().map(row => ({
    id: providerAccountIdText(row.id),
    name: row.name,
    endpoint: row.endpoint,
    protocol: row.protocol,
    keyHealth: keyHealthOf(storage, row),
    models: modelsByProvider.get(row.id) ?? [],
    updatedAt: row.updatedAt,
  }))
}

export type ProviderSaveResult =
  | { readonly kind: 'created'; readonly providerId: string }
  | { readonly kind: 'renamed'; readonly providerId: string }
  | { readonly kind: 'rotated'; readonly providerId: string; readonly models: number }

function requireProvider(storage: Store, accountId: ProviderAccountId): ModelProviderRow {
  const provider = storage.modelProviderRows.find(accountId)
  if (!provider)
    throw new Error('That model provider no longer exists. Reload settings and try again.')
  return provider
}

/**
 * Create a provider (key required), or update one: a new key rotates it for every model on it, and moving it to
 * another endpoint or protocol requires a new key (a stored key is never sent to a different host).
 */
export function saveModelProvider(
  input: z.input<typeof providerSaveInput>,
  storage: Store = defaultStore(),
): ProviderSaveResult {
  const data = providerSaveInput.parse(input)
  if (!data.id) {
    const accountId = newProviderAccountId()
    const minted = mintProviderCredential(storage, data.key, data.endpoint, data.protocol)
    commitWithCredential(storage, minted, () =>
      storage.modelProviderRows.insert(accountId, {
        name: uniqueProviderName(storage, data.name, null),
        endpoint: data.endpoint,
        protocol: data.protocol,
        credentialId: minted.credentialId,
        updatedAt: Date.now(),
      }),
    )
    return { kind: 'created', providerId: providerAccountIdText(accountId) }
  }
  const provider = requireProvider(storage, readProviderAccountId(data.id))
  const name = uniqueProviderName(storage, data.name, provider.id)
  if (!data.key) {
    if (!sameEndpoint(provider, data.endpoint, data.protocol))
      throw new Error('Changing a provider endpoint or protocol requires re-entering the API key.')
    storage.modelProviderRows.update(provider.id, { name, updatedAt: Date.now() })
    return { kind: 'renamed', providerId: providerAccountIdText(provider.id) }
  }
  replaceProviderKey(storage, provider.id, () => ({
    name,
    endpoint: data.endpoint,
    protocol: data.protocol,
    key: data.key,
  }))
  return {
    kind: 'rotated',
    providerId: providerAccountIdText(provider.id),
    models: storage.modelProfileRows.listByProvider(provider.id).length,
  }
}

/** Rotate a provider key; every model on the provider uses the new key from its next call. */
export function rotateModelProviderKey(
  input: z.input<typeof providerRotateKeyInput>,
  storage: Store = defaultStore(),
): Extract<ProviderSaveResult, { kind: 'rotated' }> {
  const data = providerRotateKeyInput.parse(input)
  const provider = requireProvider(storage, readProviderAccountId(data.providerId))
  replaceProviderKey(storage, provider.id, current => ({ ...current, key: data.key }))
  return {
    kind: 'rotated',
    providerId: providerAccountIdText(provider.id),
    models: storage.modelProfileRows.listByProvider(provider.id).length,
  }
}

export type ProviderRemoveResult =
  | { readonly kind: 'removed'; readonly providerId: string }
  | {
      readonly kind: 'in_use'
      readonly providerId: string
      readonly models: readonly string[]
      readonly message: string
    }

/** Remove a provider and its key file; refused while any model uses it. */
export function removeModelProvider(
  input: z.input<typeof providerRemoveInput>,
  storage: Store = defaultStore(),
): ProviderRemoveResult {
  const data = providerRemoveInput.parse(input)
  const provider = requireProvider(storage, readProviderAccountId(data.providerId))
  const models = storage.modelProfileRows.listByProvider(provider.id).map(model => model.name)
  if (models.length > 0) {
    return {
      kind: 'in_use',
      providerId: providerAccountIdText(provider.id),
      models,
      message:
        `Provider "${provider.name}" is still used by ${models.length} model${models.length === 1 ? '' : 's'} ` +
        `(${models.join(', ')}). Move those models to another provider or delete them first.`,
    }
  }
  // Validate before the row goes, so a tampered identifier can never reach an unlink path.
  const credentialId = assertSafeCredentialId(provider.credentialId)
  storage.modelProviderRows.delete(provider.id)
  retireCredential(storage, credentialId)
  return { kind: 'removed', providerId: providerAccountIdText(provider.id) }
}
