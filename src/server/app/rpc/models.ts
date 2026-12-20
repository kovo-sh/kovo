/** RPC handlers for the model-profile failover pool (`src/actions.ts` model server functions). */
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import {
  DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS,
  type CodeAuditorBackendSettings,
  type CodeAuditorBackendState,
} from '../../../shared/code-auditor-settings.ts'
import type {
  modelSaveInput,
  providerRemoveInput,
  providerRotateKeyInput,
  providerSaveInput,
} from '../../../domain.ts'
import { failoverPriorities } from '../../../model-pool-presets.ts'
import {
  checkModelConnection,
  deleteModelProfile,
  listModelProfiles,
  saveModelProfile,
  setModelProfileEnabled,
} from '../../runtime/llm/model-settings.ts'
import { listModelProviders, removeModelProvider } from '../../runtime/llm/model-providers.ts'
import {
  rotateProviderKeyCheckingKey,
  saveProviderCheckingKey,
} from '../../runtime/llm/provider-key-check.ts'
import { writeStoreSetting } from '../../storage/repos/telemetry-settings.ts'
import {
  CODE_AUDITOR_BACKEND_SETTING,
  readCodeAuditorBackendSetting,
} from '../../engine/code-auditor-backend.ts'
import * as tables from '../../storage/schema.ts'
import { recordModelConfiguredTelemetry } from '../../orchestration/telemetry/telemetry-hooks.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'

/**
 * Validated wire payload: a model on a named provider (`providerId`), or the endpoint + key shape that finds or creates
 * the provider. Auto-limit fields stay absent so the runtime derives them per model.
 */
type ModelSaveWire = z.output<typeof modelSaveInput>

function listModels() {
  return listModelProfiles()
}

async function testModel({ execution }: ActionContext, data: ModelSaveWire) {
  const result = await checkModelConnection(data)
  if (data.id) execution().wake()
  return result
}

async function saveModel({ store, execution }: ActionContext, data: ModelSaveWire) {
  const result = await saveModelProfile(data)
  const saved = listModelProfiles(store()).find(profile => profile.id === result.id)
  if (saved?.enabled) recordModelConfiguredTelemetry(store(), saved)
  execution().wake()
  return result
}

// --- Providers: one API key per provider, shared by every model on it ---

function listProviders({ store }: Pick<ActionContext, 'store'>) {
  return listModelProviders(store())
}

async function saveProvider({ store, execution }: ActionContext, data: z.output<typeof providerSaveInput>) {
  const result = await saveProviderCheckingKey(data, store())
  execution().wake()
  return result
}

async function rotateProviderKey(
  { store, execution }: ActionContext,
  data: z.output<typeof providerRotateKeyInput>,
) {
  const result = await rotateProviderKeyCheckingKey(data, store())
  execution().wake()
  return result
}

function removeProvider({ store }: Pick<ActionContext, 'store'>, data: z.output<typeof providerRemoveInput>) {
  return removeModelProvider(data, store())
}

function toggleModelProfile({ execution }: ActionContext, data: { profileId: string; enabled: boolean }) {
  const result = setModelProfileEnabled(data.profileId, data.enabled)
  execution().wake()
  return result
}

function removeModelProfile(data: { profileId: string }) {
  return deleteModelProfile(data.profileId)
}

/**
 * Persist an explicit failover order. Priorities are rewritten in steps of 10 and
 * descending (the pool tries the highest priority first): rank 1 (Primary) of N
 * gets N×10, the last fallback gets 10. The order must name every profile in the
 * workspace exactly once, so a stale tab can never silently drop a profile.
 */
/** Query deps are injected so callers (and tests) supply the drizzle table + operators explicitly. */
export interface ModelProfileOrderDeps {
  modelProfiles: typeof tables.modelProfiles
  and: typeof and
  eq: typeof eq
}

export function setModelProfilePrioritiesInStore(order: readonly string[], storage: Store, deps: ModelProfileOrderDeps) {
  const { modelProfiles } = deps
  const rows = storage.db.select({ id: modelProfiles.id }).from(modelProfiles)
    .where(deps.eq(modelProfiles.workspaceId, storage.workspace.id)).all()
  const known = new Set(rows.map(row => row.id))
  // A duplicate id would pass a length + membership check while leaving another profile unranked.
  const named = new Set(order)
  if (named.size !== order.length || order.length !== known.size || order.some(profileId => !known.has(profileId))) {
    throw new Error('The model pool changed since this page loaded. Reload settings and try again.')
  }
  const priorities = failoverPriorities(order.length)
  const now = Date.now()
  storage.transaction(() => {
    order.forEach((profileId, index) => {
      storage.db.update(modelProfiles)
        .set({ priority: priorities[index]!, updatedAt: now })
        .where(deps.and(deps.eq(modelProfiles.id, profileId), deps.eq(modelProfiles.workspaceId, storage.workspace.id)))
        .run()
    })
  })
  return { ok: true as const, priorities: order.map((profileId, index) => ({ id: profileId, priority: priorities[index]! })) }
}

function setModelProfilePriorities({ store, execution }: ActionContext, data: { order: string[] }) {
  const result = setModelProfilePrioritiesInStore(data.order, store(), { modelProfiles: tables.modelProfiles, and, eq })
  execution().wake()
  return result
}

// --- Dual-Role Code Auditor backend (Settings → Code Auditor backend) ---

/** The stored backend; an unreadable / stale value surfaces as an error instead of silently becoming the default. */
function readCodeAuditorBackend(storage: Store): CodeAuditorBackendSettings {
  const read = readCodeAuditorBackendSetting(storage)
  if (read.status === 'absent') return DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS
  if (read.status === 'invalid') throw new Error('The saved Code Auditor backend is invalid. Choose a backend and save again.')
  return read.settings
}

function codeAuditorBackendState({ store }: Pick<ActionContext, 'store'>): CodeAuditorBackendState {
  return { settings: readCodeAuditorBackend(store()) }
}

function saveCodeAuditorBackend({ store }: ActionContext, data: CodeAuditorBackendSettings): CodeAuditorBackendState {
  if (data.kind === 'profile' && !listModelProfiles(store()).some(profile => profile.id === data.profileId)) {
    throw new Error('That model profile no longer exists. Reload settings and pick another profile.')
  }
  writeStoreSetting(store(), CODE_AUDITOR_BACKEND_SETTING, JSON.stringify(data))
  return codeAuditorBackendState({ store })
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const modelsRpc = Object.freeze({
  listModels,
  testModel,
  saveModel,
  toggleModelProfile,
  removeModelProfile,
  setModelProfilePriorities,
  listProviders,
  saveProvider,
  rotateProviderKey,
  removeProvider,
  codeAuditorBackendState,
  saveCodeAuditorBackend,
})
