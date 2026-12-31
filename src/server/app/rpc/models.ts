/** RPC handlers for the model-profile failover pool (`src/actions.ts` model server functions). */
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import { isOpenRouterEndpoint, knownProviders } from '../../../domain.ts'
import type {
  HostChoices,
  modelSaveInput,
  OpenRouterSignInTarget,
  providerRemoveInput,
  providerRotateKeyInput,
  providerSaveInput,
  SignedInKey,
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
import { readOpenRouterHostChoices } from '../../runtime/llm/openrouter-host-choices.ts'
import { createOpenRouterSignIn } from '../../runtime/llm/openrouter-sign-in.ts'
import {
  rotateProviderKeyCheckingKey,
  saveProviderCheckingKey,
} from '../../runtime/llm/provider-key-check.ts'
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

// --- OpenRouter: sign-in that makes a key, and the hosts left for a model ---

const openRouterSignIn = createOpenRouterSignIn()

/** Saves the key of a sign-in. It only ever goes to a provider at OpenRouter's own address. */
export async function saveSignedInKey(
  ctx: ActionContext,
  target: OpenRouterSignInTarget,
  key: string,
): Promise<SignedInKey> {
  if (target.kind === 'add') {
    const { name, endpoint } = knownProviders.find(known => isOpenRouterEndpoint(known.endpoint))!
    const saved = await saveProvider(ctx, { name, endpoint, protocol: target.protocol, key })
    if (saved.kind !== 'created') throw new Error('The key was not saved as a new provider.')
    return { providerId: saved.providerId, models: 0, keyCheck: saved.keyCheck }
  }
  const { providerId } = target
  const provider = listProviders(ctx).find(candidate => candidate.id === providerId)
  if (!provider || !isOpenRouterEndpoint(provider.endpoint))
    throw new Error('The provider this key was for is no longer an OpenRouter provider.')
  const { models, keyCheck } = await rotateProviderKey(ctx, { providerId, key })
  return { providerId, models, keyCheck }
}

function finishOpenRouterSignIn(ctx: ActionContext, signInId: string, answer: URLSearchParams) {
  return openRouterSignIn.finish(signInId, answer, (target, key) => saveSignedInKey(ctx, target, key))
}

function openRouterHostChoices(
  { store }: Pick<ActionContext, 'store'>,
  { model, profileId }: { model: string; profileId?: string | undefined },
): Promise<HostChoices> {
  const profile = listModelProfiles(store()).find(candidate => candidate.id === profileId)
  return readOpenRouterHostChoices(model, profile?.providerRouting ?? null)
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
  startOpenRouterSignIn: openRouterSignIn.start,
  openRouterSignInProgress: ({ signInId }: { signInId: string }) => openRouterSignIn.progress(signInId),
  finishOpenRouterSignIn,
  openRouterHostChoices,
})
