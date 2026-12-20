/**
 * Provider key check on save / rotate: one authenticated `GET <endpoint>/models` (the same catalog request and auth
 * headers the context-window probe sends, no model needed). HTTP 401/403 and 402 map through the shared failure
 * policy to `rejected` / `no_credit`; a 2xx answer is `ok`. A network failure or any other status proves nothing about
 * the key, so it is `unchecked` and records nothing new. A rejected key is still saved (credit can be added later);
 * the provider row shows the problem.
 */
import type { z } from 'zod'
import {
  providerRotateKeyInput,
  providerSaveInput,
  type ProviderKeyCheck,
  type ProviderProtocol,
} from '../../../domain.ts'
import { MODEL_CATALOG_PROBE_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { defaultStore } from '../../core/ports/storage-boundary-ports.ts'
import { redact } from '../../redact.ts'
import type { Store } from '../../store.ts'
import { catalogAuthHeaders } from './discover-context-window.ts'
import { resolveStatusFailureRule } from './failure-policy.ts'
import {
  recordProviderKeyCheck,
  rotateModelProviderKey,
  saveModelProvider,
  type ProviderSaveResult,
} from './model-providers.ts'
import { providerEgressGet } from './provider.ts'

export interface ProviderKeyTarget {
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  readonly key: string
}

/** The key check transport (`probeProviderKey` in production; tests pass a fake). */
export type ProviderKeyProbe = (target: ProviderKeyTarget) => Promise<ProviderKeyCheck>

/** Map the `/models` HTTP status to a key verdict through the shared failure policy. */
function keyCheckFromStatus(status: number): ProviderKeyCheck {
  if (status >= 200 && status < 300) return { kind: 'ok' }
  const rule = resolveStatusFailureRule(status)
  const message = rule?.message ?? `The provider answered HTTP ${status}.`
  if (rule?.kind === 'auth') return { kind: 'rejected', error: `${message} (HTTP ${status})` }
  if (rule?.kind === 'quota') return { kind: 'no_credit', error: `${message} (HTTP ${status})` }
  return { kind: 'unchecked', reason: `GET /models returned HTTP ${status}` }
}

export async function probeProviderKey(target: ProviderKeyTarget): Promise<ProviderKeyCheck> {
  const url = new URL(
    'models',
    target.endpoint.endsWith('/') ? target.endpoint : `${target.endpoint}/`,
  ).href
  let status: number
  try {
    const response = await providerEgressGet(
      url,
      catalogAuthHeaders(target),
      MODEL_CATALOG_PROBE_BOUNDS,
    )
    status = response.status
    await response.body?.cancel()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return { kind: 'unchecked', reason: redact(message.replaceAll(target.key, '[redacted]')) }
  }
  return keyCheckFromStatus(status)
}

export type CheckedProviderSaveResult =
  | Extract<ProviderSaveResult, { kind: 'renamed' }>
  | (Exclude<ProviderSaveResult, { kind: 'renamed' }> & { readonly keyCheck: ProviderKeyCheck })

async function checkSavedKey(
  storage: Store,
  providerId: string,
  key: string,
  probe: ProviderKeyProbe,
): Promise<ProviderKeyCheck> {
  const saved = storage.modelProviderRows.find(providerId)
  if (!saved)
    throw new Error('That model provider no longer exists. Reload settings and try again.')
  const check = await probe({ endpoint: saved.endpoint, protocol: saved.protocol, key })
  // Pinned to the checked key file: a rotation that lands while the check runs keeps its own (reset) health.
  recordProviderKeyCheck(storage, providerId, saved.credentialId, check)
  return check
}

/** `saveProvider`: save (a rejected key is still saved), then check a newly entered key and record its health. */
export async function saveProviderCheckingKey(
  input: z.input<typeof providerSaveInput>,
  storage: Store = defaultStore(),
  probe: ProviderKeyProbe = probeProviderKey,
): Promise<CheckedProviderSaveResult> {
  const data = providerSaveInput.parse(input)
  const result = saveModelProvider(data, storage)
  if (result.kind === 'renamed') return result
  return { ...result, keyCheck: await checkSavedKey(storage, result.providerId, data.key, probe) }
}

/** `rotateProviderKey`: rotate, then check the new key and record its health. */
export async function rotateProviderKeyCheckingKey(
  input: z.input<typeof providerRotateKeyInput>,
  storage: Store = defaultStore(),
  probe: ProviderKeyProbe = probeProviderKey,
): Promise<Extract<CheckedProviderSaveResult, { kind: 'rotated' }>> {
  const data = providerRotateKeyInput.parse(input)
  const result = rotateModelProviderKey(data, storage)
  return { ...result, keyCheck: await checkSavedKey(storage, result.providerId, data.key, probe) }
}
