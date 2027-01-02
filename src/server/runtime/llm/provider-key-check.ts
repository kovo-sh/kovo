/**
 * Provider key check on save / rotate: one authenticated `GET <endpoint>/models` (the same catalog request and auth
 * headers the context-window probe sends, no model needed). HTTP 401/403 and 402 map through the shared failure
 * policy to `rejected` / `no_credit`; a 2xx answer is `ok`. A network failure or any other status proves nothing about
 * the key, so it is `unchecked` and records nothing new. A provider that runs its models itself is then asked for one
 * very small answer of Kovo's default model, because its model list does not tell whether the account can pay, and a key
 * that may not read the list may still run models: only a rejected key is not asked. A rejected
 * key is still saved (credit can be added later); the provider row shows the problem.
 */
import type { z } from 'zod'
import {
  knownProviderAt,
  providerRotateKeyInput,
  providerSaveInput,
  type ProviderKeyCheck,
  type ProviderProtocol,
} from '../../../domain.ts'
import { MODEL_CATALOG_PROBE_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { isErr } from '../../core/fx/result.ts'
import {
  readProviderAccountId,
  type ProviderAccountId,
} from '../../core/ids/provider-account-id.ts'
import { defaultStore } from '../../core/ports/storage-boundary-ports.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import type { Store } from '../../store.ts'
import { catalogAuthHeaders } from './discover-context-window.ts'
import { resolveStatusFailureRule } from './failure-policy.ts'
import type { ProviderFailureError } from './provider-core-errors.ts'
import { knownProviderFailure } from './provider-failure-classifier.ts'
import {
  recordProviderKeyCheck,
  rotateModelProviderKey,
  saveModelProvider,
  type ProviderSaveResult,
} from './model-providers.ts'
import { connectionErrorOf } from './provider-core-pool.ts'
import { providerEgressGet, testProvider } from './provider.ts'

export interface ProviderKeyTarget {
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  readonly key: string
}

/** The key check transport (`probeProviderKey` in production; tests pass a fake). */
export type ProviderKeyProbe = (target: ProviderKeyTarget) => Promise<ProviderKeyCheck>

/** What a refused call says about the key. A refusal for another reason leaves it `unchecked`. */
function keyCheckFromFailure({ kind, message, status }: ProviderFailureError): ProviderKeyCheck {
  // A quota failure stands for 402 whatever the provider answered.
  if (kind === 'quota') return { kind: 'no_credit', error: message }
  const error = status === undefined ? message : `${message} (HTTP ${status})`
  if (kind === 'auth') return { kind: 'rejected', error }
  return { kind: 'unchecked', reason: error }
}

/** Map the `/models` HTTP status to a key verdict through the shared failure policy. */
function keyCheckFromStatus(endpoint: string, status: number): ProviderKeyCheck {
  if (status >= 200 && status < 300) return { kind: 'ok' }
  const known = knownProviderFailure(endpoint, status)
  if (known?.kind === 'auth' || known?.kind === 'quota') return keyCheckFromFailure(known)
  // The provider documents another meaning, so the status says nothing about the key (a 403 is not always one).
  if (known) return { kind: 'unchecked', reason: `GET /models returned HTTP ${status}` }
  const rule = resolveStatusFailureRule(status)
  const message = rule?.message ?? `The provider answered HTTP ${status}.`
  if (rule?.kind === 'auth') return { kind: 'rejected', error: `${message} (HTTP ${status})` }
  if (rule?.kind === 'quota') return { kind: 'no_credit', error: `${message} (HTTP ${status})` }
  return { kind: 'unchecked', reason: `GET /models returned HTTP ${status}` }
}

const withoutKey = (error: unknown, key: string): string =>
  redact((error instanceof Error ? error.message : String(error)).replaceAll(key, '[redacted]'))

/** One call of `model`, as the connection test of a model profile makes it. */
async function callOnce(target: ProviderKeyTarget, model: string): Promise<ProviderKeyCheck> {
  try {
    const tested = await testProvider({ ...target, model })
    if (!isErr(tested)) return { kind: 'ok' }
    const { error } = tested
    switch (error.kind) {
      case 'provider_failed':
        return keyCheckFromFailure(error.failure)
      case 'egress_denied':
      case 'no_reply':
      case 'no_tool_call':
        return { kind: 'unchecked', reason: withoutKey(connectionErrorOf(error), target.key) }
      default:
        return assertNever(error, 'ConnectionFailure')
    }
  } catch (error) {
    return { kind: 'unchecked', reason: withoutKey(error, target.key) }
  }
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
    return { kind: 'unchecked', reason: withoutKey(error, target.key) }
  }
  const listed = keyCheckFromStatus(target.endpoint, status)
  const serving = knownProviderAt(target.endpoint)?.serving
  if (listed.kind === 'rejected' || serving?.kind !== 'own') return listed
  return callOnce(target, serving.anywhere.model)
}

export type CheckedProviderSaveResult =
  | Extract<ProviderSaveResult, { kind: 'renamed' }>
  | (Exclude<ProviderSaveResult, { kind: 'renamed' }> & { readonly keyCheck: ProviderKeyCheck })

async function checkSavedKey(
  storage: Store,
  accountId: ProviderAccountId,
  key: string,
  probe: ProviderKeyProbe,
): Promise<ProviderKeyCheck> {
  const saved = storage.modelProviderRows.find(accountId)
  if (!saved)
    throw new Error('That model provider no longer exists. Reload settings and try again.')
  const check = await probe({ endpoint: saved.endpoint, protocol: saved.protocol, key })
  // Pinned to the checked key file: a rotation that lands while the check runs keeps its own (reset) health.
  recordProviderKeyCheck(storage, accountId, saved.credentialId, check)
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
  return {
    ...result,
    keyCheck: await checkSavedKey(
      storage,
      readProviderAccountId(result.providerId),
      data.key,
      probe,
    ),
  }
}

/** `rotateProviderKey`: rotate, then check the new key and record its health. */
export async function rotateProviderKeyCheckingKey(
  input: z.input<typeof providerRotateKeyInput>,
  storage: Store = defaultStore(),
  probe: ProviderKeyProbe = probeProviderKey,
): Promise<Extract<CheckedProviderSaveResult, { kind: 'rotated' }>> {
  const data = providerRotateKeyInput.parse(input)
  const result = rotateModelProviderKey(data, storage)
  return {
    ...result,
    keyCheck: await checkSavedKey(
      storage,
      readProviderAccountId(result.providerId),
      data.key,
      probe,
    ),
  }
}
