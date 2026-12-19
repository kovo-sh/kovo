import { createHash } from 'node:crypto'
import { inspectModelProfileLoad } from '../runtime/llm/model-settings.ts'
import type { Store } from '../store.ts'

export class RuntimeModelProfileError extends Error {
  readonly code: 'V9_MODEL_REQUIRED'

  constructor(code: RuntimeModelProfileError['code'], message: string, options?: ErrorOptions) {
    super(`${code}: ${message}`, options)
    this.name = 'RuntimeModelProfileError'
    this.code = code
  }
}

/**
 * The attached store is the sole profile and credential custodian. Embedded runtimes attach explicit data dirs
 * (never via process-global `KOVO_DATA_DIR`), so the ambient env is not consulted here.
 */
export function resolveRuntimeModelProfiles(storage: Store) {
  const { profiles, enabledRows, errors } = inspectModelProfileLoad(storage)
  if (profiles.length === 0) {
    const message = enabledRows
      ? `None of the ${enabledRows} enabled model profiles has usable credentials. Check the store's model settings.`
      : 'An enabled model profile is required. Configure a model provider for the attached store.'
    const cause = errors.length
      ? new AggregateError(errors, 'Model profile load failed')
      : undefined
    throw new RuntimeModelProfileError('V9_MODEL_REQUIRED', message, { cause })
  }

  const ids = profiles.map(profile => profile.id).sort()
  const profileIdDigest = createHash('sha256').update(JSON.stringify(ids)).digest('hex')
  return { profiles, provenance: { profileSource: 'attached_store' as const, profileIdDigest } }
}
