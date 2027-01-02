import { createHash } from 'node:crypto'
import { assertNever } from '../../shared/run-status.ts'
import { err, ok, type Result } from '../core/fx/result.ts'
import { redact } from '../redact.ts'
import {
  inspectModelProfileLoad,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import type { Store } from '../store.ts'

export const MODEL_REQUIRED_CODE = 'V9_MODEL_REQUIRED'

/** `reasons`: why none of the `enabled` models has a usable key. Shown to a person only by {@link noUsableModelText}. */
export type NoUsableModel =
  | { readonly kind: 'none_enabled' }
  | {
      readonly kind: 'no_usable_key'
      readonly enabled: number
      readonly reasons: readonly string[]
    }

/** The text for a person, with every secret in it hidden. */
export function noUsableModelText(failure: NoUsableModel): string {
  return redact(`${MODEL_REQUIRED_CODE}: ${describe(failure)}`)
}

function describe(failure: NoUsableModel): string {
  switch (failure.kind) {
    case 'none_enabled':
      return 'An enabled model profile is required. Configure a model provider for the attached store.'
    case 'no_usable_key':
      return [
        `None of the ${failure.enabled} enabled model profiles has usable credentials. Check the store's model settings.`,
        ...failure.reasons,
      ].join(' ')
    default:
      return assertNever(failure, 'NoUsableModel')
  }
}

interface RuntimeModelProfiles {
  readonly profiles: readonly ResolvedModelProfile[]
  readonly provenance: {
    readonly profileSource: 'attached_store'
    readonly profileIdDigest: string
  }
}

/**
 * The attached store is the sole profile and credential custodian. Embedded runtimes attach explicit data dirs
 * (never via process-global `KOVO_DATA_DIR`), so the ambient env is not consulted here.
 */
export function resolveRuntimeModelProfiles(
  storage: Store,
): Result<RuntimeModelProfiles, NoUsableModel> {
  const { profiles, enabledRows, errors } = inspectModelProfileLoad(storage)
  if (enabledRows === 0) return err({ kind: 'none_enabled' })
  if (profiles.length === 0)
    return err({ kind: 'no_usable_key', enabled: enabledRows, reasons: errors })

  const ids = profiles.map(profile => profile.id).sort()
  const profileIdDigest = createHash('sha256').update(JSON.stringify(ids)).digest('hex')
  return ok({ profiles, provenance: { profileSource: 'attached_store', profileIdDigest } })
}
