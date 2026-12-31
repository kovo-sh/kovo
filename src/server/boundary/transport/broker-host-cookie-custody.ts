/**
 * DJ-AFL S3b host cookie custody (host-only): the ONE map of a prove hop's `RuntimeHostCookieCustody` onto the broker's
 * host-only fields, for every prove send (live egress, Verify-Fix retest, Gate-6 retest).
 */
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import type {
  RuntimeHostCookieCustody,
  RuntimeHostOmitCredentialAtom,
  RuntimeHostOnlyVaultAtom,
  RuntimeJarSnapshotHandle,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../run-status.ts'

/** The broker fields of one hop's host cookie custody (`{}`: none), its frozen fork source on its broker handle. */
export function hostCookieCustodyBrokerFields(custody: RuntimeHostCookieCustody | undefined): {
  readonly rawCookieCustody?: true
  readonly hostCookieSlotSwap?: { readonly name: string; readonly value: string }
  readonly frozenForkFromJarId?: string
  readonly pinnedJarSnapshot?: RuntimeJarSnapshotHandle
  readonly hostOnlyVaultAtom?: RuntimeHostOnlyVaultAtom
  readonly hostOmitCredentialAtoms?: readonly RuntimeHostOmitCredentialAtom[]
} {
  if (custody === undefined) return {}
  switch (custody.kind) {
    case 'raw_cookie':
      return { rawCookieCustody: true }
    case 'slot_swap':
      return {
        rawCookieCustody: true,
        hostCookieSlotSwap: { name: custody.swap.name, value: custody.swap.value },
        frozenForkFromJarId: roundSessionBrokerHandle(custody.frozenForkFromJarId),
      }
    case 'jar_snapshot':
      return { pinnedJarSnapshot: custody.snapshot }
    case 'vault_atom':
      return { hostOnlyVaultAtom: custody.atom }
    case 'omit_atoms':
      return {
        hostOmitCredentialAtoms: custody.omit,
        frozenForkFromJarId: roundSessionBrokerHandle(custody.frozenForkFromJarId),
      }
    default:
      return assertNever(custody, 'RuntimeHostCookieCustody')
  }
}
