/**
 * DJ-AFL S3b live-egress host cookie custody (`layer: engine`, host-only): maps a prove hop's
 * `RuntimeHostCookieCustody` onto the broker's host-only fields and folds the broker's scoped raw outbound `Cookie`
 * capture (`BrokerHttpRequest.rawCookieCustody` -> `onRawResponse.requestCookie`) into the run fact log's request
 * header plane ONLY. The kernel's anti-abuse cookie ablation (`carrierAblated`) reads that plane; every other surface
 * (the script response, SQLite exchange recorder, wire catalog, worker view, the projected broker result) keeps the
 * broker's scrubbed `Cookie`.
 */
import { roundSessionBrokerHandle } from '../broker-session-isolation.ts'
import type {
  RuntimeHostCookieCustody,
  RuntimeHostOmitCredentialAtom,
  RuntimeHostOnlyVaultAtom,
  RuntimeJarSnapshotHandle,
} from '../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../run-status.ts'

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

/**
 * The fact log's request header bag: `base` with its `cookie` set to the broker's raw outbound `Cookie` when the hop
 * opted in and the broker captured one (`null`: no `Cookie` was sent, so none is recorded). Without the opt-in or a
 * capture, `base` is returned untouched (the broker-scrubbed plane).
 */
export function factRequestHeadersWithRawCookie(
  base: Record<string, string>,
  rawRequestCookie: string | null | undefined,
  optIn: boolean,
): Record<string, string> {
  if (!optIn || rawRequestCookie === undefined) return base
  const out = Object.fromEntries(Object.entries(base).filter(([k]) => k.toLowerCase() !== 'cookie'))
  return rawRequestCookie === null ? out : { ...out, cookie: rawRequestCookie }
}
