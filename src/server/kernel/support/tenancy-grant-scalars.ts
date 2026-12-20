/**
 * Pure recipient-scalar predicates of the tenancy prior-grant scope, moved verbatim out of the frozen
 * `tenancy-grant-scope-helpers.ts` (legacy-oracle freeze, shrink-only; it re-exports them), plus the QA c60-f33516416d
 * prober own-mailbox attestation. Pure, sync, zero-I/O kernel support.
 */
import { normStr } from './tenant-identity.ts'

/** Walk depth; deeper bodies fail closed (unlinkable / undetermined). */
export const LEAF_DEPTH = 16
/** A concrete mailbox recipient: no wildcard / pattern / domain-only form. */
const MAILBOX_RE = /^[^\s@*%?]+@[^\s@*%?.]+(?:\.[^\s@*%?.]+)+$/
export const mailbox = (v: string): boolean => MAILBOX_RE.test(v)
/** Any enabled flag (`true` / `"true"`) in a request body or query (link-sharing toggles); too deep fails closed. */
export function hasEnabledFlag(node: unknown, d = 0): boolean {
  if (node === true || (typeof node === 'string' && normStr(node) === 'true')) return true
  if (!node || typeof node !== 'object') return false
  return d > LEAF_DEPTH || Object.values(node).some(v => hasEnabledFlag(v, d + 1))
}

/**
 * QA c60-f33516416d: the prober's own SERVED response leaves `served` hold its own mailbox: the host persona handle
 * itself, or a mailbox whose whole local part is that handle. A served third-party record (a billing contact, a directory
 * row), a persona-prefixed lookalike, or a mailbox the prober only sent never attests it: the exemption narrows only on
 * host-attested identity (as `db-row-diff-parties` `ownMailboxes`), so an unattested reading keeps the grant a veto.
 */
export function servesPersonaMailbox(served: ReadonlySet<string>, persona: string | null): boolean {
  const p = normStr(persona)
  return (
    p.length > 0 &&
    [...served].some(v => mailbox(v) && (v === p || v.slice(0, v.indexOf('@')) === p))
  )
}
