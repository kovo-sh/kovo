/**
 * C79-W1-K4 entity-handle ADT (pure k2 kernel support leaf; imports only the zero-runtime brand leaf).
 *
 * A tenant or object identity reaches the confirmation kernel through one of two kinds of arm:
 *   - bindable arms carry a branded id minted only here: a tenant attested by the host's persona / login custody
 *     (`host_attested`), or an object id principal_b's setup response minted on the wire (`victim_private`);
 *   - undecidable arms never bind: a worker / LLM `worker_claim`, a `public_literal` anyone could have named, or an
 *     `absent` (blank) value.
 * No function here mints a proof token, and no claim ever selects among wire markers: the binding key of a claim is
 * always `null`.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { AttestedObjectId, AttestedTenantId } from '../../../shared/brands.ts'

/** Handles whose value the kernel never trusts as an identity. */
type UndecidableHandle =
  | { readonly kind: 'worker_claim'; readonly claim: string }
  | { readonly kind: 'public_literal'; readonly literal: string }
  | { readonly kind: 'absent' }

export type TenantHandle =
  | { readonly kind: 'host_attested'; readonly id: AttestedTenantId }
  | UndecidableHandle

export type ObjectHandle =
  | { readonly kind: 'victim_private'; readonly id: AttestedObjectId }
  | UndecidableHandle

/** C106: a host-planted DB row's primary key (planted by host custody, never wire-minted): bindable like `victim_private`. */
export type BindableObjectHandle =
  | ObjectHandle
  | { readonly kind: 'db_planted'; readonly id: AttestedObjectId }

const ABSENT = Object.freeze({ kind: 'absent' as const })

/**
 * Case-folded, trimmed identity text; `null` when blank. The one identity fold: every handle id below and every
 * `first-sight.ts` sighting compares through it, so a handle and a wire sighting of one value agree by construction.
 */
export function foldIdentityText(raw: string | null | undefined): string | null {
  return (raw ?? '').trim().toLowerCase() || null
}

/** A fresh object id leaf principal_b's setup response minted on the wire (validated non-blank, case-folded). */
export function victimPrivateObjectHandle(wireToken: string): ObjectHandle {
  const text = foldIdentityText(wireToken)
  if (text === null) return ABSENT
  return { kind: 'victim_private', id: text as AttestedObjectId }
}

/**
 * The attested id an object handle binds, or `null` for every undecidable arm (claims and literals never bind). Any
 * future arm defaults to `null`: a new bindable arm must be named here explicitly (fail closed).
 */
export function objectBindingKey(h: BindableObjectHandle): AttestedObjectId | null {
  return h.kind === 'victim_private' || h.kind === 'db_planted' ? h.id : null
}
