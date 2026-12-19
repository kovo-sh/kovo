/**
 * WRU-K3: the credential-free READ entitlement of a created object (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-wordlist). It answers one question over the round's host-recorded exchanges: is an anonymous caller ENTITLED
 * to read the object another principal's served create minted?
 *
 * An anonymous caller is entitled when the round holds an RFC 9110 safe read (`GET` / `HEAD`) that is:
 *  a. credential-free by the caller's own structural rule (the same rule that judged the probe credential-free);
 *  b. served (wire `2xx`, the shared typed-outcome fold reads success, not a soft-denied wall);
 *  c. on the probe's own target (the caller binds the SAME origin through `bindEvidence`, so an unobserved origin
 *     never binds, and the same request path: same-URL scope, never a sibling, parent or child route, so a public
 *     child never speaks for a private parent or the reverse);
 *  d. carrying the owner's minted handle as a whole token anywhere in its served body (format-agnostic: JSON, HTML or
 *     XML listings alike; the byte-level token match never decodes, so it cannot be fooled by a lossy codec).
 *
 * The verdict is veto-only: an entitled read means anonymous callers already see the objects that operation creates,
 * so a credential-free create on it is open intake by design (a public comment thread, a guestbook), and no guard on a
 * different sibling operation can stand in for a denial on this one. A same-URL credentialed `403` beside the served
 * anonymous read never cancels the entitlement: authentication is monotone (more credentials never see less), so that
 * shape is a session-scoped refusal (anti-forgery, foreign workspace), not a private object.
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { containsToken } from '../support/missing-authentication-helpers.ts'

/** The transcript entry fields this judge reads (structurally a `ReceiptTranscriptEntry`). */
export interface AnonReadEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
}

/** The caller's own kernel predicates, injected so this leaf imports no confirmation-kernel module upward. */
export interface AnonReadPorts<E extends AnonReadEntry> {
  /** Rule a: the caller's structural credential-free rule (no actor, session, credential header or carrier). */
  readonly credentialFree: (e: E) => boolean
  /** Rule b: wire 2xx, fold success, not soft-denied. */
  readonly served: (e: E) => boolean
  /** Rule c: `read` is on the probe's bound origin and exact request path (any method). */
  readonly sameTarget: (read: E, probe: E) => boolean
}

export type AnonReadEntitlement =
  | {
      readonly kind: 'entitled'
      /** The served credential-free read of the probe's own path. */
      readonly readExchangeId: string
      /** The owner's minted handle that read served. */
      readonly handle: string
    }
  | { readonly kind: 'not_entitled' }

const NOT_ENTITLED: AnonReadEntitlement = Object.freeze({ kind: 'not_entitled' })

const isSafeRead = (step: ImpactStep): boolean => {
  const m = step.method.toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/**
 * Rules a-d over every host-recorded exchange of the round: the first anonymous served read of the probe's own path
 * that carries the owner's minted `handle`, or `not_entitled`. An empty handle is never entitled (no object named).
 */
export function anonReadEntitlement<E extends AnonReadEntry>(
  entries: readonly E[],
  probe: E,
  handle: string,
  ports: AnonReadPorts<E>,
): AnonReadEntitlement {
  if (!handle) return NOT_ENTITLED
  const read = entries.find(
    e =>
      e !== probe &&
      isSafeRead(e.step) &&
      ports.sameTarget(e, probe) &&
      ports.credentialFree(e) &&
      ports.served(e) &&
      containsToken(e.step.body ?? '', handle),
  )
  return read === undefined
    ? NOT_ENTITLED
    : { kind: 'entitled', readExchangeId: read.exchangeId, handle }
}
