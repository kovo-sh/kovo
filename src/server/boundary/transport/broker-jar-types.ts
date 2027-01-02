/**
 * Session-jar data shapes of the request broker (split out of `broker-jar.ts`, behavior-preserving; re-exported there)
 * and the one process-wide principal lineage registry every jar's incarnation cell is stamped from.
 */
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import {
  createPrincipalLineageRegistry,
  type JarLineageCell,
  type PrincipalLineageRegistry,
} from './broker-jar-incarnation.ts'
import type { JarLifecycle } from './broker-jar-policy.ts'

/**
 * DJ-RCP S2: the process-wide principal lineage registry (jar incarnations, per-persona hop / channel intervals). The
 * browser channels (`scoped-browser-ws-tap.ts`, `cross-site-chromium-session.ts`) share it with every broker; each broker
 * releases a run's counters in `disposeRun` (later values restart above the released ones). A leaf module: the browser
 * layer reads it without importing the broker class chain.
 */
export const principalLineage: PrincipalLineageRegistry = createPrincipalLineageRegistry()

/**
 * What the `Set-Cookie` that wrote a jar cookie did to the vault cookie of its name. `none`: the vault held none.
 * `renewed`: the request presented the persona's login, so the cookie is the persona's. `unproven`: the browser holds this
 * cookie instead of the vault's, but the request left the login out (`SameSite`) or sent another unproven cookie, so it
 * may be a visitor's: it rides, and no hop that sends it is attested as the persona's.
 */
export type JarVaultWrite =
  | { readonly kind: 'none' }
  | { readonly kind: 'renewed' | 'unproven'; readonly vaultValue: string }

export interface JarCookieEntry {
  key: string
  /** Origin of the latest `Set-Cookie` write: what an origin purge matches, never the cookie's reach (its `scope`). */
  origin: string
  readonly cookie: CustodyCookie
  /** Copied, at some clone, out of a live jar (a write of the jar's own responses is not): never fork custody. */
  readonly liveSeeded: boolean
  /** Epoch ms of the most recent Set-Cookie write for this jar entry. */
  setAt: number
  /**
   * Epoch ms since when the cookie holds its value, as RFC 6265bis counts its creation: a write that repeats the value
   * keeps the time. `null`: it repeats the value of a vault cookie, which is older than the jar.
   */
  heldSince: number | null
  /**
   * Q4: True when this cookie entry was explicitly issued by a server `Set-Cookie` response.
   * Paired with `vaultWrite` and timestamp checks so the very first server-issued
   * rotation supersedes a stale Persona Vault cookie immediately while untouched Vault seed
   * cookies and fresher post-reauth Vault refreshes win cleanly.
   */
  rotatedFromResponse: boolean
  /** The vault cookie this write replaced, and whether the new one is known to be the persona's. */
  vaultWrite: JarVaultWrite
  /** Number of Set-Cookie writes observed for this entry inside the current jar. */
  writeCount: number
}

export interface StoredCsrfToken {
  value: string
  sourceKind: 'cookie' | 'meta' | 'hidden_input' | 'json' | 'header' | 'vault_cookie'
  detectedName?: string
  updatedAt: number
  /** Broker-wide monotonic write stamp (jar writes only); orders same-origin fallbacks without same-ms ties. */
  generation?: number
  /** Session-pair stamp: digest of the jar session this token was harvested under (`jarSessionPairStamp`). */
  pairStamp?: string
}

/** A cookie slot a server cleared, as Playwright's `clearCookies` filter spells it. */
export interface ClearedCookieSlot {
  readonly name: string
  /** Leading dot for a `Domain` cookie, the bare host for a host-only one. */
  readonly domain: string
  readonly path: string
}

/** A cleared slot, and the vault cookie the clearing answer took away: one of a later login was never cleared. */
export interface ClearedCookie {
  readonly slot: ClearedCookieSlot
  readonly vaultWrite: JarVaultWrite
}

/** What a page open on the jar's session must change to observe the jar: slots to clear, then cookies to set. */
export interface JarRotationDelta {
  readonly cleared: readonly ClearedCookieSlot[]
  /** The jar's live page-readable cookies. */
  readonly live: readonly CustodyCookie[]
}

export interface SessionJar {
  jarKey: string
  assignmentKey: string
  runId: string
  assignmentId: string
  role: string
  session: string
  /** Persona that owns every credential in this jar (request-level, never ambient). */
  persona?: string
  scopeRevision: number
  cookies: Map<string, JarCookieEntry>
  /** Slots the server cleared, by jar key (a vault cookie the jar never held included); a page mirrors them. */
  readonly cleared: Map<string, ClearedCookie>
  /** CSRF tokens this jar handle writes (a run-scoped jar handle's own per-worker sub-map). */
  csrfTokens: Map<string, StoredCsrfToken>
  /**
   * Per-worker CSRF sub-maps of a run-scoped baseline persona jar (`null` for every other jar): each worker
   * (assignment) writes its own sub-map, so concurrent workers never clobber each other's synchronizer tokens.
   */
  csrfWorkers: Map<string, Map<string, StoredCsrfToken>> | null
  /** Worker whose sub-map `csrfTokens` is (`null` = the jar's own map). */
  csrfWorker: string | null
  /**
   * Jar key of the persona's run-scoped baseline jar a round-isolated persona jar seeds from (and gap-fills with its
   * harvested CSRF pair); `null` for every other jar.
   */
  roundBaseKey: string | null
  /**
   * C99 M5: double-submit cookies the app's OWN JS was seen echoing onto a request header, learned only from
   * browser-originated app-JS requests (never broker / agent replays): `origin\0cookieName` -> lowercased header name.
   * A run-scoped jar's worker handles share it (app behavior, not a per-worker token).
   */
  browserEchoedCsrfValues: Map<string, string>
  /** Active slot-to-secret bindings owned by this jar in `redactedSecretsByRun` for lifecycle-aware release. */
  secretSlots: Map<string, string>
  /** Jar-table lifecycle (shared by a run-scoped jar's worker handles through the prototype chain). */
  lifecycle: JarLifecycle
  /**
   * DJ-RCP S2 (CE-5/CE-6): the jar's run-global incarnation cell, one object shared by a run-scoped jar's worker handles
   * through the prototype chain (a primitive written through an `Object.create` handle would fork). Written only by
   * `bumpJarIncarnation` (`broker-jar-incarnation.ts`).
   */
  readonly lineage: JarLineageCell
  /** Names the login the jar pairs with: epoch ms when it replaced the one before (`0`: the jar saw no other). */
  vaultRefreshedAt: number
  lastUsedAt: number
}
