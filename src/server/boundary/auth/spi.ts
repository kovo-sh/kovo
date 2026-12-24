/**
 * `AuthAdapter` SPI (Wave 1 W1-A, `boundary/auth`, seam `auth` in `scripts/layer-map.json`).
 *
 * `PersonaAuthManager.authenticatePersona` resolves the persisted `loginConfig.adapter` (legacy names map
 * deterministically through `canonicalPersonaLoginAdapter`) to one of the three universal strategies —
 * `browser_session`, `json`, `imported` — and dispatches through an `AuthAdapterRegistry` (`./registry.ts`).
 * Each adapter lives in `./adapters/<id>.ts`; adding one is an adapter file + a test + <= 2 registry lines.
 *
 * Adapters receive a per-call `AuthAdapterContext`:
 *   - `host`    — the manager's built-in strategy primitives (kill-switch gated, DNS-pinned,
 *                 credential-scrubbing); built-in adapters delegate here.
 *   - `egress`  — `EgressBoundary` for adapters that need their own target transport.
 *   - `custody` — `CustodyVault` for persona/credential custody and origin scope admission.
 *   - `scope`   — `ScopeEvaluator` for origin/request scope decisions.
 * Adapters never import storage/orchestration modules (boundary layer: shared/core/boundary only).
 */
import type { PersonaLoginConfig } from '../../../domain.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import type { BrowserSessionLoginConfig, ResolvedPersona } from '../custody/vault.ts'
import type { BrowserLivenessCalibration } from '../custody/vault-types.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import type { AuthenticateResult } from './persona-auth.ts'
import type { AfterSignIn, CredentialPlaintextGrant } from './persona-auth-types.ts'

/** Response evidence from the same protected route before expiry and without a session. */
export interface AuthLivenessCalibration extends Partial<Omit<BrowserLivenessCalibration, 'url' | 'bodySource'>> {
  requestOrigin?: string | undefined
  loginUrl?: string | null | undefined
  /** A saved DOM fingerprint needs recapture before it can establish liveness on this route. */
  requiresWireCalibration?: true
}

/** Email+password login request (`browser_session` browser login or headless `json`). */
export interface CredentialAuthRequest {
  readonly kind: 'credential'
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly email: string
  readonly password: string
  readonly targetOrigin: string
  /** `local_lab` only for a local-lab project on a lab-enabled server (see `CredentialPlaintextGrant`). */
  readonly plaintext: CredentialPlaintextGrant
  /** The lab's registered sign-in identity providers for this persona (`lab-sign-in-providers.ts`). */
  readonly signIn: PersonaSignIn
  /** Only a browser login has a page to use; the `json` adapter signs in without one. */
  readonly afterSignIn: AfterSignIn
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly persist: boolean
  /** The qualified header values the project's other personas hold right now (`peerHeaderCredentials`). */
  readonly peerCredentials: () => ReadonlySet<string>
}

/** Operator-imported cookie/token custody request (`loginConfig.adapter === 'imported'`). */
export interface ImportedAuthRequest {
  readonly kind: 'imported'
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly targetOrigin: string
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly persist: boolean
}

/** Captured browser-session refresh request (a `browser_session` persona holding a captured storageState). */
export interface BrowserSessionAuthRequest {
  readonly kind: 'browser_session'
  readonly persona: ResolvedPersona
  readonly config: BrowserSessionLoginConfig
  /** Default target origin (`persona.originAllowlist[0]`); adapters may prefer a configured verify origin. */
  readonly defaultTargetOrigin: string
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly runId?: string | undefined
  readonly persist: boolean
}

/** Built-in strategy primitives implemented by `PersonaAuthManager` (bound per call). */
export interface AuthStrategyHost {
  authenticateBrowserLogin(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateJson(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateImported(request: ImportedAuthRequest): Promise<AuthenticateResult>
  authenticateBrowserSession(request: BrowserSessionAuthRequest, targetOrigin: string): Promise<AuthenticateResult>
}

export interface AuthAdapterContext {
  readonly host: AuthStrategyHost
  readonly egress: EgressBoundary
  readonly custody: CustodyVault
  readonly scope: ScopeEvaluator
}

interface AuthAdapterBase {
  /** Strategy id matched against the resolved `loginConfig.adapter` (or `browser_session`). */
  readonly id: string
  /** One-line human description (diagnostics / settings UI). */
  readonly description: string
}

export interface CredentialAuthAdapter extends AuthAdapterBase {
  readonly requestKind: 'credential'
  authenticate(request: CredentialAuthRequest, context: AuthAdapterContext): Promise<AuthenticateResult>
}

/**
 * The `browser_session` strategy owns both browser forms of a persona: replaying a captured storageState
 * (`BrowserSessionAuthRequest`) and driving a credential login in headless Chromium (`CredentialAuthRequest`).
 */
export interface BrowserSessionAuthAdapter extends AuthAdapterBase {
  readonly requestKind: 'browser_session'
  authenticate(
    request: BrowserSessionAuthRequest | CredentialAuthRequest,
    context: AuthAdapterContext,
  ): Promise<AuthenticateResult>
}

export interface ImportedAuthAdapter extends AuthAdapterBase {
  readonly requestKind: 'imported'
  authenticate(request: ImportedAuthRequest, context: AuthAdapterContext): Promise<AuthenticateResult>
}

export type AuthAdapter = CredentialAuthAdapter | BrowserSessionAuthAdapter | ImportedAuthAdapter

/** Immutable strategy-id -> adapter registry. */
export interface AuthAdapterRegistry {
  get(id: string): AuthAdapter | undefined
  has(id: string): boolean
  /** Registered strategy ids in registration order. */
  ids(): string[]
  /** New registry with `adapter` added (throws when its id is already registered). */
  with(adapter: AuthAdapter): AuthAdapterRegistry
}
