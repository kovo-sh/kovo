import { canonicalPersonaLoginAdapter } from '../../domain.ts'
import type { PersonaLoginAdapter, PublicPersona } from '../../domain.ts'
import type { ProjectLoaderData } from './types.ts'

export type UniversalAuthMode = 'browser_session' | 'header_cookie' | 'automated_login'
export type StaticCredentialKind = 'cookie' | 'bearer' | 'header'

export interface CaptureSummary {
  targetOrigin: string
  capturedAt: number
  cookieCount: number
  originCount: number
  origins?: string[]
  headerNames?: string[]
  hasAuthorizationHeader: boolean
  verifyOrigin?: string
  verifyPath?: string
  capturedAppOrigins?: string[]
  capturedIdpOrigins?: string[]
  needsSecondSignIn?: boolean
}

export interface ActiveCaptureSession {
  captureId: string
  targetOrigin: string
  expiresAt: number
  viewport: { width: number; height: number }
}

// Step panels crossfade with an 8px directional translate (200ms). Reduced
// motion keeps only the opacity fade (app.css limits transition properties).
export const STEP_PANEL_MOTION =
  'grid gap-4 transition-[opacity,translate] duration-200 ease-kovo starting:opacity-0 motion-reduce:starting:translate-x-0'

export const EMPTY_ASSETS: readonly ProjectLoaderData['assets'][number][] = []

export function buildProjectDefaultOrigins(
  project: Pick<ProjectLoaderData['project'], 'seeds' | 'defaultScope'>,
  assets: readonly Pick<
    ProjectLoaderData['assets'][number],
    'origin' | 'thirdParty'
  >[] = EMPTY_ASSETS,
): string[] {
  const ordered: string[] = []
  const seen = new Set<string>()
  const pushOrigin = (raw: string | undefined | null) => {
    if (typeof raw !== 'string') return
    const trimmed = raw.trim()
    if (!trimmed) return
    let normalized = trimmed
    try {
      normalized = new URL(trimmed).origin
    } catch {
      // Keep raw string when not a full URL; server validation will check it.
    }
    if (seen.has(normalized)) return
    seen.add(normalized)
    ordered.push(normalized)
  }
  for (const origin of project.defaultScope ?? []) pushOrigin(origin)
  for (const origin of project.seeds ?? []) pushOrigin(origin)
  for (const asset of assets ?? []) {
    if (!asset.thirdParty) pushOrigin(asset.origin)
  }
  return ordered
}

export function parseOriginList(raw: string): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const item of raw.split(/[\s,]+/)) {
    const trimmed = item.trim()
    if (!trimmed || seen.has(trimmed)) continue
    seen.add(trimmed)
    result.push(trimmed)
  }
  return result
}

export type PersonaStep = 1 | 2 | 3

/** localStorage key remembering the last authentication method for returning users (no secrets). */
export const PERSONA_LAST_METHOD_KEY = 'kovo:persona-last-auth-method'

export const AUTH_MODES: readonly UniversalAuthMode[] = [
  'browser_session',
  'header_cookie',
  'automated_login',
]

export function parseStoredAuthMode(raw: string | null | undefined): UniversalAuthMode | null {
  return AUTH_MODES.find(mode => mode === raw) ?? null
}

/** Stepper labels: the last step reads "Capture" for browser sessions and "Credentials" otherwise. */
export function personaStepLabels(mode: UniversalAuthMode): readonly [string, string, string] {
  return ['Account', 'Method', mode === 'browser_session' ? 'Capture' : 'Credentials']
}

/** Clamped step navigation (Back / Continue / Enter). */
export function stepPersonaFlow(step: PersonaStep, delta: 1 | -1): PersonaStep {
  return Math.min(3, Math.max(1, step + delta)) as PersonaStep
}

/**
 * Browser-session saves are gated until a session exists: a fresh capture, a
 * staged storageState.json, or (when editing) the persona's existing session.
 * Credential modes always allow the attempt; inline field validation reports gaps.
 */
export function personaSaveGate(input: {
  mode: UniversalAuthMode
  hasCapturedToken: boolean
  hasStorageState: boolean
  keepsExistingSession: boolean
}): { allowed: boolean; reason: string } {
  if (input.mode !== 'browser_session') return { allowed: true, reason: '' }
  if (input.hasCapturedToken || input.hasStorageState || input.keepsExistingSession)
    return { allowed: true, reason: '' }
  return { allowed: false, reason: 'Capture a browser session to enable saving.' }
}

export function readLastAuthMode(): UniversalAuthMode | null {
  try {
    return typeof window === 'undefined'
      ? null
      : parseStoredAuthMode(window.localStorage.getItem(PERSONA_LAST_METHOD_KEY))
  } catch {
    return null
  }
}

export function rememberAuthMode(mode: UniversalAuthMode) {
  try {
    window.localStorage.setItem(PERSONA_LAST_METHOD_KEY, mode)
  } catch {
    // Private mode / disabled storage: the default method is used next time.
  }
}

export const AUTH_METHOD_OPTIONS: readonly {
  mode: UniversalAuthMode
  label: string
  desc: string
  badge?: string
}[] = [
  {
    mode: 'browser_session',
    label: 'Browser Session',
    desc: 'Works with SSO, passkeys, MFA, CAPTCHA and any identity provider; auto-refreshes.',
    badge: 'Recommended',
  },
  {
    mode: 'header_cookie',
    label: 'Header / Cookie / cURL',
    desc: 'Paste Bearer token, Cookie, custom header, or DevTools Copy as cURL.',
  },
  {
    mode: 'automated_login',
    label: 'Automated Login (CI / Staging)',
    desc: 'Email + password form/JSON sign-in for non-MFA local labs & staging CI.',
  },
]

/** Text fields a form session opens with; edits away from them mark the wizard dirty. */
export type PersonaFormBaseline = {
  roleLabel: string
  origins: string
  tenantRef: string
  loginEmail: string
  loginUrl: string
  headerName: string
}

export function blankFormBaseline(
  roleLabel: string,
  origins: readonly string[],
): PersonaFormBaseline {
  return {
    roleLabel,
    origins: origins.join('\n'),
    tenantRef: '',
    loginEmail: '',
    loginUrl: '',
    headerName: '',
  }
}

export function getKeyModifiers(event: {
  altKey?: boolean
  ctrlKey?: boolean
  metaKey?: boolean
  shiftKey?: boolean
}): number {
  let mask = 0
  if (event.altKey) mask |= 1
  if (event.ctrlKey) mask |= 2
  if (event.metaKey) mask |= 4
  if (event.shiftKey) mask |= 8
  return mask
}

/**
 * A captured browser-session persona stores no login email; a `browser_session` email+password login does.
 * Legacy / missing adapters canonicalize to `browser_session`, so compare the canonical value.
 */
export function isCapturedBrowserSessionPersona(persona: PublicPersona): boolean {
  return (
    canonicalPersonaLoginAdapter(persona.loginConfig?.adapter) === 'browser_session' &&
    !persona.loginConfig?.email
  )
}

export function resolveInitialMode(editingPersona: PublicPersona | null): {
  mode: UniversalAuthMode
  staticKind: StaticCredentialKind
  adapter: PersonaLoginAdapter
} {
  if (!editingPersona) {
    return { mode: 'browser_session', staticKind: 'cookie', adapter: 'browser_session' }
  }
  if (editingPersona.authKind === 'login') {
    if (isCapturedBrowserSessionPersona(editingPersona)) {
      return { mode: 'browser_session', staticKind: 'cookie', adapter: 'browser_session' }
    }
    return {
      mode: 'automated_login',
      staticKind: 'cookie',
      adapter:
        canonicalPersonaLoginAdapter(editingPersona.loginConfig?.adapter) ?? 'browser_session',
    }
  }
  return {
    mode: 'header_cookie',
    staticKind: editingPersona.authKind,
    adapter: 'browser_session',
  }
}
