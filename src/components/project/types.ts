import type { projectData } from '../../actions.ts'
import type { ProjectScheduleView } from '../../actions-schedules.ts'
import { canonicalPersonaLoginAdapter } from '../../domain.ts'
import type { PersonaAuthTestOutcome, PersonaLoginAdapter, PublicPersona } from '../../domain.ts'
import { isDiscoveredSubdomainSource } from '../../shared/subdomain-source.ts'

export type ProjectTabId = 'overview' | 'runs' | 'inventory' | 'personas' | 'sources' | 'guardrails'

export const PROJECT_TABS: readonly { id: ProjectTabId; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'runs', label: 'Runs' },
  { id: 'inventory', label: 'Inventory' },
  { id: 'personas', label: 'Test Accounts' },
  { id: 'sources', label: 'Source & Specs' },
  { id: 'guardrails', label: 'Guardrails & Lab' },
]

export function isProjectTab(value: unknown): value is ProjectTabId {
  return typeof value === 'string' && PROJECT_TABS.some(t => t.id === value)
}

export type ProjectLoaderData = Awaited<ReturnType<typeof projectData>> & { schedule: ProjectScheduleView }

/** `ok`/`warn` carry the server's typed check outcome; `error` is a thrown sign-in failure. */
export type PersonaTestState =
  | { status: 'testing' | 'error'; message: string }
  | { status: 'ok' | 'warn'; outcome: PersonaAuthTestOutcome; message: string }

export interface DiscoveredGithubRepo {
  fullName: string
  private: boolean
  defaultBranch: string
  updatedAt: string | null
  description: string | null
}

export const LOGIN_URL_PLACEHOLDERS: Record<PersonaLoginAdapter, string> = {
  browser_session: 'Optional — defaults to the app root (<origin>/)',
  json: 'https://app.example.com/api/auth/sign-in/email',
  imported: 'Not used — the imported cookie/token is sent as-is',
}

export function safeHost(origin: string): string {
  try {
    const u = new URL(origin)
    return u.port ? `${u.hostname}:${u.port}` : u.hostname
  } catch {
    return origin
  }
}

export function formatPersonaAuthBadge(persona: PublicPersona): string {
  if (persona.authKind === 'login') {
    const email = persona.loginConfig?.email
    const adapter = canonicalPersonaLoginAdapter(persona.loginConfig?.adapter) ?? 'browser_session'
    if (adapter === 'imported') return email ? `${email} · imported cookie/token` : 'imported cookie/token'
    return email ? `${email} · login (${adapter})` : `login (${adapter})`
  }
  return persona.headerName ? `${persona.authKind} · ${persona.headerName}` : persona.authKind
}

export function formatGithubPatBadge(status: ProjectLoaderData['githubPatStatus']): string {
  if (!status.configured) return 'Not connected'
  return status.login ? `GitHub connected · @${status.login}` : 'GitHub connected'
}

const SOURCE_LABELS: Record<string, string> = { 'Project seed': 'Seed', 'Manual entry': 'Manual' }

/** Compact, human source label for the Inventory Source column (raw value stays in the tooltip). */
export function formatAssetSource(source: string | null | undefined): string {
  const raw = (source ?? '').trim()
  if (!raw) return 'Unknown'
  if (isDiscoveredSubdomainSource(raw)) return 'Subdomain discovery'
  return SOURCE_LABELS[raw] ?? raw
}
