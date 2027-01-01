import type { projectData } from '../../actions.ts'
import { canonicalPersonaLoginAdapter } from '../../domain.ts'
import type { PersonaAuthTestOutcome, PersonaLoginAdapter, PublicPersona } from '../../domain.ts'

export type ProjectTabId = 'overview' | 'runs' | 'personas' | 'sources' | 'lab'

export const PROJECT_TABS: readonly { id: ProjectTabId; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'runs', label: 'Runs' },
  { id: 'personas', label: 'Test Accounts' },
  { id: 'sources', label: 'Source & Specs' },
  { id: 'lab', label: 'Local Lab' },
]

export function isProjectTab(value: unknown): value is ProjectTabId {
  return typeof value === 'string' && PROJECT_TABS.some(t => t.id === value)
}

export type ProjectLoaderData = Awaited<ReturnType<typeof projectData>>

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
  if (status.unreadableFiles.includes('github.pat')) return 'GitHub sign-in unreadable'
  if (!status.configured) return 'GitHub not connected'
  return status.login ? `GitHub connected · @${status.login}` : 'GitHub connected'
}
