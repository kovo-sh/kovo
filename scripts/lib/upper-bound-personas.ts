/**
 * Oracle Upper-Bound persona seam (`personas.json` parsing, per-surface credential projection, structural roles).
 * Shared by the built-in farm catalog and external `kovo.proof-gt-case/v1` cases; secrets stay in-process only.
 */
import type { UpperBoundRoles } from './upper-bound-cases.ts'

/** One approved persona as seeded into the run (secret stays in-process; never serialized). */
export interface UpperBoundPersona {
  readonly handle: string
  readonly roleLabel: string
  readonly authKind: 'bearer' | 'header' | 'cookie'
  readonly headerName?: string
  readonly secret: string
  readonly tenantRef: string
  readonly privilege: string
  /** Seeded canary markers (`personas.json` `canaryMarkers`): benign, non-credential strings. */
  readonly canaryMarkers?: readonly string[]
  /** Persona extra headers from `personas.json` (`headers`): credential material, in-process only. */
  readonly extraHeaders?: Readonly<Record<string, string>>
}

const AUTH_KINDS: ReadonlySet<string> = new Set(['bearer', 'header', 'cookie'])

function stringHeaders(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>))
    if (k && typeof v === 'string' && v) out[k] = v
  return Object.keys(out).length ? out : null
}

/** Parse a warm-farm `personas.json` (`{ personas: { <handle>: { secret, authKind, headers?, ... } } }`). */
export function parseFarmPersonas(raw: unknown): UpperBoundPersona[] {
  const map = (raw as { personas?: unknown } | null)?.personas
  if (!map || typeof map !== 'object') throw new Error('personas file has no `personas` object')
  return Object.entries(map as Record<string, Record<string, unknown>>).map(([handle, p]) => {
    const authKind = String(p.authKind ?? 'bearer')
    if (!AUTH_KINDS.has(authKind) || typeof p.secret !== 'string' || !p.secret)
      throw new Error(`persona ${handle}: unsupported authKind or missing secret`)
    const extraHeaders = stringHeaders(p.headers)
    const canaryMarkers = Array.isArray(p.canaryMarkers)
      ? p.canaryMarkers.filter((m): m is string => typeof m === 'string' && m.length > 0)
      : []
    return {
      handle,
      roleLabel: String(p.roleLabel ?? handle),
      authKind: authKind as UpperBoundPersona['authKind'],
      ...(typeof p.headerName === 'string' && p.headerName ? { headerName: p.headerName } : {}),
      secret: p.secret,
      tenantRef: String(p.tenantRef ?? ''),
      privilege: String(p.privilege ?? ''),
      ...(canaryMarkers.length ? { canaryMarkers } : {}),
      ...(extraHeaders ? { extraHeaders } : {}),
    }
  })
}

/**
 * Seed the persona's extra header `headerName` (case-insensitive) as its run credential when the case's surface
 * authenticates only that way (Formbricks management `x-api-key`, XWiki REST Basic); otherwise the persona as-is.
 */
export function projectPersonaCredential(
  persona: UpperBoundPersona,
  headerName: string | undefined,
): UpperBoundPersona {
  if (!headerName) return persona
  const want = headerName.toLowerCase()
  const hit = Object.entries(persona.extraHeaders ?? {}).find(([k]) => k.toLowerCase() === want)
  if (!hit) return persona
  const { extraHeaders: _h, ...rest } = persona
  return { ...rest, authKind: 'header', headerName: hit[0], secret: hit[1] }
}

/** Every credential string a persona carries (redacted from Synth-LLM transcripts). */
export const personaSecrets = (p: UpperBoundPersona): string[] => [
  p.secret,
  ...Object.values(p.extraHeaders ?? {}),
]

const PRIVILEGED = new Set(['owner', 'admin', 'administrator', 'superuser'])

/** Structural role resolution: victim = privileged persona of the first tenant, peer = its lower-privilege
 * tenant-mate, outsider = first persona of another tenant. */
export function resolveRoles(personas: readonly UpperBoundPersona[]): UpperBoundRoles {
  const first = personas[0]
  if (!first) throw new Error('target exposes no personas')
  const tenantA = first.tenantRef
  const sameTenant = personas.filter(p => p.tenantRef === tenantA)
  const victim = sameTenant.find(p => PRIVILEGED.has(p.privilege.toLowerCase())) ?? first
  const peer = sameTenant.find(p => p.handle !== victim.handle) ?? null
  const outsider =
    personas.find(p => p.tenantRef !== tenantA) ?? personas.find(p => p.handle !== victim.handle)
  if (!outsider) throw new Error('cross-tenant cases need >= 2 personas')
  return { victim: victim.handle, peer: peer?.handle ?? null, outsider: outsider.handle }
}
