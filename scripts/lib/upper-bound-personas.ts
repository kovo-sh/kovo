/**
 * Oracle Upper-Bound persona seam (`personas.json` parsing, per-surface credential projection, structural roles).
 * Shared by the built-in farm catalog and external `kovo.proof-gt-case/v1` cases; secrets stay in-process only.
 */
import {
  type PersonaLoginConfig,
  personaLoginConfigSchema,
  type PersonaPlantedRow,
} from '../../src/domain.ts'
import { parsePersonaPlantedRows } from '../../src/server/boundary/custody/persona-planted-rows.ts'
import type { UpperBoundRoles } from './upper-bound-cases.ts'

interface UpperBoundPersonaBase {
  readonly handle: string
  readonly roleLabel: string
  readonly headerName?: string
  /** Static credential, or the login password / imported cookie-token for `login` personas. */
  readonly secret: string
  readonly tenantRef: string
  readonly privilege: string
  /** Seeded canary markers (`personas.json` `canaryMarkers`): benign, non-credential strings. */
  readonly canaryMarkers?: readonly string[]
  /** DB-attested planted-row handles (`personas.json` `plantedRows`), each naming one of `canaryMarkers`. */
  readonly plantedRows?: readonly PersonaPlantedRow[]
  /** Persona extra headers from `personas.json` (`headers`): credential material, in-process only. */
  readonly extraHeaders?: Readonly<Record<string, string>>
  /**
   * Non-secret declared DB/login principal (`personas.json` `principalIdentifier`, else `email`) of a static `cookie`
   * persona, persisted as the vault `.principal` sidecar; this farm loader declares it for `cookie` personas only.
   */
  readonly principalIdentifier?: string
}

/** Static-credential persona (`bearer` / `header` / `cookie`): the secret is sent as-is. */
export interface UpperBoundStaticPersona extends UpperBoundPersonaBase {
  readonly authKind: 'bearer' | 'header' | 'cookie'
  readonly loginConfig?: never
}

/** `login` persona: the vault signs in via `loginConfig`, so isolated prove sessions can be minted per persona. */
export interface UpperBoundLoginPersona extends UpperBoundPersonaBase {
  readonly authKind: 'login'
  readonly loginConfig: PersonaLoginConfig
}

/** One approved persona as seeded into the run (secret stays in-process; never serialized). */
export type UpperBoundPersona = UpperBoundStaticPersona | UpperBoundLoginPersona

const STATIC_AUTH_KINDS: ReadonlySet<string> = new Set(['bearer', 'header', 'cookie'])

/** Validate a `login` persona's `loginConfig` against the vault's own schema; malformed configs fail closed. */
function parseLoginConfig(handle: string, raw: unknown): PersonaLoginConfig {
  if (raw === undefined || raw === null)
    throw new Error(`persona ${handle}: authKind 'login' requires a \`loginConfig\` object`)
  const parsed = personaLoginConfigSchema.safeParse(raw)
  if (parsed.success) return parsed.data
  const issues = parsed.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`)
  throw new Error(`persona ${handle}: invalid loginConfig (${issues.join('; ')})`)
}

function stringHeaders(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>))
    if (k && typeof v === 'string' && v) out[k] = v
  return Object.keys(out).length ? out : null
}

/** `plantedRows` through the one persona custody validator (`@bundle` parity); malformed/orphan rows fail closed. */
function farmPlantedRows(
  handle: string,
  raw: unknown,
  canaryMarkers: readonly string[],
): PersonaPlantedRow[] {
  try {
    return parsePersonaPlantedRows(raw, canaryMarkers)
  } catch (err) {
    throw new Error(`persona ${handle}: ${(err as Error).message}`)
  }
}

/**
 * Parse a warm-farm `personas.json` (`{ personas: { <handle>: { secret, authKind, headers?, loginConfig?, plantedRows?, ... } } }`).
 * `authKind: 'login'` personas must carry a schema-valid `loginConfig`; anything else fails closed.
 */
export function parseFarmPersonas(raw: unknown): UpperBoundPersona[] {
  const map = (raw as { personas?: unknown } | null)?.personas
  if (!map || typeof map !== 'object') throw new Error('personas file has no `personas` object')
  return Object.entries(map as Record<string, Record<string, unknown>>).map(
    ([handle, p]): UpperBoundPersona => {
      const authKind = String(p.authKind ?? 'bearer')
      const login = authKind === 'login'
      if ((!login && !STATIC_AUTH_KINDS.has(authKind)) || typeof p.secret !== 'string' || !p.secret)
        throw new Error(`persona ${handle}: unsupported authKind or missing secret`)
      if (!login && p.loginConfig !== undefined)
        throw new Error(`persona ${handle}: \`loginConfig\` is only valid with authKind 'login'`)
      const extraHeaders = stringHeaders(p.headers)
      const canaryMarkers = Array.isArray(p.canaryMarkers)
        ? p.canaryMarkers.filter((m): m is string => typeof m === 'string' && m.length > 0)
        : []
      const plantedRows = farmPlantedRows(handle, p.plantedRows, canaryMarkers)
      const principalIdentifier =
        authKind === 'cookie'
          ? (typeof p.principalIdentifier === 'string' && p.principalIdentifier.trim()) ||
            (typeof p.email === 'string' && p.email.trim()) ||
            ''
          : ''
      const base: UpperBoundPersonaBase = {
        handle,
        roleLabel: String(p.roleLabel ?? handle),
        ...(typeof p.headerName === 'string' && p.headerName ? { headerName: p.headerName } : {}),
        secret: p.secret,
        tenantRef: String(p.tenantRef ?? ''),
        privilege: String(p.privilege ?? ''),
        ...(canaryMarkers.length ? { canaryMarkers } : {}),
        ...(plantedRows.length ? { plantedRows } : {}),
        ...(extraHeaders ? { extraHeaders } : {}),
        ...(principalIdentifier ? { principalIdentifier } : {}),
      }
      return login
        ? { ...base, authKind: 'login', loginConfig: parseLoginConfig(handle, p.loginConfig) }
        : { ...base, authKind: authKind as UpperBoundStaticPersona['authKind'] }
    },
  )
}

/**
 * Seed the persona's extra header `headerName` (case-insensitive) as its run credential when the case's surface
 * authenticates only that way (a management `x-api-key`, a REST `Authorization` Basic); otherwise the persona as-is.
 */
export function projectPersonaCredential(
  persona: UpperBoundPersona,
  headerName: string | undefined,
): UpperBoundPersona {
  if (!headerName) return persona
  const want = headerName.toLowerCase()
  const hit = Object.entries(persona.extraHeaders ?? {}).find(([k]) => k.toLowerCase() === want)
  if (!hit) return persona
  // The projected header replaces the persona's credential: a `login` persona's sign-in config and a cookie persona's
  // declared principal (vault-attested only alongside its cookie jar) no longer apply.
  const {
    extraHeaders: _h,
    loginConfig: _l,
    authKind: _k,
    principalIdentifier: _p,
    ...rest
  } = persona
  return { ...rest, authKind: 'header', headerName: hit[0], secret: hit[1] }
}

/** Every credential string a persona carries (redacted from Synth-LLM transcripts). */
export const personaSecrets = (p: UpperBoundPersona): string[] => [
  p.secret,
  ...Object.values(p.extraHeaders ?? {}),
]

const PRIVILEGED = new Set(['owner', 'admin', 'administrator', 'superuser'])

/** Structural role resolution: owner = privileged persona of the first tenant, peer = its lower-privilege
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
