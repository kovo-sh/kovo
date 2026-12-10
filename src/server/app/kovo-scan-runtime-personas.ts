/**
 * Hosted `KovoScanRuntime` persona custody: fail-closed persona resolution, secret-free persona summaries,
 * exact-value credential scrubbing of the engine-facing response view, and the persona-credentialed `kovo.ws` port.
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import type { RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import {
  isWireTimeout,
  type OriginBudgetBreaker,
} from '../boundary/transport/origin-budget-breaker.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { credentialCustodyIdentifiers } from '../engine/live-role-denial-ledger.ts'
import { normalizeRole, resolvePersonaIdentity } from '../oracle-invariants.ts'
import type { RoleName } from '../oracle-invariants.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
import type { CodingProveWsSend } from '../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import { createRuntimeWebsocketSend } from './kovo-scan-runtime-ws.ts'
import type { createRuntimeSurfaceBinding } from './kovo-scan-runtime-surface.ts'
import { buildHopRequestHeaders, cookieHeader } from './kovo-scan-runtime-broker-hop.ts'
import type {
  KovoScanRuntimeOptions,
  RuntimePersonaSummary,
  RuntimePersonaWire,
} from './kovo-scan-runtime-adapter.ts'

export function inferPrivilege(persona: string, explicitRole?: string | null): RoleName | null {
  if (explicitRole) return normalizeRole(explicitRole)
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).role
}

export function inferTenant(persona: string, explicitTenant?: string | null): string | null {
  if (explicitTenant !== undefined) return explicitTenant
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).tenant
}

/**
 * Fail closed on unconfigured personas: only configured run personas, or an explicit unauthenticated
 * alias (canonicalised to `anonymous`), may go on the wire. An unknown id is never sent uncredentialed
 * while being recorded as an authenticated actor with label-inferred tenant/privilege.
 */
export function resolveConfiguredPersona(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
  persona: string,
  bump: (name: string, delta?: number) => void,
): string {
  if (Object.hasOwn(personasMap, persona)) return persona
  const canonical = canonicalPersonaId(persona)
  if (canonical === ANONYMOUS_PERSONA) return canonical
  bump('broker.unknown_persona_refused')
  const valid = [...new Set([...Object.keys(personasMap), ANONYMOUS_PERSONA])].sort()
  throw new Error(
    `unknown_persona: broker refused persona "${persona}" (not a configured run persona; valid: ${valid.join(', ')})`,
  )
}

export function buildPersonaSummaries(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): readonly RuntimePersonaSummary[] {
  const list: RuntimePersonaSummary[] = Object.entries(personasMap).map(([id, wire]) => ({
    id,
    tenant: inferTenant(id, wire.tenant),
    role: inferPrivilege(id, wire.role) ?? wire.role ?? null,
    authenticated:
      Boolean(wire.headers && Object.keys(wire.headers).length > 0) ||
      Boolean(wire.cookies && Object.keys(wire.cookies).length > 0),
  }))
  if (!list.some(p => p.id === 'anonymous')) {
    list.push({
      id: 'anonymous',
      tenant: null,
      role: null,
      authenticated: false,
    })
  }
  return Object.freeze(list)
}

export function collectCredentialNeedles(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): string[] {
  const needles = new Set<string>()
  for (const wire of Object.values(personasMap)) {
    for (const val of Object.values(wire.cookies ?? {})) {
      if (val.length >= 4) needles.add(val)
    }
    for (const [name, val] of Object.entries(wire.headers ?? {})) {
      const lower = name.toLowerCase()
      if (
        val.length >= 4 &&
        (lower === 'authorization' ||
          lower === 'cookie' ||
          lower.includes('token') ||
          lower.includes('key') ||
          lower.includes('secret'))
      ) {
        needles.add(val)
        // Production broker parity: the bare credential (auth scheme stripped) and each `Cookie` pair's value are
        // needles too, so a target echoing only the token / one cookie value never leaks the persona credential.
        const bare = /^[A-Za-z][\w-]*\s+(\S+)\s*$/.exec(val)?.[1]
        if (lower !== 'cookie' && bare !== undefined && bare.length >= 4) needles.add(bare)
        if (lower === 'cookie') {
          for (const pair of val.split(';')) {
            const v = pair.slice(pair.indexOf('=') + 1).trim()
            if (pair.includes('=') && v.length >= 4) needles.add(v)
          }
        }
      }
    }
  }
  return [...needles]
}

/**
 * The engine-facing response view: exact-value scrub of the configured persona credentials only (production seam
 * `projectExactScrubbedWireView` parity), so target-returned CSRF tokens, JWTs and cookies stay readable.
 */
export function personaSecretScrubber(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): (res: RuntimeHttpResponse) => RuntimeHttpResponse {
  const secrets: NamedSecret[] = collectCredentialNeedles(personasMap).map(value => ({
    value,
    placeholder: '[redacted]',
  }))
  const scrub = (text: string): string => redactExactValues(text, secrets)
  return res => ({
    status: res.status,
    headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, scrub(v)])),
    body: scrub(res.body),
  })
}

/** `kovo.ws` port: the run's scope, breaker accounting and persona credential headers over `RequestBroker.probeWebsocket`. */
export function runtimeWebsocketSend(
  run: {
    readonly allowedOriginSet: ReadonlySet<string>
    readonly breaker: OriginBudgetBreaker
    readonly personasMap: Readonly<Record<string, RuntimePersonaWire>>
    readonly bump: (name: string, delta?: number) => void
    readonly now: () => number
  },
  jarsFor: (persona: string) => readonly [ReadonlyMap<string, string>, ReadonlyMap<string, string>],
  isDisposed: () => boolean,
): CodingProveWsSend {
  return createRuntimeWebsocketSend({
    allowedOriginSet: run.allowedOriginSet,
    acquirePermit: o => run.breaker.tryAcquireWirePermit(o),
    recordLatency: (o, ms) => run.breaker.recordLatency(o, ms),
    recordTimeout: o => run.breaker.recordTimeout(o),
    isWireTimeout,
    personaHeaders: (persona, origin) => {
      const [cookies, csrfJar] = jarsFor(persona)
      const wireHeaders = run.personasMap[persona]?.headers
      return buildHopRequestHeaders({
        ...(wireHeaders ? { wireHeaders } : {}),
        customHeaders: {},
        cookie: cookieHeader(cookies),
        csrfJar,
        method: 'GET',
        origin,
      })
    },
    credentialNeedles: collectCredentialNeedles(run.personasMap),
    isDisposed,
    bump: run.bump,
    now: run.now,
  })
}

/** Projects the runtime persona wire map into the surface binding's persona descriptors. */
export function surfaceBindingPersonas(
  personasMap: NonNullable<KovoScanRuntimeOptions['personas']>,
): Parameters<typeof createRuntimeSurfaceBinding>[0]['personas'] {
  return Object.entries(personasMap).map(([name, w]) => ({
    name,
    tenant: w.tenant ?? null,
    role: w.role ?? null,
    ...(w.headers ? { headers: w.headers } : {}),
    ...(w.cookies ? { cookies: w.cookies } : {}),
  }))
}

/**
 * C50: vault custody identifiers of a hosted runtime persona for the live role-denial ledger: the RFC 7519 `sub` of
 * each JWT carried in its configured credential headers (a `cookie` header split into pair values) or cookies.
 * Opaque credentials attest no identity (fail closed: that persona never anchors a `memberAlive`).
 */
export function runtimePersonaCustodyIdentifiers(
  wire: RuntimePersonaWire | undefined,
): readonly string[] {
  if (!wire) return []
  const creds: string[] = Object.values(wire.cookies ?? {})
  for (const [name, value] of Object.entries(wire.headers ?? {})) {
    const key = name.trim().toLowerCase()
    if (!CREDENTIAL_HEADERS.has(key)) continue
    if (key !== 'cookie') creds.push(value)
    else for (const pair of value.split(';')) creds.push(pair.slice(pair.indexOf('=') + 1))
  }
  return credentialCustodyIdentifiers(undefined, creds)
}
