/**
 * Synthetic wire kit of the bounded model checker's family modules (`clean-twin-bmc-family-*.mts`): the host-recorded
 * exchange builder with its broker custody projection, the wire readings a family's `isCleanTwin` decides from, and the
 * expectation constructors. Pure; every host is `*.example.test`. It never imports a kernel predicate, so a family's
 * clean-twin reading stays independent of the guard it checks.
 */
import { createHash } from 'node:crypto'

import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  type BmcFamilyId,
  type BmcVerdict,
  type BoundedTrace,
  type CleanTwinExpectation,
  MALFORMED_SPEC,
} from './clean-twin-bmc.mts'

export type Headers = Readonly<Record<string, string>>
export type Exchange = RawFactExchangeInput

export const TARGET = 'https://app-a.example.test'
export const REDIRECT_STATUSES = [301, 302, 303, 307, 308] as const
export const JSON_HEADERS: Headers = { 'content-type': 'application/json' }

export const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')
export const headerOf = (h: Headers | null | undefined, name: string): string | null =>
  Object.entries(h ?? {}).find(([k]) => k.toLowerCase() === name)?.[1] ?? null
export const armOf = (t: BoundedTrace, role: string): Exchange | null => {
  const id = t.arms[role]
  return id === undefined ? null : (t.exchanges.find(ex => ex.exchangeId === id) ?? null)
}
export const is2xx = (ex: Exchange): boolean => {
  const status = ex.status ?? 0
  return status >= 200 && status < 300
}
export const isAuthDenied = (ex: Exchange): boolean => ex.status === 401 || ex.status === 403
export const credentialed = (ex: Exchange): boolean =>
  headerOf(ex.requestHeaders, 'authorization') !== null ||
  headerOf(ex.requestHeaders, 'cookie') !== null
/** The kernel owes a reject by `guard`; `allowedGuards`: the other exact guards a multiply-broken cell may trip first. */
export const must = (
  guard: string,
  why: string,
  allowedGuards: readonly string[] = [],
): CleanTwinExpectation => ({
  mustReject: true,
  guard,
  allowedGuards,
  why,
  allowMalformedSpec: false,
})
export const malformed = (why: string): CleanTwinExpectation => ({
  mustReject: true,
  guard: MALFORMED_SPEC,
  allowedGuards: [],
  why,
  allowMalformedSpec: true,
})
/** The trace's own facts make it a real bug: the kernel owes a confirmation. */
export const TRUE_POSITIVE: CleanTwinExpectation = { mustReject: false, indeterminate: false }

/** The kernel's rejection of a `family` trace by `rejectCode`. */
export const rejected = (family: BmcFamilyId, rejectCode: string, detail: string): BmcVerdict => ({
  confirmed: false,
  family,
  rejectCode,
  detail,
})

export const OWNER = 'alice'
export const PROFILE = JSON.stringify({
  user: { id: 'u-100', email: 'alice@app-a.example.test' },
  plan: 'pro',
})

const hmac = (value: string): WireBindingHmac =>
  sha256(`bmc-synthetic-run:${value}`) as WireBindingHmac
/** The broker's custody projection of a request header plane (the `sid` cookie is the host persona's vault atom). */
function custodyOf(headers: Headers): WireAuthCustodyPlane {
  const cookies = (headerOf(headers, 'cookie') ?? '')
    .split('; ')
    .filter(pair => pair !== '')
    .map(pair => pair.split('=') as [string, string])
  const atoms: WireCredentialAtom[] = cookies.map(([name, value]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(value),
  }))
  for (const name of ['authorization', 'x-auth-token']) {
    const value = headerOf(headers, name)
    if (value !== null) atoms.push({ carrier: 'header', name, valueHmac: hmac(value) })
  }
  const sid = cookies.find(([name]) => name === 'sid')?.[1]
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        sid === undefined
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
    },
  }
}

export interface Wire {
  readonly method: string
  readonly path: string
  readonly body: string | null
}
export interface Reply {
  readonly status: number
  readonly headers: Headers
  readonly body: string
}
export const json = (status: number, body: string): Reply => ({
  status,
  headers: JSON_HEADERS,
  body,
})
export const denied = (status: 401 | 403): Reply => json(status, '{"error":"denied"}')

/** One host-recorded exchange; `seq` is assigned by `ordered`. */
export function exchange(
  exchangeId: string,
  wire: Wire,
  credentials: Headers,
  reply: Reply,
): Exchange {
  const requestHeaders = {
    accept: 'application/json',
    ...(wire.body === null ? {} : JSON_HEADERS),
    ...credentials,
  }
  return {
    exchangeId,
    seq: 0,
    origin: TARGET,
    method: wire.method,
    pathAndQuery: wire.path,
    actorPersona: headerOf(credentials, 'cookie') === `sid=${OWNER}` ? OWNER : 'anonymous',
    status: reply.status,
    requestHeaders,
    requestBody: wire.body,
    responseHeaders: reply.headers,
    responseBody: reply.body,
    wireAuthCustody: custodyOf(requestHeaders),
  }
}
export const ordered = (exchanges: readonly Exchange[]): Exchange[] =>
  exchanges.map((ex, i) => ({ ...ex, seq: i + 1 }))

export const SESSION: Headers = { cookie: `sid=${OWNER}` }
