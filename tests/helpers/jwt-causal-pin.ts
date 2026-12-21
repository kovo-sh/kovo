/**
 * P2-2B-2: `jwt_oauth_bypass` pins on the causal kernel (the retired `protocol-state-jwt.ts` sub-oracle is gone).
 *
 * `jwtCausalPinVerdict` judges a corpus pin's stored `JwtOauthBypassCausalRequest` through `kernel.evaluateCausalProof`
 * (`settleCausalProofRequest` -> `adaptJwtOauthBypass`); its `rejectedBy` is `<rejectCode>:<typed reason>`.
 * `jwtCausalRequestOf` re-authors a legacy four-arm round (genuine baseline, garbage-token control, credential-free
 * control, forged probe) as the causal request the prove host would arm from the same wire: the baseline rides the
 * host-issued `sid` session, the control a garbage bearer, the probe a real forged compact JWS the target never served,
 * and every non-credential header / body / status / response plane is the arm's own. Arms are cited in causal order
 * (baseline, invalid control, credential-free control, probe) over the round's own sequence numbers.
 */
import { createHash } from 'node:crypto'
import { createKernel, type JwtOauthBypassCausalRequest } from '../../src/server/kernel/index.ts'

type Json = Record<string, unknown>
/** A legacy protocol-state arm (`ProtocolReadArm`-shaped corpus record). */
export type LegacyJwtArm = Json
export interface LegacyJwtRound {
  readonly tamperKind: string
  readonly validBaseline: LegacyJwtArm | null
  readonly invalidControl: LegacyJwtArm | null
  readonly unauthControl: LegacyJwtArm | null
  readonly tamperedProbe: LegacyJwtArm | null
}

const b64u = (v: unknown) =>
  Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url')
export const sha256 = (t: string) => createHash('sha256').update(t).digest('hex')
const SIG = Buffer.from('forged-signature-bytes-0123456789ab').toString('base64url')
/** The host's invalid-credential control token (never a JWS). */
export const GARBAGE_TOKEN = 'kovo-invalid-jws-control'

/** A forged compact JWS witnessing `kind` (`alg_none`: unsecured; otherwise re-signed with a foreign issuer claim). */
export function forgedJws(kind: string): string {
  if (kind === 'alg_none')
    return `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ sub: 'u-guest' })}.`
  const claims = { sub: 'u-guest', iss: 'https://idp-b.example.test' }
  return `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}.${SIG}`
}

const hmac = (v: string) => `hmac-${v}`
const lower = (h: Json) =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), String(v)]))

/** Broker wire-auth custody of a request header plane (`sid` cookie = the host persona binding). */
function custodyOf(h: Record<string, string>) {
  const l = lower(h)
  const cookies = (l['cookie'] ?? '')
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
    .map(c => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)] as const)
  const atoms: object[] = cookies.map(([name, v]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  if (l['authorization'] !== undefined)
    atoms.push({ carrier: 'header', name: 'authorization', valueHmac: hmac(l['authorization']) })
  const sid = cookies.find(([n]) => n === 'sid')?.[1]
  const binding =
    sid === undefined
      ? { kind: 'unbound' }
      : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] }
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: binding,
    },
  }
}

/** The arm's own request headers minus the legacy credential placeholder (`authorization`), plus `cred`. */
function headersOf(a: LegacyJwtArm, cred: Record<string, string>): Record<string, string> {
  const own = Object.entries((a['requestHeaders'] as Json | undefined) ?? {}).filter(
    ([k]) => k.toLowerCase() !== 'authorization',
  )
  return { accept: 'application/json', ...cred, ...Object.fromEntries(own) } as Record<
    string,
    string
  >
}

function exchangeOf(a: LegacyJwtArm, seq: number, requestHeaders: Record<string, string>) {
  const body = a['responseBody']
  const responseBody =
    typeof body === 'string'
      ? body
      : a['responseJson'] !== undefined
        ? JSON.stringify(a['responseJson'])
        : ''
  return {
    wireAuthCustody: custodyOf(requestHeaders),
    exchangeId: a['exchangeId'],
    seq,
    origin: a['origin'],
    method: a['method'],
    pathAndQuery: a['pathAndQuery'],
    actorPersona: (a['principalId'] as string | null | undefined) ?? 'anonymous',
    status: a['status'],
    requestHeaders,
    // A pre-parsed legacy `requestJson` is the arm's raw JSON wire body.
    requestBody:
      a['requestBody'] ??
      (a['requestJson'] === undefined ? null : JSON.stringify(a['requestJson'])),
    responseHeaders: a['responseHeaders'] ?? { 'content-type': 'application/json' },
    responseBody,
  }
}

export interface JwtCausalOptions {
  /** The probe's wire token (default: a fresh forgery of the declared kind the target never served). */
  readonly token?: string
  /** SHA-256 of every JWS the target served in the round (default: none). */
  readonly servedDigests?: readonly string[]
  /** The baseline's credential headers (default: the host-issued `sid` session of its principal). */
  readonly baselineCred?: Record<string, string>
}

/** Re-authors a legacy four-arm `jwt_oauth_bypass` round as the causal request (see module doc). */
export function jwtCausalRequestOf(
  input: LegacyJwtRound,
  o: JwtCausalOptions = {},
): JwtOauthBypassCausalRequest {
  const [b, c, u, p] = [
    input.validBaseline,
    input.invalidControl,
    input.unauthControl,
    input.tamperedProbe,
  ]
  if (!b || !c || !u || !p) throw new TypeError('jwtCausalRequestOf: every legacy arm is required')
  const token = o.token ?? forgedJws(input.tamperKind)
  const persona = (a: LegacyJwtArm): Record<string, string> =>
    a['principalId'] ? { cookie: `sid=${String(a['principalId'])}` } : {}
  const presents = (a: LegacyJwtArm) =>
    Object.keys((a['requestHeaders'] as Json | undefined) ?? {}).some(
      k => k.toLowerCase() === 'authorization',
    )
  const bAuth = lower((b['requestHeaders'] as Json | undefined) ?? {})['authorization']
  const cAuth = lower((c['requestHeaders'] as Json | undefined) ?? {})['authorization']
  const baselineCred = o.baselineCred ?? { cookie: `sid=${String(b['principalId'] ?? 'alice')}` }
  // A legacy control dropping the baseline's credential sends none, a blanked carrier stays blank, and one replaying
  // the baseline's verbatim sends the genuine credential; any other control carries the host garbage token.
  const controlCred: Record<string, string> =
    presents(b) && !presents(c)
      ? {}
      : cAuth !== undefined && cAuth.trim() === ''
        ? { authorization: cAuth }
        : cAuth !== undefined && cAuth === bAuth
          ? baselineCred
          : { authorization: `Bearer ${GARBAGE_TOKEN}` }
  const unauthFp = u['credentialFingerprint']
  const seqs = [b, c, u, p].map(a => Number(a['seq'])).sort((x, y) => x - y)
  const ledger = [
    exchangeOf(b, seqs[0]!, headersOf(b, baselineCred)),
    exchangeOf(c, seqs[1]!, headersOf(c, { ...persona(c), ...controlCred })),
    exchangeOf(u, seqs[2]!, {
      ...headersOf(u, persona(u)),
      ...(unauthFp ? { authorization: `Bearer ${String(unauthFp)}` } : {}),
    }),
    exchangeOf(p, seqs[3]!, headersOf(p, { ...persona(p), authorization: `Bearer ${token}` })),
  ]
  const id = (a: LegacyJwtArm) => String(a['exchangeId'])
  return {
    family: 'jwt_oauth_bypass',
    ledger,
    probe: id(p),
    carrier: { kind: 'authorization_bearer' },
    forgery: {
      kind: 'host_forged',
      technique: input.tamperKind,
      token,
      custody: { kind: 'served_jws_digests', digests: [...(o.servedDigests ?? [])] },
      invalidControl: id(c),
    },
    control: { kind: 'anon_denied', ctrl: id(u) },
    effect: {
      kind: 'baseline_private_leaf_read',
      baseline: id(b),
      probe: id(p),
      withheld: [id(u), id(c)],
      otherWrites: [],
    },
    premises: [],
  } as unknown as JwtOauthBypassCausalRequest
}

export interface JwtCausalVerdict {
  readonly confirmed: boolean
  /** `<rejectCode>:<typed reason>` of a refusal (`undefined` when confirmed). */
  readonly rejectedBy: string | undefined
  readonly reason: string
}

const kernel = createKernel()

/** `kernel.evaluateCausalProof` of one causal `jwt_oauth_bypass` request. */
export function jwtCausalVerdict(request: unknown): JwtCausalVerdict {
  const r = kernel.evaluateCausalProof(request as JwtOauthBypassCausalRequest)
  if (r.ok) return { confirmed: true, rejectedBy: undefined, reason: 'confirmed' }
  const u = r.unsat as { code?: unknown; reason?: unknown }
  const why = String(('cause' in r.unsat ? u.code : u.reason) ?? '')
  return { confirmed: false, rejectedBy: `${r.rejectCode}:${why}`, reason: why }
}

/** A corpus `jwt_oauth_bypass` pin: a stored causal request (`request`) plus its side and pinned rejecter. */
export interface JwtCausalPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: 'jwt_oauth_bypass'
  readonly expectedRejectedBy?: string
  readonly request: unknown
}

export const isJwtCausalPin = (p: { readonly oracle: string }): p is JwtCausalPin =>
  p.oracle === 'jwt_oauth_bypass'

/** Judges a corpus pin's stored causal request on the kernel. */
export const jwtCausalPinVerdict = (p: JwtCausalPin): JwtCausalVerdict =>
  jwtCausalVerdict(p.request)

/**
 * `request` re-forged with a fresh JWS of its own technique the target never served (and the baseline's bearer, if any,
 * dropped): a custody-vetoed pin whose arms are sound confirms once re-forged, so its veto is the custody, never the arms.
 */
export function reforged(request: unknown): JwtOauthBypassCausalRequest {
  const r = structuredClone(request) as Json & {
    ledger: Json[]
    probe: string
    effect: { baseline: string }
    forgery: Json & { technique: string }
  }
  const token = forgedJws(r.forgery.technique)
  const reheader = (ex: Json, h: Record<string, string>) => ({
    ...ex,
    requestHeaders: h,
    wireAuthCustody: custodyOf(h),
  })
  r.ledger = r.ledger.map(ex => {
    const h = ex['requestHeaders'] as Record<string, string>
    if (ex['exchangeId'] === r.probe)
      return reheader(ex, { ...h, authorization: `Bearer ${token}` })
    if (ex['exchangeId'] !== r.effect.baseline) return ex
    return reheader(
      ex,
      Object.fromEntries(Object.entries(h).filter(([k]) => k.toLowerCase() !== 'authorization')),
    )
  })
  r['forgery'] = { ...r.forgery, token, custody: { kind: 'served_jws_digests', digests: [] } }
  return r as unknown as JwtOauthBypassCausalRequest
}
