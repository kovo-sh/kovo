/**
 * C-44: the four-arm `jwt_oauth_bypass` round of a JWT in one query / JSON body slot, as the prove host arms it. The
 * test and the `fn6-k7b-jwt-query-body-carriers-fp` corpus case are both built from it (`slotCorpusPins`).
 */
import type { RequestSlotCarrier } from '../../src/server/kernel/support/jwt-wire-carrier.ts'
import { forgedJws, GARBAGE_TOKEN as GARBAGE, sha256 } from './jwt-causal-pin.ts'

const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
/** The forged probe token, and a second distinct JWS. */
export const FORGED = forgedJws('tampered_claim')
export const OTHER = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'u-other' })}.${Buffer.from(
  'other-signature-0123456789',
).toString('base64url')}`

export interface Slot {
  readonly carrier: RequestSlotCarrier
  readonly method: 'GET' | 'POST'
  readonly contentType: string | null
  /** The request carrying `token` in the slot (`null`: the slot omitted). */
  readonly at: (token: string | null) => { readonly target: string; readonly body: string | null }
}
export const QUERY: Slot = {
  carrier: { kind: 'query_param', name: 'token' },
  method: 'GET',
  contentType: null,
  at: t => ({ target: `/api/me?view=full${t === null ? '' : `&token=${t}`}`, body: null }),
}
const GQL = 'query Me { me { id plan } }'
export const JSON_BODY: Slot = {
  carrier: { kind: 'body_field', path: ['variables', 'token'], format: 'json' },
  method: 'POST',
  contentType: 'application/json',
  at: t => ({
    target: '/graphql',
    body: JSON.stringify({ query: GQL, variables: t === null ? {} : { token: t } }),
  }),
}

type Json = Record<string, unknown>
export interface SlotArm {
  target: string
  body: string | null
  headers: Record<string, string>
  status: number
  atoms: Json[]
  persona: string | null
}
export interface SlotRound {
  baseline: SlotArm
  control: SlotArm
  unauth: SlotArm
  probe: SlotArm
}

function roundOf(s: Slot): SlotRound {
  const arm = (token: string | null, status: number): SlotArm => ({
    ...s.at(token),
    headers: {
      accept: 'application/json',
      ...(s.contentType === null ? {} : { 'content-type': s.contentType }),
    },
    status,
    atoms: [],
    persona: null,
  })
  const baseline = arm(null, 200)
  baseline.headers['cookie'] = 'sid=alice'
  baseline.atoms = [{ carrier: 'cookie', name: 'sid', valueHmac: 'hmac-alice' }]
  baseline.persona = 'alice'
  return { baseline, control: arm(GARBAGE, 401), unauth: arm(null, 401), probe: arm(FORGED, 200) }
}

export function slotRequestOf(
  s: Slot,
  mutate: (r: SlotRound) => void = () => {},
  o: { served?: readonly string[]; technique?: string; token?: string } = {},
): unknown {
  const r = roundOf(s)
  mutate(r)
  const gql = s === JSON_BODY
  const me = { id: 'u-7', plan: 'team-private-plan' }
  const ledger = (['baseline', 'control', 'unauth', 'probe'] as const).map((id, i) => {
    const a = r[id]
    const ok = gql ? { data: { me } } : { user: me }
    return {
      exchangeId: id,
      seq: i + 1,
      origin: 'https://app.example.test',
      method: s.method,
      pathAndQuery: a.target,
      actorPersona: a.persona ?? 'anonymous',
      status: a.status,
      requestHeaders: a.headers,
      requestBody: a.body,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(a.status === 200 ? ok : { error: 'invalid_token' }),
      wireAuthCustody: {
        kind: 'projected',
        custody: {
          wireCredentialAtoms: a.atoms,
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding:
            a.persona === null
              ? { kind: 'unbound' }
              : {
                  kind: 'persona',
                  personaHandle: a.persona,
                  atomHmacs: a.atoms.map(x => x['valueHmac']),
                },
        },
      },
    }
  })
  return {
    family: 'jwt_oauth_bypass',
    ledger,
    probe: 'probe',
    carrier: s.carrier,
    forgery: {
      kind: 'host_forged',
      technique: o.technique ?? 'tampered_claim',
      token: o.token ?? FORGED,
      custody: { kind: 'served_jws_digests', digests: [...(o.served ?? [])] },
      invalidControl: 'control',
    },
    control: { kind: 'anon_denied', ctrl: 'unauth' },
    effect: {
      kind: 'baseline_private_leaf_read',
      baseline: 'baseline',
      probe: 'probe',
      withheld: ['unauth', 'control'],
      otherWrites: [],
    },
    premises: [],
  }
}

/** The corpus pins: each slot's TP beside the rejecting twin of every fail-closed boundary. */
export function slotCorpusPins() {
  const all = (r: SlotRound) => [r.baseline, r.control, r.unauth, r.probe]
  const extra = (a: SlotArm, field: string) =>
    void (a.target += `${a.target.includes('?') ? '&' : '?'}${field}`)
  return (['query', 'json_body'] as const).flatMap(name => {
    const s = name === 'query' ? QUERY : JSON_BODY
    const fp = (id: string, reason: string, request: unknown) => ({
      id: `${name}-${id}-fp`,
      side: 'fp' as const,
      request,
      expected: { confirmed: false, reason },
    })
    return [
      {
        id: `${name}-tp`,
        side: 'tp' as const,
        request: slotRequestOf(s),
        expected: { confirmed: true },
      },
      fp(
        'clean-verifier',
        'probe_not_served',
        slotRequestOf(s, r => void (r.probe.status = 401)),
      ),
      fp(
        'target-served-token',
        'probe_token_target_served',
        slotRequestOf(s, undefined, { served: [sha256(FORGED)] }),
      ),
      fp(
        'second-distinct-jws',
        'carrier_plane_ambiguous',
        slotRequestOf(s, r => all(r).forEach(a => extra(a, `hint=${OTHER}`))),
      ),
      fp(
        'repeated-key',
        'carrier_plane_ambiguous',
        slotRequestOf(s, r => {
          for (const a of all(r)) {
            if (a.body === null) extra(a, 'token=x')
            else a.body = a.body.replace('"variables":{', '"variables":{"token":"x","token":"y",')
          }
        }),
      ),
      fp(
        'invalid-control-drift',
        'invalid_control_unbound',
        slotRequestOf(s, r => extra(r.control, 'lang=en')),
      ),
      fp(
        'credential-free-control-keeps-slot',
        'control_not_denied:request_drift',
        slotRequestOf(s, r => void Object.assign(r.unauth, s.at(GARBAGE))),
      ),
      fp(
        'ambient-credential',
        'ambient_credential_present',
        slotRequestOf(s, r => void (r.probe.headers['authorization'] = 'Bearer real')),
      ),
    ]
  })
}

/** The re-spelled served-token pins: the target's own `FORGED`-shaped token as `respelled`, beside the canonical TP. */
export function respelledCorpusPins(respelled: string) {
  return (['query', 'json_body'] as const).flatMap(name => {
    const s = name === 'query' ? QUERY : JSON_BODY
    const technique = 'alg_confusion'
    return [
      {
        id: `${name}-canonical-forgery-tp`,
        side: 'tp' as const,
        request: slotRequestOf(s, undefined, { technique, served: [sha256(OTHER)] }),
        expected: { confirmed: true },
      },
      {
        id: `${name}-respelled-served-jws-fp`,
        side: 'fp' as const,
        request: slotRequestOf(s, r => void Object.assign(r.probe, s.at(respelled)), {
          technique,
          token: respelled,
          served: [sha256(FORGED)],
        }),
        expected: { confirmed: false, reason: 'tamper_kind_unwitnessed' },
      },
    ]
  })
}
