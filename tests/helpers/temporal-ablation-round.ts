/**
 * Sealed `temporal_revocation` rounds of a session of several credentials, for the kernel's credential-ablation rule:
 * `/api/me` shows the logout took effect, `/api/notes/n-1` is replayed after it. Each hop names the credentials it sent
 * (`sid`, `csrftoken`, `token`); the custody plane is the broker's own shape, one run-scoped atom per credential.
 */
import type { WireBindingHmac } from '../../src/server/core/ports/kernel-host-ports.ts'
import type { HostDeltaMint } from '../../src/server/kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type {
  TemporalCredentialAblation,
  TemporalRevocationCausalRequest,
} from '../../src/server/kernel/index.ts'

export const ME = '/api/me'
export const NOTE = '/api/notes/n-1'
const ORIGIN = 'https://app-a.example.test'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const DELTA: HostDeltaMint = {
  ...{ kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
}

export interface AblationHop {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly status: number
  /** The credentials sent (`[]`: an anonymous request). */
  readonly sends: readonly string[]
  /** The one credential the broker says it left out. */
  readonly withheld?: string
  readonly who?: string
  readonly body?: string
  readonly res?: unknown
  readonly setCookie?: string
}

const hmac = (who: string, name: string) => `hmac-${who}-${name}` as WireBindingHmac

function factOf(h: AblationHop, seq: number): RawFactExchangeInput {
  const who = h.who ?? 'alice'
  const atoms = h.sends.map(name => ({
    ...{ carrier: 'cookie' as const, name, valueHmac: hmac(who, name) },
  }))
  const cookie = h.sends.map(name => `${name}=${who}-${name}`).join('; ')
  const bound = atoms.length > 0
  return {
    ...{ exchangeId: h.id, seq, origin: ORIGIN, method: h.method, pathAndQuery: h.path },
    actorPersona: bound ? who : 'anonymous',
    status: h.status,
    requestHeaders: {
      accept: 'application/json',
      ...(h.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(bound ? { cookie } : {}),
    },
    requestBody: h.body ?? null,
    responseHeaders: {
      'content-type': 'application/json',
      ...(h.setCookie === undefined ? {} : { 'set-cookie': h.setCookie }),
    },
    responseBody:
      h.status === 204
        ? ''
        : JSON.stringify(h.res ?? (h.status < 300 ? { id: 'u-1' } : { error: 'unauthorized' })),
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: atoms,
        setCookieTransitions: [],
        livenessAblatedAtomHmac: h.withheld === undefined ? null : hmac(who, h.withheld),
        hostPersonaBinding: bound
          ? { kind: 'persona', personaHandle: who, atomHmacs: atoms.map(a => a.valueHmac) }
          : { kind: 'unbound' },
      },
    },
  }
}

export const read = (
  id: string,
  path: string,
  status: number,
  sends: readonly string[],
  over: Partial<AblationHop> = {},
): AblationHop => ({
  ...{ id, method: 'GET', path, status, sends },
  ...(path === NOTE && status === 200
    ? { res: { id: 'n-1', owner: 'u-1', body: 'own-data-7f3a' } }
    : {}),
  ...over,
})
export const write = (
  id: string,
  status: number,
  sends: readonly string[],
  over: Partial<AblationHop> = {},
): AblationHop => ({
  ...{ id, method: 'PATCH', path: NOTE, status, sends, body: JSON.stringify({ code: MINT }) },
  res: status === 200 ? { id: 'n-1', code: MINT } : { error: 'forbidden' },
  ...over,
})
export const logout = (sends: readonly string[]): AblationHop => ({
  ...{ id: 'revoke', method: 'POST', path: '/logout', status: 204, sends, body: '{}' },
})

/** The request over `hops`, in host order; the replay is a read of the note, or a write of a fresh value to it. */
export function ablationRequest(
  hops: readonly AblationHop[],
  credentialAblation: TemporalCredentialAblation<string> | null,
  replay: 'read' | 'write' = 'read',
): TemporalRevocationCausalRequest {
  return {
    family: 'temporal_revocation',
    ledger: hops.map((h, i) => factOf(h, i + 1)),
    revoke: 'revoke',
    effectWitness: { kind: 'served_then_denied', servedBefore: 'served', deniedAfter: 'denied' },
    postRevokeReplay: 'replay',
    revocationScope: { kind: 'credential_revoke', revocation: 'logout', loginRepeat: null },
    control: { kind: 'anon_denied', ctrl: 'anon' },
    effect:
      replay === 'read'
        ? { kind: 'read_replay_post_revoke', ownBefore: 'own', replay: 'replay', otherWrites: [] }
        : {
            kind: 'typed_state_delta',
            create: 'create',
            entityPath: [{ kind: 'key', key: 'id' }],
            fieldPath: [{ kind: 'key', key: 'code' }],
            hostMints: [DELTA],
            rounds: [{ mintId: 'm-1', baseline: 'base', write: 'replay', readback: 'after' }],
            otherWrites: [],
          },
    premises: [],
    ...(credentialAblation === null ? {} : { credentialAblation }),
  }
}

/** A read round whose session is `g0`; `between` is sent after the refused effect read and before the replay. */
export const readRound = (
  g0: readonly string[],
  between: readonly AblationHop[] = [],
  beforeRevoke: readonly AblationHop[] = [],
  afterReplay: readonly AblationHop[] = [],
): readonly AblationHop[] => [
  read('own', NOTE, 200, g0),
  read('served', ME, 200, g0),
  ...beforeRevoke,
  logout(g0),
  read('denied', ME, 401, g0),
  read('anon', NOTE, 401, []),
  ...between,
  read('replay', NOTE, 200, g0),
  ...afterReplay,
]

/** The same round with a write replay, read around by the note's owner. */
export const writeRound = (
  g0: readonly string[],
  between: readonly AblationHop[] = [],
): readonly AblationHop[] => {
  const owner = { who: 'owner' }
  const note = (code: string) => ({ ...owner, res: { id: 'n-1', code } })
  return [
    {
      ...{ id: 'create', method: 'POST', path: '/api/notes', status: 201, sends: ['sid'] },
      ...{ body: '{"code":"0"}', ...note('0') },
    },
    read('served', ME, 200, g0),
    logout(g0),
    read('denied', ME, 401, g0),
    write('anon', 401, []),
    ...between,
    read('base', NOTE, 200, ['sid'], note('0')),
    write('replay', 200, g0),
    read('after', NOTE, 200, ['sid'], note(MINT)),
  ]
}

export const JAR = ['sid', 'csrftoken'] as const
export const loo = (...ablations: string[]): TemporalCredentialAblation<string> => ({
  ...{ kind: 'leave_one_out', ablations },
})
export const subset = (...ablations: string[]): TemporalCredentialAblation<string> => ({
  kind: 'isolated_subset',
  servedBeforeSubset: 'served-a',
  deniedAfterSubset: 'denied-a',
  replaySubset: 'replay-a',
  ablations,
})
/** The hops of an isolated subset `a`: before the revoke, and between the refused effect read and the replay. */
export const subsetHops = (
  a: readonly string[],
  ablations: readonly AblationHop[] = [],
): readonly [readonly AblationHop[], readonly AblationHop[]] => [
  [read('served-a', ME, 200, a)],
  [read('denied-a', ME, 401, a), ...ablations, read('replay-a', NOTE, 200, a)],
]
