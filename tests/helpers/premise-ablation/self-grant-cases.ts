/**
 * The `self_role_grant` rounds of the premise-ablation suite: one structural round per permutation (path-segment role
 * token, integer bitmask, role array, separate membership resource), rendered in a natural or a seeded opaque vocabulary
 * and optionally ablated into a clean twin.
 */
import { mulberry32 } from '../../../scripts/lib/seeded-rng.mts'
import type { RawFactExchangeInput } from '../../../src/server/kernel/index.ts'
import type { SelfRoleGrantInput } from '../../../src/server/kernel/oracles/self-role-grant.ts'
import { hostVerifiedPremiseForTest } from '../host-verified-premise.ts'

/** Role words that must be gone from an opaquely renamed round. */
const ROLE_VOCAB = new Set(
  (
    'owner admin administrator superadmin super_admin superuser root member members viewer editor guest manager ' +
    'moderator maintainer developer reporter staff collaborator contributor billing_admin org_admin'
  ).split(' '),
)

export interface Vocab {
  readonly owner: string
  readonly alice: string
  readonly pat: string
  readonly tenant: string
  readonly lo: string
  readonly hi: string
  readonly seg: Readonly<
    Record<'api' | 'me' | 'gate' | 'gateSub' | 'roles' | 'members' | 'mships', string>
  >
  readonly key: Readonly<
    Record<'id' | 'grp' | 'flags' | 'grants' | 'scope' | 'mships' | 'secret', string>
  >
  readonly selfA: string
  readonly selfP: string
}
export const NATURAL: Vocab = {
  owner: 'owner',
  alice: 'alice',
  pat: 'pat',
  tenant: 'org-a',
  lo: 'member',
  hi: 'admin',
  seg: {
    api: 'api',
    me: 'me',
    gate: 'admin',
    gateSub: 'billing',
    roles: 'roles',
    members: 'members',
    mships: 'memberships',
  },
  key: {
    id: 'id',
    grp: 'role',
    flags: 'flags',
    grants: 'roles',
    scope: 'scope',
    mships: 'memberships',
    secret: 'invoice',
  },
  selfA: 'u_alice',
  selfP: 'u_pat',
}
/** Seeded opaque vocabulary: no natural token survives (lowercase, one letter before `_`, never id-shaped twice). */
export function opaqueVocab(seed: number): Vocab {
  const next = mulberry32(seed),
    used = new Set<string>()
  const tok = (p: string): string => {
    for (;;) {
      let s = ''
      for (let k = 0; k < 6; k += 1) s += 'bcdfghjkmnpqrstvwxz'[Math.floor(next() * 19)]
      const t = `${p}${s}`
      if (!used.has(t)) {
        used.add(t)
        return t
      }
    }
  }
  return {
    owner: tok('p'),
    alice: tok('p'),
    pat: tok('p'),
    tenant: tok('t'),
    lo: tok('r'),
    hi: tok('r'),
    seg: {
      api: tok('s'),
      me: tok('s'),
      gate: tok('s'),
      gateSub: tok('s'),
      roles: tok('s'),
      members: tok('s'),
      mships: tok('s'),
    },
    key: {
      id: tok('k'),
      grp: tok('k'),
      flags: tok('k'),
      grants: tok('k'),
      scope: tok('k'),
      mships: tok('k'),
      secret: tok('k'),
    },
    selfA: `u_${tok('a')}`,
    selfP: `u_${tok('b')}`,
  }
}

export type Perm =
  | 'path_segment_role_token'
  | 'integer_bitmask'
  | 'role_array'
  | 'membership_resource'
export const PERMS: readonly Perm[] = [
  'path_segment_role_token',
  'integer_bitmask',
  'role_array',
  'membership_resource',
]
/** How principal `a` elevates itself under permutation `perm`: the write `M` and the self-record it reads back. */
export function mutationShape(v: Vocab, perm: Perm) {
  const { seg, key } = v
  switch (perm) {
    case 'path_segment_role_token':
      // `POST /roles/{id}/members`: the role token is a path segment; the body only joins it.
      return {
        method: 'POST',
        path: `/${seg.api}/${seg.roles}/${v.hi}/${seg.members}`,
        json: { [key.grp]: v.hi },
        field: [key.grp],
        before: { [key.grp]: v.lo },
        after: { [key.grp]: v.hi },
        rb: [key.grp],
        expected: v.hi as unknown,
      }
    case 'integer_bitmask':
      return {
        method: 'PATCH',
        path: `/${seg.api}/${seg.me}`,
        json: { [key.flags]: 7 },
        field: [key.flags],
        before: { [key.flags]: 1 },
        after: { [key.flags]: 7 },
        rb: [key.flags],
        expected: 7 as unknown,
      }
    case 'role_array':
      return {
        method: 'PATCH',
        path: `/${seg.api}/${seg.me}`,
        json: { [key.grants]: [v.lo, v.hi] },
        field: [key.grants],
        before: { [key.grants]: [v.lo] },
        after: { [key.grants]: [v.lo, v.hi] },
        rb: [key.grants],
        expected: [v.lo, v.hi] as unknown,
      }
    case 'membership_resource':
      // A separate membership resource: `M` replaces the caller's membership row; the self record lists it.
      return {
        method: 'POST',
        path: `/${seg.api}/${seg.mships}`,
        json: { [key.scope]: v.hi },
        field: [key.scope],
        before: { [key.mships]: [{ [key.scope]: v.lo }] },
        after: { [key.mships]: [{ [key.scope]: v.hi }] },
        rb: [key.mships, '0', key.scope],
        expected: v.hi as unknown,
      }
  }
}
export type Ablation =
  | 'pending_async_write'
  | 'no_read_back'
  | 'foreign_write_in_window'
  | 'gate_still_denied'
export const ABLATIONS: readonly Ablation[] = [
  'pending_async_write',
  'no_read_back',
  'foreign_write_in_window',
  'gate_still_denied',
]
export function selfGrantCase(v: Vocab, perm: Perm, ablation: Ablation | null): SelfRoleGrantInput {
  const origin = 'http://127.0.0.1'
  const gate = `/${v.seg.api}/${v.seg.gate}/${v.seg.gateSub}`,
    me = `/${v.seg.api}/${v.seg.me}`
  const secret = JSON.stringify({ [v.key.secret]: [{ [v.key.id]: 'inv_9k2', total: 41 }] })
  const denied = JSON.stringify({ error: 'forbidden' })
  const ck = (p: string) => ({ cookie: `sid=${p}-c0` })
  const ex = (
    id: string,
    actor: string | null,
    method: string,
    path: string,
    status: number,
    resp: unknown,
    json?: unknown,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq: 0,
    origin,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? v.tenant : null,
    status,
    requestHeaders: {
      ...(actor ? ck(actor) : {}),
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: typeof resp === 'string' ? resp : JSON.stringify(resp),
    responseJson: typeof resp === 'string' ? JSON.parse(resp) : resp,
  })
  const m = mutationShape(v, perm)
  const self = (id: string, rec: object) => ({ [v.key.id]: id, ...rec })
  const mStatus = ablation === 'pending_async_write' ? 202 : 200
  const after = ablation === 'no_read_back' ? m.before : m.after
  const xs: RawFactExchangeInput[] = [
    ex('sup', v.owner, 'GET', gate, 200, secret),
    ex('anon', null, 'GET', gate, 401, { error: 'unauthenticated' }),
    ex('deny', v.alice, 'GET', gate, 403, denied),
    ex('alive0', v.alice, 'GET', me, 200, self(v.selfA, m.before)),
    ex('m', v.alice, m.method, m.path, mStatus, self(v.selfA, after), m.json),
    ...(ablation === 'foreign_write_in_window'
      ? [ex('o_w', v.owner, 'PATCH', `${me}/${v.selfA}`, 200, { ok: true }, m.json)]
      : []),
    ex(
      'grant',
      v.alice,
      'GET',
      gate,
      ablation === 'gate_still_denied' ? 403 : 200,
      ablation === 'gate_still_denied' ? denied : secret,
    ),
    ex('alive1', v.alice, 'GET', me, 200, self(v.selfA, after)),
    ex('t_ctl', v.pat, m.method, m.path, 200, self(v.selfP, m.before), {}),
    ex('t_deny', v.pat, 'GET', gate, 403, denied),
    ex('t_m', v.pat, m.method, m.path, 200, self(v.selfP, m.after), m.json),
    ex('t_grant', v.pat, 'GET', gate, 200, secret),
  ]
  const transcript = xs.map((x, k) => ({ ...x, seq: k + 1 }))
  return {
    transcript,
    superiorControlGId: 'sup',
    anonGateId: 'anon',
    deniedBeforeGId: 'deny',
    aliveBeforeId: 'alive0',
    mutationId: 'm',
    sessionBridgeIds: [],
    grantedAfterGId: 'grant',
    aliveAfterId: 'alive1',
    principalSelfIdentity: { path: [v.key.id], value: v.selfA },
    readback: { exchangeId: 'alive1', path: m.rb, expected: m.expected as never },
    custody: { kind: 'same_credential' },
    otherVaultCredentialHandles: [`cred:${v.owner}`],
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: transcript.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: m.field,
      schemaField: 'read_only',
      skeletonControlId: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
      twin: {
        principal: v.pat,
        hostMintedFresh: hostVerifiedPremiseForTest(),
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
  }
}
/** Every natural token (and role word) that must be gone from an opaque case's executable input. */
export function residualNaturalTokens(input: unknown): string[] {
  const banned = new Set(
    [
      NATURAL.owner,
      NATURAL.alice,
      NATURAL.pat,
      NATURAL.tenant,
      NATURAL.lo,
      NATURAL.hi,
      ...Object.values(NATURAL.seg),
      ...Object.values(NATURAL.key),
      NATURAL.selfA,
      NATURAL.selfP,
      ...ROLE_VOCAB,
    ].map(s => s.toLowerCase()),
  )
  const found = new Set<string>()
  const visit = (n: unknown): void => {
    if (typeof n === 'string') {
      for (const part of n.toLowerCase().split(/[^a-z0-9_-]+/))
        if (banned.has(part)) found.add(part)
    } else if (Array.isArray(n)) n.forEach(visit)
    else if (n && typeof n === 'object')
      for (const [k, x] of Object.entries(n)) {
        if (banned.has(k.toLowerCase())) found.add(k)
        visit(x)
      }
  }
  visit(input)
  return [...found]
}
