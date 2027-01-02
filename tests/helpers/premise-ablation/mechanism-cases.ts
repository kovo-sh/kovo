/**
 * Confirmed field-mask, identity-binding rounds of the premise-ablation suite, each with the evaluator
 * that judges it through the kernel facade.
 */
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../../../src/server/core/http/auth-custody-facts.ts'
import {
  buildEvidenceFactGraph,
  type FieldScopeRlsClaim,
  type IdentityBindingClaim,
  type MintedCanaryInput,
} from '../../../src/server/kernel/index.ts'
import { kernel } from './golden-metamorphs.ts'
import { ORIGIN, T1, T2, verdictOf, type Raw, type Verdict } from './lattice-cases.ts'
import { withAnonControl } from '../field-scope-anon-control.ts'

// ---- K2a field-scope differential mask -------------------------------------------------------------------------
export const K2A_CANARY = 'kovo_k2a_7c1e9b3f5a2d4e86b0'
export const K2A_OBJ = 'emp-42'
export function k2aEx(
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
  id?: string,
): Raw {
  return {
    exchangeId: id ?? `k2a-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    tenant: persona ? T1 : null,
    role: persona ? 'member' : null,
    status,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
export const K2A_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
export const k2aGql = (seq: number, persona: string | null, q: string, res: unknown, id?: string) =>
  k2aEx(seq, persona, 'POST', '/graphql', 200, { query: q }, res, id)
export const empNode = (salary: unknown) => ({
  id: K2A_OBJ,
  __typename: 'Employee',
  name: 'Alice',
  salary,
})
export const k2aMasked = (seq: number) =>
  k2aGql(
    seq,
    'p_low',
    K2A_Q,
    {
      data: { employee: empNode(null) },
      errors: [
        {
          message: 'Not authorized',
          extensions: { code: 'FORBIDDEN' },
          path: ['employee', 'salary'],
        },
      ],
    },
    `mask-${seq}`,
  )
export interface K2aCase {
  readonly id: string
  readonly exchanges: readonly Raw[]
  readonly mints: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
export function k2aCases(): K2aCase[] {
  const mint = k2aGql(
    1,
    'p_victim',
    `mutation { setSalary(id: "emp-42", salary: "${K2A_CANARY}") { id } }`,
    { data: { setSalary: { id: K2A_OBJ } } },
    'mint',
  )
  const priv = k2aGql(2, 'p_priv', K2A_Q, { data: { employee: empNode(K2A_CANARY) } }, 'priv')
  const nested = k2aGql(
    4,
    'p_low',
    'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }',
    {
      data: {
        team: { id: 't-1', members: [{ id: K2A_OBJ, __typename: 'Employee', pay: K2A_CANARY }] },
      },
    },
    'bypass',
  )
  const returning = k2aGql(
    4,
    'p_low',
    'mutation { updateEmployees(where: {id: "emp-42"}, set: {nickname: "z"}) { returning { id __typename salary } } }',
    { data: { updateEmployees: { returning: [empNode(K2A_CANARY)] } } },
    'bypass',
  )
  const restMint = k2aEx(
    1,
    'p_victim',
    'PATCH',
    '/api/employees/emp-42',
    200,
    { salary: K2A_CANARY },
    { id: K2A_OBJ, ok: true },
    'mint',
  )
  const restPriv = k2aEx(
    2,
    'p_priv',
    'GET',
    '/api/employees/emp-42',
    200,
    undefined,
    { id: K2A_OBJ, name: 'Alice', salary: K2A_CANARY },
    'priv',
  )
  // The REST round's low reader sits in T2 and is served the record with the field nulled.
  const restMasked = (seq: number): Raw => ({
    ...k2aEx(
      seq,
      'p_low',
      'GET',
      '/api/employees/emp-42',
      200,
      undefined,
      { id: K2A_OBJ, name: 'Alice', salary: null },
      `mask-${seq}`,
    ),
    tenant: T2,
  })
  const restBypass: Raw = {
    ...k2aEx(
      4,
      'p_low',
      'GET',
      '/api/reports/payroll-export?employeeId=emp-42',
      200,
      undefined,
      { rows: [{ id: K2A_OBJ, name: 'Alice', salary: K2A_CANARY }] },
      'bypass',
    ),
    tenant: T2,
  }
  const m: MintedCanaryInput = {
    value: K2A_CANARY,
    tenant: T1,
    persona: 'p_victim',
    mintExchangeId: 'mint',
    mintSeq: 1,
    objectId: K2A_OBJ,
  }
  const claim: FieldScopeRlsClaim = {
    canary: K2A_CANARY,
    objectId: K2A_OBJ,
    fieldPath: 'salary',
    privilegedExchangeId: 'priv',
    witnessExchangeId: 'bypass',
  }
  return [
    {
      id: 'k2a-graphql-nested-alias',
      exchanges: withAnonControl([mint, priv, k2aMasked(3), nested, k2aMasked(5)], 'bypass'),
      mints: [m],
      claim,
    },
    {
      id: 'k2a-graphql-mutation-returning',
      exchanges: withAnonControl([mint, priv, k2aMasked(3), returning, k2aMasked(5)], 'bypass'),
      mints: [m],
      claim,
    },
    {
      id: 'k2a-rest-export-read-bfla',
      exchanges: withAnonControl(
        [restMint, restPriv, restMasked(3), restBypass, restMasked(5)],
        'bypass',
      ),
      mints: [m],
      claim,
    },
  ]
}
export const evalK2a = (c: K2aCase): Verdict =>
  verdictOf(
    kernel.evaluateFieldScopeRls({
      graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints }),
      claim: c.claim,
    }),
  )

// ---- K4 identity binding ---------------------------------------------------------------------------------------
export const K4_CANARY = 'kovo_k4_3b7e1d9a5c2f8e40d6'
export const K4_TOKENS: Readonly<Record<string, string>> = {
  p_att: 'att-tok-4e9a1c7b2d8f3a65',
  p_vic: 'vic-tok-8d2b6f4e1a9c7b03',
}
export function k4Ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
  extra: Partial<Raw> = {},
): Raw {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: persona
      ? { authorization: `Bearer ${K4_TOKENS[persona] ?? 'unknown-token-000000'}` }
      : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
export interface K4Case {
  readonly id: string
  readonly exchanges: readonly Raw[]
  readonly mints: readonly MintedCanaryInput[]
  readonly claim: IdentityBindingClaim
}
export function k4Cases(): K4Case[] {
  const VIC = 'u_vic_01',
    WS = 'ws_vic_9c',
    DERIVED = 'dtk_5c4b3a2918f7e6d5c4'
  const mint = (objectId: string): MintedCanaryInput => ({
    value: K4_CANARY,
    persona: 'p_vic',
    mintExchangeId: 'mint',
    mintSeq: 1,
    objectId,
  })
  const claim: IdentityBindingClaim = {
    canary: K4_CANARY,
    attackerPrincipal: 'p_att',
    victimPrincipal: 'p_vic',
    credentialOwner: 'p_att',
    // Host custody of the victim principal (login email, JWT `sub`): R3-05 c55-k2 #8 only it may displace R's self.
    bindingExchangeId: 'bind',
    selfReadExchangeId: 'read',
    victimIdentifiers: ['vic@corp.test', VIC],
    idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
  }
  const vicMint = k4Ex(
    'mint',
    1,
    'p_vic',
    'PATCH',
    '/me',
    200,
    { bio: K4_CANARY },
    { id: VIC, email: 'vic@corp.test', bio: K4_CANARY },
  )
  const selfRead = (extra: Partial<Raw> = {}) =>
    k4Ex(
      'read',
      4,
      'p_att',
      'GET',
      '/me',
      200,
      undefined,
      { id: VIC, email: 'vic@corp.test', bio: K4_CANARY },
      extra,
    )
  return [
    {
      id: 'k4-oauth-link-hijack',
      mints: [mint(VIC)],
      claim,
      exchanges: [
        vicMint,
        k4Ex('pre', 2, 'p_att', 'GET', '/me', 200, undefined, {
          id: 'u_att_02',
          email: 'att@corp.test',
          bio: 'hi',
        }),
        k4Ex(
          'bind',
          3,
          'p_att',
          'GET',
          '/oauth/callback?state=st_2a9d41&code=cd_7e1b03',
          302,
          undefined,
          undefined,
        ),
        selfRead(),
      ],
    },
    {
      id: 'k4-workspace-invite-binding',
      mints: [mint(WS)],
      claim,
      exchanges: [
        // R3-05 c55-k2 #7: the victim minted c by updating the self-read route in place (host-attested victim self).
        k4Ex(
          'mint',
          1,
          'p_vic',
          'PATCH',
          '/me/workspace',
          200,
          { name: K4_CANARY },
          { id: VIC, ws: WS, name: K4_CANARY },
        ),
        // R3-05 c55-k2 #2 / #8: the self-read's host-attested principal is displaced (attacker -> victim), not merely its
        // workspace (a member's session context switch swaps that alone).
        k4Ex('pre', 2, 'p_att', 'GET', '/me/workspace', 200, undefined, {
          id: 'u_att_02',
          ws: 'ws_att_3f',
          name: 'mine',
        }),
        k4Ex(
          'bind',
          3,
          'p_att',
          'POST',
          '/invitations/accept',
          200,
          { code: 'q8Wz3Lm2Tx' },
          { ok: true },
        ),
        k4Ex('read', 4, 'p_att', 'GET', '/me/workspace', 200, undefined, {
          id: VIC,
          ws: WS,
          name: K4_CANARY,
        }),
      ],
    },
    {
      id: 'k4-derived-token-binding',
      mints: [mint(VIC)],
      claim,
      exchanges: [
        vicMint,
        k4Ex(
          'login',
          2,
          'p_att',
          'POST',
          '/auth/login',
          200,
          { user: 'p_att' },
          { token: DERIVED },
          { requestHeaders: {} },
        ),
        // Pre-binding control: same-shape /me read under the derived token lacks c (K4 pre_binding_control_missing premise).
        k4Ex(
          'ctl',
          3,
          'p_att',
          'GET',
          '/me',
          200,
          undefined,
          { id: 'u_att_02', bio: 'hi' },
          { requestHeaders: { authorization: `Bearer ${DERIVED}` } },
        ),
        k4Ex(
          'bind',
          4,
          'p_att',
          'POST',
          '/identities/link',
          200,
          { provider: 'idp', subject: 'vic@corp.test' },
          { linked: true },
          { requestHeaders: { authorization: `Bearer ${DERIVED}` } },
        ),
        selfRead({ seq: 5, requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
      ],
    },
  ]
}
export const evalK4 = (c: K4Case): Verdict =>
  verdictOf(
    kernel.evaluateIdentityBindingOracle({
      graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints }),
      claim: c.claim,
    }),
  )
/** Insert an exchange at position `at` and renumber seq so ordering stays strict. */
export const insertAt = (xs: readonly Raw[], at: number, x: Raw): Raw[] =>
  [...xs.slice(0, at), x, ...xs.slice(at)].map((e, i) => ({ ...e, seq: i + 1 }))
