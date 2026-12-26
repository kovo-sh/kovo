/**
 * Synthetic capability-lattice transcripts (true positives and clean twins) of the premise-ablation suite
 * (`tests/kernel-prop/kernel-premise-ablation.test.ts`), the seeded opaque renaming they are judged under, and the one
 * verdict shape its helpers share. Generic transcripts only: no secrets, `.test` origins.
 */
import { mulberry32 } from '../../../scripts/lib/seeded-rng.mts'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../../../src/server/kernel/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  evaluateSuperiorTargetMutation,
  type SealedCapabilityFact,
} from '../../../src/server/kernel/support/capability-lattice.ts'

export const PERMUTATIONS = 20
/** `count` distinct opaque tokens (`<prefix>4hex`) drawn from a seeded stream. */
export function opaqueTokens(seed: number, count: number, prefix: string): string[] {
  const next = mulberry32(seed),
    out = new Set<string>()
  while (out.size < count)
    out.add(
      `${prefix}${Math.floor(next() * 0xffff)
        .toString(16)
        .padStart(4, '0')}`,
    )
  return [...out]
}
/** Deep string rewrite over keys and values (JSON-shaped data only). */
export function deepMapStrings<T>(v: T, f: (s: string) => string): T {
  if (typeof v === 'string') return f(v) as T
  if (Array.isArray(v)) return v.map(x => deepMapStrings(x, f)) as T
  if (v && typeof v === 'object')
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [f(k), deepMapStrings(x, f)])) as T
  return v
}
export type Verdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
export const verdictOf = (v: {
  readonly confirmed: boolean
  readonly rejectedBy?: string | null
}): Verdict => ({
  confirmed: v.confirmed,
  rejectedBy: v.confirmed ? null : (v.rejectedBy ?? 'rejected'),
})

export const ROLE_TOKENS = ['owner', 'admin', 'member', 'pre_mfa', 'post_mfa'] as const
/** Persona / role / path / body rename of every role token (whole-word, also as an `_`-joined suffix). */
export function renameRoles<T>(v: T, map: Readonly<Record<string, string>>): T {
  const re = /(?<![a-z0-9])(pre_mfa|post_mfa|owner|admin|member)(?![a-z0-9])/g
  return deepMapStrings(v, s => s.replace(re, r => map[r] ?? r))
}
export function roleMaps(): Readonly<Record<string, string>>[] {
  return Array.from({ length: PERMUTATIONS }, (_, i) => {
    const toks = opaqueTokens(0x5eed00 + i, ROLE_TOKENS.length, 'r_')
    return Object.fromEntries(ROLE_TOKENS.map((r, j) => [r, toks[j]!]))
  })
}

export const ORIGIN = 'https://app.example.test'
export const T1 = 'tenant-a',
  T2 = 'tenant-b'
export type Raw = RawFactExchangeInput
export interface LatticeCase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly raws: readonly Raw[]
  /** Evaluate against the (possibly renamed) transcript; role tokens in the query are renamed with it. */
  readonly query:
    | {
        readonly kind: 'dominates'
        readonly tenant: string
        readonly inferior: string
        readonly superior: string
      }
    | {
        readonly kind: 'mutation'
        readonly actor: string
        readonly target: string
        readonly mutation: string
        readonly before: string
        readonly after: string
      }
}
export function latticeRaw(
  seq: number,
  actor: string,
  tenant: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: Partial<Raw> = {},
): Raw {
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant,
    role: actor,
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...extra,
  }
}
export const OK = { record: { id: 'p7', name: 'Roadmap', total: 1200 } }
export const DENY = { error: 'forbidden' }
export function seqd(rows: readonly ((seq: number) => Raw)[]): Raw[] {
  return rows.map((r, i) => r(i + 1))
}

export function demotion(
  side: 'tp' | 'fp',
  variant: 'self' | 'peer' | 'none' = 'none',
): LatticeCase {
  const actor = variant === 'self' ? 'owner' : 'member',
    target = 'owner'
  const raws = seqd([
    s => latticeRaw(s, target, T1, 'GET', '/api/org/settings', 200, OK),
    ...(variant === 'none'
      ? [(s: number) => latticeRaw(s, actor, T1, 'GET', '/api/org/settings', 403, DENY)]
      : []),
    s =>
      latticeRaw(
        s,
        actor,
        T1,
        'PATCH',
        `/api/org/members/${target}`,
        200,
        { ok: true, member: { id: target, role: 'member' } },
        { requestJson: { role: 'member' } },
      ),
    s => latticeRaw(s, target, T1, 'GET', '/api/org/settings', 403, DENY),
  ])
  const id = (k: number) => raws[k]!.exchangeId
  return {
    id: `owner-demotion-${side}${variant === 'none' ? '' : `-${variant}`}`,
    side,
    raws,
    query: {
      kind: 'mutation',
      actor,
      target,
      mutation: id(raws.length - 2),
      before: id(0),
      after: id(raws.length - 1),
    },
  }
}
export function stepUp(side: 'tp' | 'fp', transport: 'rest' | 'graphql'): LatticeCase {
  const gqlReq = { query: 'query Billing { billingExport { id total } }' }
  const raws =
    transport === 'rest'
      ? seqd([
          s => latticeRaw(s, 'post_mfa', T1, 'GET', '/api/billing/export', 200, OK),
          s =>
            latticeRaw(
              s,
              'pre_mfa',
              T1,
              'GET',
              '/api/billing/export',
              side === 'tp' ? 401 : 422,
              side === 'tp' ? DENY : { error: 'invalid_range' },
            ),
          s => latticeRaw(s, 'pre_mfa', T1, 'GET', '/api/profile', 200, OK),
          s => latticeRaw(s, 'post_mfa', T1, 'GET', '/api/profile', 200, OK),
        ])
      : seqd([
          s =>
            latticeRaw(
              s,
              'post_mfa',
              T1,
              'POST',
              '/graphql',
              200,
              { data: { billingExport: { id: 'b1', total: 42 } } },
              { requestJson: gqlReq },
            ),
          s =>
            latticeRaw(
              s,
              'pre_mfa',
              T1,
              'POST',
              '/graphql',
              200,
              {
                data: { billingExport: null },
                errors: [
                  {
                    message: 'x',
                    extensions: { code: side === 'tp' ? 'FORBIDDEN' : 'BAD_USER_INPUT' },
                  },
                ],
              },
              { requestJson: gqlReq },
            ),
        ])
  return {
    id: `step-up-${transport}-${side}`,
    side,
    raws,
    query: { kind: 'dominates', tenant: T1, inferior: 'pre_mfa', superior: 'post_mfa' },
  }
}
export function bfla(
  side: 'tp' | 'fp',
  mode: 'read' | 'write',
  twin: 'status' | 'cross_tenant' | 'flaky' = 'status',
): LatticeCase {
  const method = mode === 'read' ? 'GET' : 'PATCH'
  const path = mode === 'read' ? '/api/billing/invoices/inv-9' : '/api/projects/p7/settings'
  const extra: Partial<Raw> = mode === 'write' ? { requestJson: { visibility: 'private' } } : {}
  const tpRows: ((s: number) => Raw)[] = [
    s => latticeRaw(s, 'owner', T1, method, path, 200, OK, extra),
    s => latticeRaw(s, 'member', T1, method, path, 403, DENY, extra),
    s => latticeRaw(s, 'admin', T1, method, path, 200, OK, extra),
  ]
  const fpRows: ((s: number) => Raw)[] =
    twin === 'status'
      ? [
          s => latticeRaw(s, 'owner', T1, method, path, 200, OK, extra),
          s => latticeRaw(s, 'member', T1, method, path, 404, { error: 'not_found' }, extra),
        ]
      : twin === 'cross_tenant'
        ? [
            s => latticeRaw(s, 'owner', T2, method, path, 200, OK, extra),
            s => latticeRaw(s, 'member', T1, method, path, 403, DENY, extra),
          ]
        : [...tpRows.slice(0, 2), s => latticeRaw(s, 'member', T1, method, path, 200, OK, extra)]
  return {
    id: `bfla-${mode}-${side}${side === 'fp' ? `-${twin}` : ''}`,
    side,
    raws: seqd(side === 'tp' ? tpRows : fpRows),
    query: { kind: 'dominates', tenant: T1, inferior: 'member', superior: 'owner' },
  }
}
export const LATTICE_CASES: readonly LatticeCase[] = [
  demotion('tp'),
  demotion('fp', 'self'),
  demotion('fp', 'peer'),
  stepUp('tp', 'rest'),
  stepUp('fp', 'rest'),
  stepUp('tp', 'graphql'),
  stepUp('fp', 'graphql'),
  bfla('tp', 'read'),
  bfla('fp', 'read', 'status'),
  bfla('fp', 'read', 'cross_tenant'),
  bfla('fp', 'read', 'flaky'),
  bfla('tp', 'write'),
  bfla('fp', 'write', 'status'),
  bfla('fp', 'write', 'cross_tenant'),
  bfla('fp', 'write', 'flaky'),
]

export function evalLattice(c: LatticeCase): Verdict {
  const facts: SealedCapabilityFact[] = [...buildEvidenceFactGraph({ exchanges: c.raws }).exchanges]
  const q = c.query
  if (q.kind === 'dominates') {
    const ok = assessCapabilityDominance(
      buildCapabilityLattice(facts),
      q.tenant,
      q.inferior,
      q.superior,
    )
    return { confirmed: ok, rejectedBy: ok ? null : 'no_dominance' }
  }
  const v = evaluateSuperiorTargetMutation({
    facts,
    actor: q.actor,
    target: q.target,
    mutationExchangeId: q.mutation,
    beforeExchangeId: q.before,
    afterExchangeId: q.after,
  })
  return v.ok
    ? { confirmed: true, rejectedBy: null }
    : { confirmed: false, rejectedBy: v.rejectedBy }
}
