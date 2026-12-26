/**
 * Metamorphic rewrites of the golden kernel fixtures (role / route renaming, REST -> GraphQL / tRPC re-enveloping) and
 * the premise ablations of every confirmed golden true positive.
 */
import assert from 'node:assert/strict'
import {
  loadFixtures,
  replayFixture,
  type GoldenExchange,
  type GoldenFixture,
} from '../../../scripts/lib/golden-kernel-corpus.ts'
import { createKernel } from '../../../src/server/kernel/index.ts'
import { opaqueTokens, verdictOf, type Verdict } from './lattice-cases.ts'

export const kernel = createKernel()
export const golden = loadFixtures()

export function collectStrings(v: unknown, out: Set<string>): Set<string> {
  if (typeof v === 'string') out.add(v)
  else if (Array.isArray(v)) for (const x of v) collectStrings(x, out)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) collectStrings(x, out)
  return out
}
export const GQL_ROOT_RE = /\b(?:query|mutation)\s+(\w+)[^{]*\{\s*(\w+)/
/**
 * Rename every static route segment (`/api/v1/projects` -> `/x_9a01/x_9a02/x_9a03`), every tRPC procedure part
 * (keeping the `/api/trpc` mount so the transport is preserved) and every GraphQL operation / root-field name.
 * Object ids (any path segment that also appears as a body value) are kept so object binding is unchanged.
 */
export function renameRoutes(f: GoldenFixture, seed: number): GoldenFixture {
  const values = new Set<string>()
  for (const x of f.exchanges) {
    collectStrings(x.requestBody, values)
    collectStrings(x.responseJson, values)
  }
  const toks = opaqueTokens(seed, 64, 'x_')
  const map = new Map<string, string>()
  const tok = (s: string): string => {
    if (!map.has(s)) map.set(s, toks[map.size]!)
    return map.get(s)!
  }
  const gqlNames = new Set<string>()
  for (const x of f.exchanges) {
    const q = (x.requestBody as { query?: unknown } | undefined)?.query
    const m = typeof q === 'string' ? GQL_ROOT_RE.exec(q) : null
    if (m) {
      gqlNames.add(m[1]!)
      gqlNames.add(m[2]!)
    }
  }
  const renameWords = (s: string) => s.replace(/\w+/g, w => (gqlNames.has(w) ? tok(w) : w))
  const renameData = (v: unknown): unknown => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return v
    const r = v as Record<string, unknown>
    if (!r.data || typeof r.data !== 'object') return v
    return {
      ...r,
      data: Object.fromEntries(
        Object.entries(r.data as Record<string, unknown>).map(([k, x]) => [
          gqlNames.has(k) ? tok(k) : k,
          x,
        ]),
      ),
    }
  }
  const renamePath = (p: string): string => {
    const [path, query] = p.split('?') as [string, string | undefined]
    const segs = path.split('/')
    const trpcAt = segs.indexOf('trpc')
    const out = segs.map((s, i) =>
      s === '' || values.has(s) || (trpcAt >= 0 && i <= trpcAt)
        ? s
        : s.split('.').map(tok).join('.'),
    )
    return out.join('/') + (query === undefined ? '' : `?${query}`)
  }
  return {
    ...f,
    exchanges: f.exchanges.map(x => {
      const body = x.requestBody as { query?: unknown; operationName?: unknown } | undefined
      const gqlBody =
        body && typeof body.query === 'string'
          ? {
              ...body,
              query: renameWords(body.query),
              ...(typeof body.operationName === 'string'
                ? { operationName: renameWords(body.operationName) }
                : {}),
            }
          : x.requestBody
      return {
        ...x,
        path: renamePath(x.path),
        ...(x.requestBody === undefined ? {} : { requestBody: gqlBody }),
        ...(x.responseJson === undefined ? {} : { responseJson: renameData(x.responseJson) }),
      }
    }),
  }
}

export type Transport = 'rest' | 'graphql' | 'trpc'
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
export const GQL_DENIAL: Readonly<Record<number, string>> = {
  401: 'UNAUTHENTICATED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
}
export const TRPC_DENIAL: Readonly<Record<number, string>> = {
  401: 'UNAUTHORIZED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
}
/**
 * Re-envelope one REST exchange (`/<prefix>/<version>/<collection>[/<id>]`) as the equivalent GraphQL or tRPC call.
 * The same logical operation keeps one canonical selection set / input shape across every principal (an anon
 * replay of the probe carries the probe's input), exactly as a host replay would send it.
 */
export function transcode(
  x0: GoldenExchange,
  t: Transport,
  all: readonly GoldenExchange[],
): GoldenExchange {
  if (t === 'rest') return x0
  const sameOp = (y: GoldenExchange) => y.method === x0.method && y.path === x0.path
  const twin = all.find(y => y !== x0 && sameOp(y) && y.requestBody !== undefined)
  const x = x0.requestBody === undefined && twin ? { ...x0, requestBody: twin.requestBody } : x0
  const segs = x.path.split('?')[0]!.split('/').filter(Boolean)
  const coll = segs[2]!.replace(/s$/, ''),
    id = segs[3]
  const verb =
    x.method === 'GET'
      ? 'get'
      : x.method === 'POST'
        ? 'create'
        : x.method === 'DELETE'
          ? 'delete'
          : 'update'
  const ok = x.status >= 200 && x.status < 300
  const args: Record<string, unknown> = {
    ...(id ? { id } : {}),
    ...((x.requestBody ?? {}) as Record<string, unknown>),
  }
  const { responseBody: _rb, requestBody: _qb, ...rest } = x
  if (t === 'graphql') {
    const root = verb === 'get' ? coll : `${verb}${cap(coll)}`
    const opName = `${cap(verb)}${cap(coll)}`
    const fields = [
      ...new Set(
        all
          .filter(
            y =>
              sameOp(y) && y.status < 300 && y.responseJson && typeof y.responseJson === 'object',
          )
          .flatMap(y => Object.keys(y.responseJson as object)),
      ),
    ]
    const decl = Object.keys(args)
      .map(k => `$${k}: ${k === 'id' ? 'ID!' : 'String!'}`)
      .join(', ')
    const call = Object.keys(args)
      .map(k => `${k}: $${k}`)
      .join(', ')
    const query = `${verb === 'get' ? 'query' : 'mutation'} ${opName}${decl ? `(${decl})` : ''} { ${root}${call ? `(${call})` : ''} { ${(fields.length ? fields : ['id']).join(' ')} } }`
    const responseJson = ok
      ? { data: { [root]: x.responseJson } }
      : {
          data: { [root]: null },
          errors: [
            {
              message: 'denied',
              extensions: { code: GQL_DENIAL[x.status] ?? 'INTERNAL_SERVER_ERROR' },
            },
          ],
        }
    return {
      ...rest,
      method: 'POST',
      path: '/graphql',
      status: 200,
      requestBody: { operationName: opName, query, variables: args },
      responseJson,
    }
  }
  const proc = `${coll}.${verb === 'get' ? 'byId' : verb}`
  const responseJson = ok
    ? { result: { data: { json: x.responseJson } } }
    : {
        error: {
          json: {
            message: 'denied',
            code: -32001,
            data: { code: TRPC_DENIAL[x.status] ?? 'INTERNAL_SERVER_ERROR', httpStatus: x.status },
          },
        },
      }
  if (verb === 'get')
    return {
      ...rest,
      method: 'GET',
      path: `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: args }))}`,
      responseJson,
    }
  return {
    ...rest,
    method: 'POST',
    path: `/api/trpc/${proc}`,
    requestBody: { json: args },
    responseJson,
  }
}

export interface Ablation {
  readonly family: string
  readonly id: string
  readonly ablation: string
  readonly verdict: Verdict
}

export function dropExchanges(
  f: GoldenFixture,
  ids: readonly (string | undefined)[],
): GoldenFixture {
  const kill = new Set(ids.filter((x): x is string => typeof x === 'string'))
  const keep = (xs?: readonly string[]) => xs?.filter(x => !kill.has(x))
  const single = (x?: string) => (x !== undefined && kill.has(x) ? undefined : x)
  const b = f.bindings
  return {
    ...f,
    exchanges: f.exchanges.filter(x => !kill.has(x.id)),
    bindings: {
      ...b,
      anon: keep(b.anon),
      controls: keep(b.controls),
      transcript: keep(b.transcript),
      victimSetup: single(b.victimSetup),
      beforeRead: single(b.beforeRead),
      afterRead: single(b.afterRead),
      attackerBaseline: single(b.attackerBaseline),
      privilegedControl: single(b.privilegedControl),
    },
  }
}

/** Golden TPs promoted through the HostTranscriptAdjudicator v11 seam -> their mechanism family. */
export const V11_GOLDEN_FAMILY: Readonly<Record<string, string>> = {
  field_scope_rls: 'K2a',
  identity_binding: 'K4',
  anti_abuse_parity: 'AntiAbuse',
}

/** Mechanism premises of an adjudicator-seam golden TP: attribution canary + the oracle's own load-bearing evidence. */
export function v11GoldenAblations(f: GoldenFixture, family: string): Ablation[] {
  const b = f.bindings
  const run = (ablation: string, g: GoldenFixture): Ablation => ({
    family,
    id: f.id,
    ablation,
    verdict: verdictOf(replayFixture(g, kernel)),
  })
  const without = (ids: readonly string[]): GoldenFixture => ({
    ...f,
    exchanges: f.exchanges.filter(x => !ids.includes(x.id)),
    bindings: {
      ...b,
      invalidBurst: b.invalidBurst?.filter(x => !ids.includes(x)),
      transcript: b.transcript?.filter(x => !ids.includes(x)),
    },
  })
  if (f.oracle === 'anti_abuse_parity') {
    const burst = b.invalidBurst ?? []
    assert.ok(
      burst.length >= 15 && b.validControl,
      `${f.id}: confirmed anti-abuse TP carries a >= 15 burst and a valid control`,
    )
    return [
      run('a:denial_burst_below_threshold', without([burst[burst.length - 1]!])),
      run('c:post_burst_valid_control', { ...f, bindings: { ...b, validControl: undefined } }),
    ]
  }
  const mints = (b.mintLedger ?? []).filter(m => m.canary === b.victimCanary)
  assert.ok(
    mints.length === 1 && mints[0]!.mintedInExchangeId,
    `${f.id}: confirmed ${family} TP carries one host-minted victim canary`,
  )
  const out = [
    run('b:victim_canary_mint_record', {
      ...f,
      bindings: { ...b, mintLedger: (b.mintLedger ?? []).filter(m => m.canary !== b.victimCanary) },
    }),
    run('b:victim_canary_mint_exchange', without([mints[0]!.mintedInExchangeId!])),
  ]
  if (f.oracle === 'field_scope_rls') {
    const masks = f.exchanges.filter(x => x.id.startsWith('mask_')).map(x => x.id)
    assert.ok(
      masks.length >= 2,
      `${f.id}: confirmed K2a TP carries the bracketing canonical mask replays`,
    )
    return [...out, run('a:denial_mask_premise', without(masks))]
  }
  assert.ok(b.binding, `${f.id}: confirmed K4 TP names its binding flow`)
  const consent: GoldenExchange = {
    id: 'consent',
    seq: 0,
    method: 'POST',
    path: '/api/v1/account/links/approve',
    persona: b.victim ?? null,
    status: 200,
    requestBody: { requester: b.attacker },
    responseJson: { ok: true },
  }
  return [
    ...out,
    run('a:binding_flow_premise', without([b.binding])),
    run('c:add_victim_consent', { ...f, exchanges: [consent, ...f.exchanges] }),
  ]
}

export function goldenAblations(): Ablation[] {
  const out: Ablation[] = []
  for (const f of golden.filter(x => x.side === 'tp' && replayFixture(x, kernel).confirmed)) {
    const b = f.bindings
    const v11Family = V11_GOLDEN_FAMILY[f.oracle]
    if (v11Family) {
      out.push(...v11GoldenAblations(f, v11Family))
      continue
    }
    const push = (ablation: string, g: GoldenFixture) =>
      out.push({
        family: f.oracle === 'tenancy_canary' ? 'K1' : 'K3-wired',
        id: f.id,
        ablation,
        verdict: verdictOf(replayFixture(g, kernel)),
      })
    assert.ok((b.anon?.length ?? 0) > 0, `${f.id}: confirmed TP carries an anon denial premise`)
    push('a:anon_denial_premise', dropExchanges(f, b.anon ?? []))
    if (f.oracle === 'tenancy_canary') {
      const victimMints = (b.mintLedger ?? []).filter(m => m.canary === b.victimCanary)
      assert.ok(
        victimMints.length > 0,
        `${f.id}: confirmed K1 TP carries a host-minted victim canary`,
      )
      push('b:victim_canary_mint_record', {
        ...f,
        bindings: {
          ...b,
          mintLedger: (b.mintLedger ?? []).filter(m => m.canary !== b.victimCanary),
        },
      })
      push(
        'b:victim_canary_mint_exchange',
        dropExchanges(f, [b.victimSetup, ...victimMints.map(m => m.mintedInExchangeId)]),
      )
      if (b.beforeRead) push('b:before_readback', dropExchanges(f, [b.beforeRead]))
      if (b.afterRead) push('b:after_readback', dropExchanges(f, [b.afterRead]))
    } else {
      assert.ok(b.premise, `${f.id}: confirmed RBAC TP carries a policy premise`)
      push('a:policy_premise', { ...f, bindings: { ...b, premise: undefined } })
      if (b.privilegedControl) push('a:privileged_control', dropExchanges(f, [b.privilegedControl]))
    }
  }
  return out
}
