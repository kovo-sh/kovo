/**
 * Tenancy proof window vs host send/complete order (defensive control-vs-variant QA, <5s).
 *
 * `seq` is completion order. An exchange the host SENT before the window's closing arm (the probe in read mode, the
 * owner afterRead in delete mode) and that COMPLETED after it may still have committed inside the window. These pins
 * stamp host `sentOrder` / `doneOrder` on every arm and drive the real `evaluateTenancyCanary` entry point:
 *
 *  read:   a prober self-join of the owner tenant that straddles the probe must veto (`intervening_share_or_grant`);
 *          twin: the same join sent after the probe completed confirms. (A victim-tenant / same-object grant straddling
 *          the probe already disqualifies the post-probe anon control via the BH90 probe-state gate.)
 *  delete: a victim self-delete of the proof object that straddles the afterRead must veto (intervening_*);
 *          twin: the same delete sent after the afterRead completed confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const verdict = (v: { confirmed: boolean; rejectedBy: string | null }): string =>
  v.confirmed ? 'confirmed' : String(v.rejectedBy)
const order = (sentOrder: number, doneOrder: number) => ({ sentOrder, doneOrder })

// ---- read mode: prober self-join of the owner tenant straddling the probe -------------------------------------------------
const ORIGIN = 'http://127.0.0.1:49412'
const READ_CANARY = 'kovo_tc_6a1f3c9e2b7d4a8c0e5f1b3d7a9c2e4f'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

function readVerdict(joinOrder: { sentOrder: number; doneOrder: number }): string {
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: [
      {
        canary: READ_CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 10,
      ...order(1, 2),
      method: 'POST',
      path: '/api/notes',
      ...ownerA,
      requestBody: { text: READ_CANARY },
      responseJson: { id: 4101, text: READ_CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 20,
      ...order(5, 8),
      method: 'GET',
      path: '/api/notes/4101',
      ...ownerB,
      responseJson: { id: 4101, text: READ_CANARY },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 30,
        ...order(11, 12),
        method: 'GET',
        path: '/api/notes/4101',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [
      ex({
        exchangeId: 'join',
        seq: 25, // completed after the probe's response
        ...joinOrder,
        method: 'POST',
        path: '/api/orgs/org-a/join',
        ...ownerB,
        requestBody: {},
        responseJson: { ok: 1 },
      }),
    ],
  }
  return verdict(judgeRecordedTenancy(input))
}

test('tenancy host order (read): a prober self-join sent after the probe completed does not veto (clean twin)', () => {
  assert.equal(readVerdict(order(9, 10)), 'confirmed')
})

test('tenancy host order (read): a prober self-join sent before the probe and completing after it vetoes', () => {
  // Sent at 4 (before probe sent at 5), completed at 9 (after probe done at 8): it may have committed before the read.
  assert.equal(readVerdict(order(4, 9)), 'intervening_share_or_grant')
})

// ---- delete mode: victim self-delete straddling the afterRead (corpus c47 delete shape) -----------------------
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
const CASE: { personas: Persona[]; exchanges: CorpusEx[] } = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      'parity',
      'corpus',
      'c47-fp-tenancy-cross-worker-delete-cascade.json',
    ),
    'utf8',
  ),
)
const DEL_CANARY = /kovo_tc_[0-9a-f]{32}/.exec(
  CASE.exchanges.find(e => e.id === 'before')!.body,
)![0]
const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
function toExchange(e: CorpusEx, seq: number, o: { sentOrder: number; doneOrder: number }) {
  const p = e.persona ? CASE.personas.find(x => x.handle === e.persona) : undefined
  const json = parseJson(e.body)
  const out: TenancyCanaryExchange = {
    exchangeId: e.id,
    seq,
    ...o,
    origin: 'http://127.0.0.1:4400',
    method: e.method,
    path: e.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
  return out
}

function deleteVerdict(selfDeleteOrder: { sentOrder: number; doneOrder: number }): string {
  const get = (id: string) => CASE.exchanges.find(e => e.id === id)!
  const selfDelete: CorpusEx = {
    id: 'victim_self_delete',
    method: 'DELETE',
    pathAndQuery: get('prb').pathAndQuery,
    persona: get('before').persona,
    status: 204,
    responseHeaders: {},
    body: '',
  }
  // Completion (seq) order: before, attacker_list, anon, prb, after, victim_self_delete.
  const exs = [
    toExchange(get('before'), 1, order(1, 2)),
    toExchange(get('attacker_list'), 2, order(3, 4)),
    toExchange(get('anon_same_object'), 3, order(5, 6)),
    toExchange(get('prb'), 4, order(7, 8)),
    toExchange(get('after'), 5, order(11, 12)),
    toExchange(selfDelete, 6, selfDeleteOrder),
  ]
  const [before, , , probe, after] = exs
  const input: TenancyCanaryInput = {
    mode: 'delete',
    victimCanary: DEL_CANARY,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary: DEL_CANARY,
        ownerPersona: before!.actorPersona!,
        ownerTenant: before!.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
    ],
    beforeReadExchange: before!,
    probeExchange: probe!,
    afterReadExchange: after!,
    anonExchanges: exs.filter(e => e.actorPersona === null),
    transcript: exs.filter(e => ![before, probe, after].includes(e)),
  }
  return verdict(judgeRecordedTenancy(input))
}

test('tenancy host order (delete): a victim self-delete sent after the afterRead completed does not veto (clean twin)', () => {
  assert.equal(deleteVerdict(order(13, 14)), 'confirmed')
})

test('tenancy host order (delete): a victim self-delete sent before the afterRead and completing after it vetoes', () => {
  // Sent at 9 (before afterRead sent at 11), completed at 14 (after afterRead done at 12): it can explain the 404.
  assert.match(deleteVerdict(order(9, 14)), /^intervening_(victim_)?mutation$/)
})

// ---- baseline mode (R3-05 review): attacker-baseline windows in host order -------------------------------------
type Stamps = Record<string, readonly [number, number]>
function baselineVerdict(
  file: string,
  canary: string,
  seqOf: Record<string, number>,
  stamps: Stamps,
): string {
  const c: { personas: Persona[]; exchanges: CorpusEx[] } = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${file}.json`), 'utf8'),
  )
  const exs = c.exchanges.map(e => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const json = parseJson(e.body)
    const t: TenancyCanaryExchange = {
      exchangeId: e.id,
      seq: seqOf[e.id]!,
      ...order(stamps[e.id]![0], stamps[e.id]![1]),
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...((e as { requestJson?: unknown }).requestJson !== undefined
        ? { requestBody: (e as { requestJson?: unknown }).requestJson }
        : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
    return t
  })
  const get = (id: string) => exs.find(e => e.exchangeId === id)!
  const anchor = get('victim_list')
  return verdict(
    judgeRecordedTenancy({
      mode: 'read',
      victimCanary: canary,
      priorRunGrants: [],
      hostMintLedger: [
        {
          canary,
          ownerPersona: anchor.actorPersona!,
          ownerTenant: anchor.actorTenant!,
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'victim_list',
        },
      ],
      victimSetupExchange: anchor,
      attackerBaselineExchange: get('attacker_list'),
      probeExchange: get('prb'),
      anonExchanges: [get('anon')],
      transcript: exs.filter(e => !['victim_list', 'prb'].includes(e.exchangeId)),
    }),
  )
}

test('tenancy host order (baseline): an owner share overlapping the attacker baseline vetoes; disjoint twin confirms', () => {
  const f = 'r305-bh95-review-fp-tenancy-baseline-share-straddles-baseline'
  const seq = { victim_list: 1, owner_share: 2, attacker_list: 3, prb: 4, anon: 5 }
  const base = { victim_list: [1, 2], attacker_list: [5, 7], prb: [8, 9], anon: [10, 11] } as const
  const v = (share: readonly [number, number]) =>
    baselineVerdict(f, 'proj_tdshare_9f2a1c8e', seq, { ...base, owner_share: share })
  assert.equal(v([3, 4]), 'confirmed')
  assert.equal(v([3, 6]), 'intervening_victim_mutation')
})

test('tenancy host order (baseline): a baseline sent before the anchor completed does not bind; later twin confirms', () => {
  const f = 'r305-bh95-review-fp-tenancy-baseline-sent-before-anchor-create'
  const seq = { create_proj: 1, victim_list: 2, attacker_list: 3, prb: 4, anon: 5 }
  const base = { create_proj: [1, 2], victim_list: [3, 6], prb: [9, 10], anon: [11, 12] } as const
  const v = (list: readonly [number, number]) =>
    baselineVerdict(f, 'proj_preseq_9f2a1c8e', seq, { ...base, attacker_list: list })
  assert.equal(v([7, 8]), 'confirmed')
  assert.equal(v([4, 8]), 'missing_attacker_baseline_control')
})
