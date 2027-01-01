/**
 * @kernel
 * CC0405-D4: a hermetic fork round stays closed when the owner sends its query-carrying locator again, byte for byte,
 * inside the window; any other query, parameter, object, sender or header plane still refuses it. The first half holds the
 * pure core to paired pins over the production `sealLiveEvidenceView`. The second proves the same round over the real
 * in-process host and 127.0.0.1 apps: the vulnerable app confirms, its guarded twin does not, and a refused round's
 * settlement names the very hop that opened it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { rejectHintOf } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const [NOTE_A, NOTE_B] = ['nt_a1ice0wn', 'nt_b0bfresh']

interface Hop {
  readonly id: string
  readonly who: 'alice' | 'bob'
  readonly target: string
  readonly method?: string
  readonly body?: string
  readonly status?: number
  readonly json?: unknown
  readonly sent?: Readonly<Record<string, string>>
  /** Host stamps (default: strictly sequential hops). */
  readonly span?: readonly [number, number]
}
const control: Hop = { id: 'control', who: 'alice', target: `/api/notes/${NOTE_A}?view=full` }
const plant: Hop = {
  ...{ id: 'plant', who: 'bob', target: '/api/notes', method: 'POST', status: 201 },
  ...{ body: JSON.stringify({ title: CANARY }), json: { id: NOTE_B } },
}
const locator: Hop = { id: 'locator', who: 'bob', target: `/api/notes/${NOTE_B}?view=full` }
const probe: Hop = { id: 'probe', who: 'alice', target: locator.target }
const repeat: Hop = { ...locator, id: 'extra' }

/** The core's verdict on `hops`, and the ids of the hops a refusal names. */
function judge(hops: readonly Hop[]): { readonly verdict: string; readonly openedBy: string[] } {
  const headersOf = (h: Hop): Record<string, string> => ({
    ...{ accept: 'application/json', authorization: `Bearer tok-${h.who}` },
    ...(h.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...h.sent,
  })
  const view = sealLiveEvidenceView(
    hops.map((h, i) => {
      const text = JSON.stringify(h.json ?? { title: CANARY })
      const [sent, done] = h.span ?? [i * 10 + 1, i * 10 + 5]
      return {
        ...{ exchangeId: h.id, epoch: { id: 'round' }, seq: i + 1, target: h.target },
        ...{ sent, done, status: h.status ?? 200 },
        responseBody: {
          ...{ kind: 'raw_wire' as const, text, wireBytes: Buffer.byteLength(text) },
          ...{ declaredBytes: null, captureTruncated: false },
        },
        request: {
          ...{ origin: 'https://app-a.example.test', method: h.method ?? 'GET' },
          ...{
            headers: headersOf(h),
            attestedAuthHeaders: ['authorization'],
            body: h.body ?? null,
          },
        },
        wire: {
          requestHeaders: Object.entries(headersOf(h)),
          responseHeaders: [['content-type', 'application/json'] as const],
          responseSetCookieTruncated: false,
        },
      }
    }),
  )
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const arms = { ownerPlantRef: r('plant'), ownerLocatorRef: r('locator'), probeRef: r('probe') }
  const result = evaluateUniverseIsolation({
    ...{ view, ...arms, scope: { kind: 'policy_open' } },
    universe: {
      ...{ kind: 'hermetic_s0_fork', forkId: 'fk_9a2c' as ForkId, s0Epoch: 'ep_01' as S0EpochId },
      ...{ heapEpoch: 0, sessionCustody: 's0_immutable_vault' },
      ledgerDispatches: hops.map(h => r(h.id)),
    },
    template: {
      kind: 'g_template_address_only',
      proberOwnControlRef: r('control'),
      bornInRoundAddressAtoms: [NOTE_B],
    },
    ledger: hops.map(h => ({
      ...{ ref: r(h.id), principal: h.who },
      request: {
        ...{ method: h.method ?? 'GET', target: h.target, body: h.body ?? null },
        ...{ headers: foldRequestHeaders(headersOf(h)), attestedAuthHeaders: ['authorization'] },
      },
    })),
    effect: {
      ...{ kind: 'canary_disclosure', ...arms },
      victimMint: { canary: CANARY, plantedAtRef: r('plant') },
    },
  })
  const opened: readonly AttestedExchangeRef[] = 'openedBy' in result ? result.openedBy : []
  return {
    verdict: result.kind === 'refused' ? result.code : result.kind,
    openedBy: hops.filter(h => opened.includes(r(h.id))).map(h => h.id),
  }
}
const inWindow = (...extra: readonly Hop[]) => judge([control, plant, locator, ...extra, probe])
const ISOLATED = { verdict: 'isolated', openedBy: [] }
const OPENED = { verdict: 'in_fork_intervening_mutation', openedBy: ['extra'] }

describe('CC0405-D4: the owner repeats its query-carrying locator inside a fork round', () => {
  it('TP: the exact repeat, once or twice, leaves the round isolated', () => {
    assert.deepEqual(inWindow(repeat), ISOLATED)
    assert.deepEqual(inWindow(repeat, { ...repeat, id: 'again' }), ISOLATED)
    const last = [control, plant, repeat, locator, probe]
    assert.deepEqual(judge(last), ISOLATED, 'the host cites the last read before the probe')
  })

  const note = `/api/notes/${NOTE_B}`
  const twins: Readonly<Record<string, Partial<Hop>>> = {
    'a differing query value': { target: `${note}?view=public` },
    'an extra query parameter': { target: `${note}?view=full&share=1` },
    'a repeated query parameter': { target: `${note}?view=full&view=full` },
    'a differing key case': { target: `${note}?View=full` },
    'another spelling of the same value': { target: `${note}?view=%66ull` },
    'a foreign object': { target: '/api/notes/nt_c4rolown?view=full' },
    'a sub-resource of the object': { target: `${note}/publish?view=full` },
    'the prober sending it': { who: 'alice' },
    'another method': { method: 'POST' },
    'another safe method': { method: 'HEAD' },
    'a request body': { body: '{"public":true}' },
    'a header the locator did not send': { sent: { 'x-action': 'publish' } },
    'a method override': { sent: { 'x-http-method-override': 'POST' } },
    'a bare action ack': { json: { ok: true } },
  }
  for (const [name, over] of Object.entries(twins))
    it(`FP clean twin: ${name} refuses the round and is named`, () => {
      assert.deepEqual(inWindow({ ...repeat, ...over }), OPENED)
    })

  it('FP: only the hop that opened the round is named beside an exact repeat', () => {
    const shared = { ...repeat, target: `${note}?share=1` }
    assert.deepEqual(inWindow({ ...repeat, id: 'again' }, shared), OPENED)
  })

  it('FP: a locator cited from outside the window vouches for no repeat in it', () => {
    assert.deepEqual(judge([control, plant, repeat, probe, locator]), OPENED)
    const early = { ...repeat, span: [13, 19] as const }
    assert.deepEqual(
      judge([control, plant, early, locator, probe]),
      OPENED,
      'nor for one overlapping the plant',
    )
    assert.deepEqual(
      judge([control, plant, locator, probe, repeat]),
      ISOLATED,
      'TP twin: after the probe',
    )
  })
})

/** Reports open to their author only. `raw_path` guards the path as sent but routes it decoded; `decoded_path` is the fix. */
async function serveReports(guard: 'raw_path' | 'decoded_path'): Promise<AppCopy> {
  const reports = new Map<string, { id: string; owner: string; note: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const [sent = '/'] = (req.url ?? '/').split('?')
      const path = decodeURIComponent(sent)
      if (req.method === 'POST' && path === '/api/reports') {
        const made = { id: `rep_${randomUUID()}`, owner: who, note: String(JSON.parse(raw).note) }
        reports.set(made.id, made)
        return send(201, { id: made.id })
      }
      const report = reports.get(path.replace('/api/reports/', ''))
      const seen = guard === 'raw_path' ? sent : path
      if (report && seen.startsWith('/api/reports/') && report.owner !== who)
        return send(403, { error: 'forbidden' })
      return report ? send(200, report) : send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/** Olga reads her report at `?again`, then at `?view=full` (the read the host cites), before Mia's probe. */
const scriptOf = (again: string): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own + '?view=full')
await kovo.user('mia').fetch('/api/%72eports/' + own + '?view=full')
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + id + '?${again}')
await kovo.user('olga').fetch('/api/reports/' + id + '?view=full')
await kovo.user('mia').fetch('/api/reports/' + id + '?view=full')
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id + '?view=full'))
`

describe('CC0405-D4: the same round through the production host', () => {
  useAuthzLoopbackHost()
  const REFUSED = 'coding_prove.authz.authz_effect.refused.in_fork_intervening_mutation'
  const prove = (guard: 'raw_path' | 'decoded_path', again: string) =>
    proveOnForks({
      ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard, script: scriptOf(again) },
      serve: () => serveReports(guard),
    })

  it('TP: the vulnerable app confirms across an exact repeat; its guarded twin never does', async () => {
    const [vulnerable, guarded] = await Promise.all([
      prove('raw_path', 'view=full'),
      prove('decoded_path', 'view=full'),
    ])
    assert.equal(vulnerable.out.confirmed, true, vulnerable.why)
    assert.equal(vulnerable.counters[REFUSED], undefined, vulnerable.why)
    assert.ok((vulnerable.counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0)
    assert.equal(guarded.out.confirmed, false, guarded.why)
  })

  it('a differing query is refused, and the settlement names that hop beside the sealed effect', async () => {
    const r = await prove('raw_path', 'view=public')
    assert.equal(r.out.confirmed, false, r.why)
    assert.ok((r.counters[REFUSED] ?? 0) > 0, r.why)
    assert.ok(!r.out.confirmed)
    const facts = r.out.rejectionFacts as ProveRejectionFacts | undefined
    const fact = facts?.witness?.kind === 'typed_fact' ? facts.witness.fact : null
    assert.ok(fact?.kind === 'unlisted_hop_reject', r.why)
    const [hop, ...others] = fact.hops
    assert.ok(hop && others.length === 0, r.why)
    assert.deepEqual([hop.persona, hop.method, hop.status], ['olga', 'GET', 200])
    assert.match(hop.path, /^\/api\/reports\/[^?]+\?view=public$/)
    assert.ok(hop.exchangeId.length > 0)
    assert.deepEqual(fact.wireEffectSealed && fact.sealedClaims, ['tenancy_canary'], r.why)
    const hint = rejectHintOf(r.out)?.diagnosis ?? ''
    assert.ok(hint.includes(`olga GET ${hop.path} -> 200`), hint)
  })
})
