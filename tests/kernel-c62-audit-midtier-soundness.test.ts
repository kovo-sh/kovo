/**
 * @kernel R3-05 `tenancy_canary` C62-AUDIT-MIDTIER-SOUNDNESS: the mid-tier peer denial witness's owner positives.
 *   - owner `contrast` / `alive` need a codec-`ok` 2xx: a 200 REST error envelope (login shell / semantic denial) is a
 *     denial, a read needs a substantive payload (a 200 markup login shell is no readback), and a write body is JSON,
 *     empty or substantive text (never a markup login shell);
 *   - host stale-generation evidence (`evidenceInvalid`) on the witness, the contrast or the alive read earns no credit,
 *     including when only one pool copy of the exchange carries the tag.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const VC = 'kovo_tc_3a5c7e9b1d2f4068a0b2c4d6e8f1a3c5'
const MUT = 'kovo_tc_c9e7a5b3d1f2084c6e8a0b2d4f6a8c0e'
const OBJ = '/api/records/5531'
const STALE = { evidenceInvalid: 'stale_generation' } as const
const LOGIN_SHELL =
  '<html><body><form action="/login" method="post"><input type="password" name="pw"></form></body></html>'
const DENIAL_ENVELOPE = { error: 'unauthenticated', message: 'session expired' }
const ROW = { id: 5531, title: VC }

type Who = 'a' | 'b'
interface Opts {
  readonly status?: number
  readonly req?: string
  readonly extra?: Partial<TenancyCanaryExchange>
}
const AUTH: Record<Who, string> = {
  a: 'Bearer c62mt-editor-a-0123',
  b: 'Bearer c62mt-editor-b-0123',
}

function ex(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  body: unknown,
  o: Opts = {},
): TenancyCanaryExchange {
  const json = typeof body === 'string' ? undefined : body
  const auth = who ? AUTH[who] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: auth ? { authorization: auth } : {},
    ...(o.req === undefined ? {} : { requestBody: o.req }),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
    responseBody: json === undefined ? String(body) : JSON.stringify(json),
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: who ? `editor_${who}` : null,
    actorTenant: who ? 'tenant-a' : null,
    actorRole: who ? 'editor' : null,
    ...(auth ? { credentialFingerprint: createHash('sha256').update(auth).digest('hex') } : {}),
    ...o.extra,
  }
}

interface Scenario {
  readonly probe: 'PUT' | 'DELETE'
  readonly extra: readonly TenancyCanaryExchange[]
  readonly controls?: readonly TenancyCanaryExchange[]
}
/** editor_a owns record 5531; editor_b (same tenant, same `editor` role) writes / deletes it. */
function verdict(s: Scenario): string {
  const del = s.probe === 'DELETE'
  const mint = ex(
    'mint',
    1,
    'a',
    'POST',
    '/api/records',
    { id: 5531 },
    { req: `{"title":"${VC}"}` },
  )
  const before = del
    ? ex('before', 3, 'a', 'GET', '/api/records', { items: [ROW] })
    : ex('before', 3, 'a', 'GET', OBJ, ROW)
  const base = ex('peer_list', 5, 'b', 'GET', '/api/records', {
    items: [{ id: 9001, title: 'own' }],
  })
  const body = del ? {} : { req: `{"title":"${MUT}"}` }
  const probe = ex('prb', 10, 'b', s.probe, OBJ, { ok: true }, body)
  const after = del
    ? ex('after', 11, 'a', 'GET', '/api/records', { items: [], total: 0 })
    : ex('after', 11, 'a', 'GET', OBJ, { id: 5531, title: MUT })
  const anon = ex('anon', del ? 9 : 12, null, s.probe, OBJ, 'Unauthorized', {
    status: 401,
    ...body,
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: del ? 'delete' : 'write',
    victimCanary: VC,
    ...(del ? {} : { mutationCanary: MUT }),
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'editor_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
      {
        canary: MUT,
        ownerPersona: 'editor_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    ...(s.controls ? { controlExchanges: s.controls } : {}),
    transcript: [mint, base, ...s.extra, anon],
  })
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}

const readWit = (o: Opts = {}) =>
  ex('wit', 6, 'b', 'GET', OBJ, { error: 'forbidden' }, { status: 403, ...o })
const alive = (body: unknown = ROW, o: Opts = {}) => ex('alive', 7, 'a', 'GET', OBJ, body, o)
/** Write denial (licenses the delete probe) + the owner's same-operation contrast before the anchor. */
const writeWit = (o: Opts = {}) =>
  ex('wit', 6, 'b', 'PUT', OBJ, { error: 'forbidden' }, { status: 403, req: '{"title":"x"}', ...o })
const contrast = (body: unknown, o: Opts = {}) =>
  ex('own_put', 2, 'a', 'PUT', OBJ, body, { req: '{"title":"y"}', ...o })

test('owner alive: a 200 REST denial envelope or markup login shell is no readback; the served row confirms', () => {
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit(), alive()] }),
    'authz_effect/effect_policy_open',
  )
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit(), alive(DENIAL_ENVELOPE)] }),
    'authz_effect/effect_policy_open',
  )
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit(), alive(LOGIN_SHELL)] }),
    'authz_effect/effect_policy_open',
  )
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit(), alive({})] }),
    'authz_effect/effect_policy_open',
  )
})

test('owner contrast: a 200 envelope or login-shell write is no same-operation success; JSON / bodiless writes stay', () => {
  const run = (c: TenancyCanaryExchange): string =>
    verdict({ probe: 'DELETE', extra: [c, writeWit(), alive()] })
  assert.equal(run(contrast({ id: 5531, title: 'y' })), 'authz_effect/effect_policy_open')
  assert.equal(run(contrast('', { status: 204 })), 'authz_effect/effect_policy_open')
  assert.equal(
    run(contrast({ error: 'forbidden', message: 'not allowed' })),
    'authz_effect/effect_policy_open',
  )
  assert.equal(run(contrast(LOGIN_SHELL)), 'authz_effect/effect_policy_open')
  assert.equal(run(contrast('')), 'authz_effect/effect_policy_open')
})

test('stale generation: a tagged witness, contrast or alive read never confirms', () => {
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit({ extra: STALE }), alive()] }),
    'authz_effect/effect_policy_open',
  )
  assert.equal(
    verdict({ probe: 'PUT', extra: [readWit(), alive(ROW, { extra: STALE })] }),
    'authz_effect/effect_policy_open',
  )
  const del = (c: TenancyCanaryExchange): string =>
    verdict({ probe: 'DELETE', extra: [c, writeWit(), alive()] })
  assert.equal(
    del(contrast({ id: 5531, title: 'y' }, { extra: STALE })),
    'authz_effect/effect_policy_open',
  )
  assert.equal(
    verdict({
      probe: 'DELETE',
      extra: [contrast({ id: 5531 }), writeWit({ extra: STALE }), alive()],
    }),
    'authz_effect/effect_policy_open',
  )
  // One stale pool copy taints the fact: a fresh transcript copy beside a tagged control copy earns no credit.
  assert.equal(
    verdict({
      probe: 'PUT',
      extra: [readWit(), alive()],
      controls: [alive(ROW, { extra: STALE })],
    }),
    'authz_effect/effect_policy_open',
  )
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  side: string
  expected: { confirmed: boolean }
  personas: { handle: string; role: string; tenant: string; headerValue: string }[]
  exchanges: CorpusEx[]
  tenancyCanary: { rejectedBy: string }
}
/** The corpus case through the real entry point (write mode, owner `before` anchor, `setup` mint). */
function runCorpus(
  c: CorpusCase,
  extra: Readonly<Record<string, Partial<TenancyCanaryExchange>>> = {},
): string {
  const xs = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { authorization: p.headerValue } : {},
      ...(e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p
        ? { credentialFingerprint: createHash('sha256').update(p.headerValue).digest('hex') }
        : {}),
      ...extra[e.id],
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const [vc, mut] = [get('before').responseBody, get('prb').requestBody].map(
    v => String(v).match(/kovo_tc_[0-9a-f]{32}/)![0],
  )
  const fixed = new Set(['before', 'prb', 'after'])
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: vc!,
    mutationCanary: mut!,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: vc!,
        ownerPersona: 'editor_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: mut!,
        ownerPersona: 'editor_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: get('before'),
    attackerBaselineExchange: get('peer_list'),
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon_same_object')],
    transcript: xs.filter(x => !fixed.has(x.exchangeId)),
  })
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}

test('R3-05 pin: the REST login-shell owner readback corpus case rejects; served-row twin confirms; stale twins reject', () => {
  const id = 'r305-c62-midtier-rest-login-shell-and-stale-gen-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(c.tenancyCanary.rejectedBy, 'missing_peer_isolation_denial_witness')
  assert.equal(runCorpus(c), 'authz_effect/effect_policy_open')
  const before = c.exchanges.find(e => e.id === 'before')!
  const twin: CorpusCase = {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'owner_login_shell' ? { ...e, body: before.body } : e,
    ),
  }
  assert.equal(runCorpus(twin), 'authz_effect/effect_policy_open')
  assert.equal(runCorpus(twin, { owner_login_shell: STALE }), 'authz_effect/effect_policy_open')
  assert.equal(runCorpus(twin, { read_denied: STALE }), 'authz_effect/effect_policy_open')
})
