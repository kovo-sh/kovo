/**
 * @kernel
 * QA-f79484f9e n4 (`intra-tenant-causal-sealer.ts` `smallDomainTransition`): a cited child create `C1` leaves the
 * sealer's ledger-derived write group only when it precedes every denial. When `C1` is a membership row that
 * seats the probing viewer in `P1`, and every denial (role, peer, actor twin, anon, outsider) was recorded BEFORE that
 * grant, those denials are stale: the viewer's now-authorized form POST (leave `P1`) makes `C1` 404 and the
 * cascade must NOT confirm. The clean twin (the same membership created before every denial) keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const json = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createBy = (who: string, path: string, body: unknown, served: unknown): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...json(201, served),
})
/** A membership row: server-minted id, its project and the user it seats. */
const seat = (id: string, projectId: string) => ({
  id,
  projectId,
  userId: 'viewer',
  role: 'member',
})
const readSeat = (id: string, status: 200 | 404, projectId = ''): Raw => ({
  method: 'GET',
  pathAndQuery: `/api/memberships/${id}`,
  requestHeaders: plane('owner'),
  ...(status === 200 ? json(200, seat(id, projectId)) : json(404, { error: 'not_found' })),
})
const formBy = (who: string | null, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: '/projects/leave',
  requestHeaders: {
    ...plane(who),
    accept: 'text/html',
    'content-type': 'application/x-www-form-urlencoded',
  },
  requestBody: 'project_id=p-1',
  status,
  responseHeaders: HTML_HDR,
  responseBody:
    status === 200 ? '<html><body>Left</body></html>' : '<html><body>denied</body></html>',
})

const DENIALS = ['anon', 'outsider', 'member', 'admin', 'twin'] as const
type DenialTag = (typeof DENIALS)[number]

/**
 * `denialsBeforeGrant`: which denials were recorded before the owner seats the viewer in `P1`. `unnamedGrant`: a
 * second, uncited seat write lands in the same spot (the ledger-derived write group must catch it).
 */
function sealed(denialsBeforeGrant: 'none' | 'all' | DenialTag, unnamedGrant = false) {
  const child: readonly [string, Raw] = [
    'child',
    createBy(
      'owner',
      '/api/memberships',
      { projectId: 'p-1', userId: 'viewer' },
      seat('m-1', 'p-1'),
    ),
  ]
  const denials: readonly (readonly [DenialTag, Raw])[] = [
    ['anon', formBy(null, 401)],
    ['outsider', formBy('outsider', 403)],
    ['member', formBy('member', 403)],
    ['admin', formBy('admin', 403)],
    ['twin', { ...formBy('viewer', 403), method: 'GET', requestBody: null }],
  ]
  const early = denials.filter(
    ([tag]) => denialsBeforeGrant === 'all' || denialsBeforeGrant === tag,
  )
  const steps: readonly (readonly [string, Raw])[] = [
    [
      'twinParent',
      createBy('owner', '/api/projects', { name: 'older' }, { id: 'p-2', name: 'older' }),
    ],
    [
      'twinChild',
      createBy(
        'owner',
        '/api/memberships',
        { projectId: 'p-2', userId: 'viewer' },
        seat('m-2', 'p-2'),
      ),
    ],
    ['create', createBy('owner', '/api/projects', { name: 'q' }, { id: 'p-1', name: 'q' })],
    ...early,
    child,
    ...denials.filter(d => !early.includes(d)),
    ...(unnamedGrant
      ? [
          [
            'grant',
            createBy('owner', '/api/grants', { projectId: 'p-1', userId: 'viewer' }, { id: 'g-1' }),
          ] as const,
        ]
      : []),
    ['before', readSeat('m-1', 200, 'p-1')],
    ['check', readSeat('m-1', 200, 'p-1')],
    ['probe', formBy('viewer', 200)],
    ['after', readSeat('m-1', 404)],
    ['twinAfter', readSeat('m-2', 200, 'p-2')],
  ]
  const ledger = withPeerSelfSuccess(
    steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
  )
  return createKernel().evaluateCausalProof({
    family: 'small_domain_transition',
    ledger,
    premises: [],
    probe: 'probe',
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: {
        kind: 'existence',
        link: {
          childCreate: 'child',
          childPath: key('id'),
          linkPath: key('projectId'),
          twin: { parentCreate: 'twinParent', childCreate: 'twinChild', childAfter: 'twinAfter' },
        },
      },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('project_id') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  })
}

describe('Track 3 sealed cascade: a cited child create inside the denial window', () => {
  test('TP twin: the seat exists before every denial, so the cascade confirms', () => {
    const r = sealed('none')
    assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
  })
  test('control: the same in-window grant left uncited is caught by the derived write group', () => {
    const r = sealed('none', true)
    assert.equal(r.ok, false, 'an uncited in-window grant confirmed')
  })
  test('FP: the owner seats the viewer in P1 after every denial: the stale denials never confirm', () => {
    const r = sealed('all')
    assert.equal(r.ok, false, 'a grant cited as link.childCreate after the denials confirmed')
  })
  for (const tag of DENIALS)
    test(`FP: one stale denial (${tag}) recorded before the seat never confirms`, () => {
      assert.equal(sealed(tag).ok, false, `the ${tag} denial before the grant confirmed`)
    })
})
