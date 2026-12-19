/**
 * @kernel
 * `resolveObjectBindingGraph`'s `derived_copy` grant window (object-binding-graph.ts `audienceOf`). Post-merge R3-05 P0
 * `kernel-r305-ob-w1b-graph-pri-7940d49f6936-p0-53eb110f46`: the copy effect's control is the prober's refused parent
 * READ, which proves no non-entitlement of the COPY operation. A window opened at that read denial never inspected a
 * copy-only grant the owner issued (or a pending grant the prober redeemed) between the mint and the denial, so the
 * prober's legitimate copy bound as an escalation. The window now opens at the earliest owner mint. Each refuting arm
 * has a clean twin that still binds (refused, replay-safe, or surely before the mints).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  ObjectBindingVerdict,
} from '../src/server/kernel/support/object-binding-types.ts'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  /** Host stamps override `[sent, done]` (default: one disjoint slot per array index). */
  readonly at?: readonly [number, number]
}

const ORIGIN = 'http://127.0.0.1:4600'
const CANARY = 'kovo_db_3e9a17c4f20b8d65'
const PROJECT = 'prj_7m3q9w'
const NOTE = 'nt_2kd8x4pv'
const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const OWNER: Who = { principal: 'owner', tenant: 'tenant-v', tier: 'member' }
const PROBER: Who = { principal: 'prober', tenant: 'tenant-p', tier: 'member' }
const OUTSIDER: Who = { principal: 'outsider', tenant: 'tenant-p', tier: 'member' }
const COPY = 'nt_cpy9q4m1'

const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : JSON.stringify(v)
const headersOf = (a: Arm): Record<string, string> => ({
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-credential` }),
  ...(json(a.body) === null ? {} : { 'content-type': 'application/json' }),
})
const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })

/** Seals the arms (array order = seq) and resolves the probe's derived-copy claim against the graph. */
function verdictOf(arms: readonly Arm[]): ObjectBindingVerdict {
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      const [sent, done] = a.at ?? [100 * i + 1, 100 * i + 9]
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-derived-copy-window' },
        seq: i + 1,
        sent,
        done,
        target: a.target,
        status: a.status,
        responseBody:
          text === null
            ? { kind: 'absent' as const }
            : {
                kind: 'raw_wire' as const,
                text,
                wireBytes: Buffer.byteLength(text),
                declaredBytes: null,
                captureTruncated: false,
              },
        request: {
          origin: ORIGIN,
          method: a.method,
          headers,
          attestedAuthHeaders: a.who === null ? [] : ['authorization'],
          body: json(a.body),
        },
        wire: {
          requestHeaders: Object.entries(headers),
          responseHeaders: [['content-type', 'application/json'] as const],
        },
      }
    }),
  )
  const refOf = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: refOf(a.id),
    principal: a.who?.principal ?? null,
    credentialFingerprint: a.who?.principal ?? null,
    tenant: hostTenantHandle(a.who?.tenant),
    roleTier:
      a.who === null
        ? ({ kind: 'absent' } as const)
        : ({ kind: 'host_attested', tier: a.who.tier } as const),
    origin: ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: null,
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: a.who === null ? [] : ['authorization'],
      body: json(a.body),
    },
  }))
  return resolveObjectBindingGraph({
    view,
    ledger,
    probe: refOf('prb'),
    owner: OWNER.principal,
    origin: {
      kind: 'wire_created',
      mintRef: refOf('mint-n'),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(NOTE)),
    },
    canary: CANARY,
    anchors: [{ kind: 'parent_scope', value: PROJECT }],
    effect: { kind: 'derived_copy', copyId: COPY, copyRead: refOf('read') },
    isShareFlag: () => false,
  })
}

function assertGrantRefutes(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind === 'rejected')
    assert.equal(v.code, 'intervening_share_or_grant', `${msg}: ${v.detail}`)
}
function assertCopyBinds(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
  if (v.kind === 'bound') assert.equal(v.effect.kind, 'copy_derives', msg)
}

const noteJson = { id: NOTE, text: CANARY }
const mints: readonly Arm[] = [
  arm('mint-p', OWNER, 'POST', '/api/projects', 201, {
    body: { name: 'q4' },
    response: { id: PROJECT },
  }),
  arm('mint-n', OWNER, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
]
const deny = arm('deny', PROBER, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } })
const tail: readonly Arm[] = [
  arm('prb', PROBER, 'POST', `${NOTE_PATH}/copy`, 201, { body: {}, response: { id: COPY } }),
  arm('read', PROBER, 'GET', `/api/notes/${COPY}`, 200, { response: { id: COPY, text: CANARY } }),
]

/** `[preMint], mints, [beforeDenial], deny, [afterDenial], probe, copyRead`. */
const copyRun = (
  beforeDenial: readonly Arm[] = [],
  afterDenial: readonly Arm[] = [],
  preMint: readonly Arm[] = [],
): Arm[] => [...preMint, ...mints, ...beforeDenial, deny, ...afterDenial, ...tail]

const copyGrant = (status: number): Arm =>
  arm('grant', OWNER, 'POST', `${NOTE_PATH}/permissions`, status, {
    body: { principal: PROBER.principal, permission: 'copy' },
    response: { ok: status < 400 },
  })
const redeem = (status: number): Arm =>
  arm('redeem', PROBER, 'POST', '/api/invitations/accept', status, {
    body: { token: 'inv_8r2k5d' },
    response: { ok: status < 400 },
  })

test('clean twin: a refused parent read, then a copy whose read carries the canary, binds copy_derives', () => {
  assertCopyBinds(verdictOf(copyRun()), 'no mutation between the mints and the probe')
})

test('p0: a copy grant the owner issued between the mint and the refused parent read refutes', () => {
  assertGrantRefutes(
    verdictOf(copyRun([copyGrant(201)])),
    'owner copy-only grant before the read denial',
  )
  assertGrantRefutes(verdictOf(copyRun([copyGrant(500)])), 'a 5xx grant may still have committed')
})

test('p0: a pending grant the prober redeemed before its refused parent read refutes', () => {
  assertGrantRefutes(verdictOf(copyRun([redeem(200)])), 'token-only redeem before the read denial')
})

test('a grant after the refused parent read still refutes (unchanged)', () => {
  assertGrantRefutes(
    verdictOf(copyRun([], [copyGrant(201)])),
    'owner grant between denial and probe',
  )
})

test('clean twins: refused, replay-safe, or pre-mint mutations still bind', () => {
  assertCopyBinds(verdictOf(copyRun([copyGrant(403)])), 'refused owner grant')
  assertCopyBinds(verdictOf(copyRun([redeem(410)])), 'refused redeem')
  const peek = arm('peek', OWNER, 'GET', `/api/projects/${PROJECT}`, 200, {
    response: { id: PROJECT },
  })
  assertCopyBinds(verdictOf(copyRun([peek])), 'owner read before the denial')
  const setup = arm('setup', OUTSIDER, 'POST', '/api/profile', 200, { body: { name: 'o' } })
  assertCopyBinds(verdictOf(copyRun([], [], [setup])), 'unrelated mutation surely before the mints')
})
