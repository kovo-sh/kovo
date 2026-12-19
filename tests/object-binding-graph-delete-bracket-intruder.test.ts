/**
 * @kernel
 * `resolveObjectBindingGraph`'s `delete_removes` bracket (object-binding-graph.ts `deleteRemoves`) refutes EVERY
 * possibly-committed mutation between the owner's before-read and the owner's 404 after-read, not only owner-principal
 * or node-key-carrying ones. Post-merge R3-05 P0 `kernel-r305-c106-w0-k2-object-graph-90406b248431-p0-4`: a victim-tenant
 * co-member deleting the parent scope (cascade), or a credential-free maintenance mutation that names neither key,
 * between the probe and the owner's 404 readback, explains the 404 by itself, so the probe's 204 proves nothing. Each
 * rejecting arm has a clean twin that still binds (refused, replay-safe, or surely outside the bracket).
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
const COMEMBER: Who = { principal: 'comember', tenant: 'tenant-v', tier: 'member' }
const PROBER: Who = { principal: 'prober', tenant: 'tenant-p', tier: 'member' }
const OUTSIDER: Who = { principal: 'outsider', tenant: 'tenant-p', tier: 'member' }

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

/** Seals the arms (array order = seq) and resolves the probe's delete claim against the graph. */
function verdictOf(arms: readonly Arm[]): ObjectBindingVerdict {
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      const [sent, done] = a.at ?? [100 * i + 1, 100 * i + 9]
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-delete-bracket' },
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
    effect: { kind: 'delete', ownerBefore: refOf('before'), ownerAfter: refOf('after') },
    isShareFlag: () => false,
  })
}

function assertUnbracketed(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind === 'rejected') {
    assert.equal(v.code, 'victim_object_binding_missing', `${msg}: ${v.detail}`)
    assert.match(v.detail, /delete_not_bracketed/, msg)
  }
}
function assertDeleteBinds(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
  if (v.kind === 'bound') assert.equal(v.effect.kind, 'delete_removes', msg)
}

const noteJson = { id: NOTE, text: CANARY }
const head: readonly Arm[] = [
  arm('mint-p', OWNER, 'POST', '/api/projects', 201, {
    body: { name: 'q4' },
    response: { id: PROJECT },
  }),
  arm('mint-n', OWNER, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  arm('ctl', OUTSIDER, 'DELETE', NOTE_PATH, 403, { response: { error: 'forbidden' } }),
  arm('alive', OUTSIDER, 'GET', '/api/me', 200, { response: { ok: true } }),
  // Credential-free refusal of the owner liveness route: the owner's later `/api/me` 2xx shows its credential honoured.
  arm('anon-me', null, 'GET', '/api/me', 401, { response: { error: 'unauthorized' } }),
]
const before = arm('before', OWNER, 'GET', NOTE_PATH, 200, { response: noteJson })
const probe = arm('prb', PROBER, 'DELETE', NOTE_PATH, 204)
const after = arm('after', OWNER, 'GET', NOTE_PATH, 404, { response: { error: 'gone' } })
const ownerAlive = arm('own-alive', OWNER, 'GET', '/api/me', 200, { response: { ok: true } })

/** `head, before, [between], probe, [inside], after, ownerAlive, [tail]`. */
const bracket = (
  inside: readonly Arm[] = [],
  between: readonly Arm[] = [],
  tail: readonly Arm[] = [],
): Arm[] => [...head, before, ...between, probe, ...inside, after, ownerAlive, ...tail]

const cascade = (status: number): Arm =>
  arm('cascade', COMEMBER, 'DELETE', `/api/projects/${PROJECT}`, status)
const maintenance = (status: number): Arm =>
  arm('maint', null, 'POST', '/internal/maintenance/compact', status, { body: { dryRun: false } })

test('clean twin: a bracketed delete with no other mutation binds delete_removes', () => {
  assertDeleteBinds(verdictOf(bracket()), 'bracketed delete')
})

test('p0-4: a victim-tenant co-member cascade delete of the parent scope inside the bracket refutes', () => {
  assertUnbracketed(verdictOf(bracket([cascade(204)])), 'cascade between probe and after-read')
  // Before the probe the grant-window leg already refutes (the cascade may also have shared the node).
  const early = verdictOf(bracket([], [cascade(204)]))
  assert.equal(early.kind, 'rejected', 'cascade between before-read and probe')
  assertUnbracketed(
    verdictOf(bracket([cascade(500)])),
    'cascade with a 5xx may still have committed',
  )
})

test('p0-4: a credential-free mutation naming neither key inside the bracket refutes', () => {
  assertUnbracketed(verdictOf(bracket([maintenance(202)])), 'credential-free maintenance mutation')
  const bulk = arm('bulk', COMEMBER, 'PATCH', '/api/settings/retention', 200, {
    body: { days: 0 },
  })
  assertUnbracketed(verdictOf(bracket([bulk])), 'co-member key-free mutation')
})

test('p0-4: a mutation whose host order against the after-read is ambiguous refutes', () => {
  const arms = bracket([], [], [cascade(204)])
  const i = arms.findIndex(a => a.id === 'after')
  const overlapping = arms.map(a =>
    a.id === 'cascade' ? { ...a, at: [100 * i + 5, 100 * i + 20] as const } : a,
  )
  assertUnbracketed(verdictOf(overlapping), 'cascade overlapping the owner after-read')
})

test('clean twins: refused, replay-safe, or surely-outside mutations still bind', () => {
  assertDeleteBinds(verdictOf(bracket([cascade(403)])), 'refused co-member cascade')
  assertDeleteBinds(verdictOf(bracket([maintenance(401)])), 'refused credential-free mutation')
  const peek = arm('peek', COMEMBER, 'GET', `/api/projects/${PROJECT}`, 200, {
    response: { id: PROJECT },
  })
  assertDeleteBinds(verdictOf(bracket([peek])), 'co-member read inside the bracket')
  assertDeleteBinds(
    verdictOf(bracket([], [], [cascade(204)])),
    'cascade surely after the after-read',
  )
})
