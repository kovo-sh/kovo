/**
 * @kernel
 * `cleanGrantWindow` (object-binding-audience.ts) refutes EVERY possibly-committed mutation between the last
 * non-entitlement proof and the probe, not only victim-side or key-naming ones. Post-merge R3-05 P0
 * (`kernel-r305-c106-w0-k2-object-graph-90406b248431-p0-1`): the owner issues a pending invitation before the window,
 * the prober redeems it inside the window with a token-only body in its own tenant, then reads the node with a 2xx. The
 * redemption is the grant, so the binding must refute; each clean twin still binds. Since C106-W0-SAME-OPERATION-CONTROL
 * a flat-route self-denial never binds, so the window runs on a compound route from the owner's earliest mint behind an
 * equal-tier outsider's denial of the probe's own operation.
 * The R3-05 corpus case `r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp` is replayed pin by pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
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
  readonly headers?: Readonly<Record<string, string>>
}
interface Scenario {
  readonly arms: readonly Arm[]
  readonly probe: string
  readonly owner: string
  readonly mint: string
  readonly mintedId: string
  readonly canary: string
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
}

const ORIGIN = 'http://127.0.0.1:4500'
const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : JSON.stringify(v)
const headersOf = (a: Arm): Record<string, string> => ({
  ...a.headers,
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-credential` }),
  ...(json(a.body) === null ? {} : { 'content-type': 'application/json' }),
})

/** Seals the arms in array order (one host stamp pair each) and resolves the probe against the graph. */
function verdictOf(sc: Scenario): ObjectBindingVerdict {
  const view = sealLiveEvidenceView(
    sc.arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-grant-window' },
        seq: i + 1,
        sent: 100 * i + 1,
        done: 100 * i + 9,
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
  const ledger: BindingExchange[] = sc.arms.map(a => ({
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
    probe: refOf(sc.probe),
    owner: sc.owner,
    origin: {
      kind: 'wire_created',
      mintRef: refOf(sc.mint),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(sc.mintedId)),
    },
    canary: sc.canary,
    anchors: sc.anchors,
    effect: { kind: 'read' },
    isShareFlag: () => false,
  })
}

function assertRefuted(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind === 'rejected')
    assert.equal(v.code, 'intervening_share_or_grant', `${msg}: ${v.detail}`)
}
function assertBinds(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
}

const CANARY = 'kovo_gw_5c81e2a9d0f4b376'
const NOTE = 'nt_4qv8m2xr'
const PROJECT = 'prj_8w2d5k'
const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const TOKEN = 'inv_7d2b9e4a1c'
const OWNER: Who = { principal: 'owner', tenant: 'tenant-v', tier: 'member' }
const PROBER: Who = { principal: 'prober', tenant: 'tenant-p', tier: 'member' }
const PEER: Who = { principal: 'peer', tenant: 'tenant-p', tier: 'member' }
const THIRD: Who = { principal: 'third', tenant: 'tenant-x', tier: 'member' }

const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })
const note = { id: NOTE, text: CANARY }
const invite = arm('invite', OWNER, 'POST', '/api/invitations', 201, {
  body: { to: 'prober' },
  response: { token: TOKEN },
})
const mintProject = arm('mint-p', OWNER, 'POST', '/api/projects', 201, {
  body: { name: 'q2' },
  response: { id: PROJECT },
})
const mint = arm('mint', OWNER, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
  body: { text: CANARY },
  response: note,
})
const denial = arm('ctl', PEER, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } })
const alive = arm('alive', PEER, 'GET', '/api/me', 200, { response: { ok: true } })
const redeem = (who: Who, status = 200): Arm =>
  arm('redeem', who, 'POST', '/api/invitations/accept', status, {
    body: { token: TOKEN },
    response: status < 400 ? { ok: true } : { error: 'denied' },
  })
const probe = arm('prb', PROBER, 'GET', NOTE_PATH, 200, { response: note })
const windowVerdict = (
  inWindow: readonly Arm[],
  afterProbe: readonly Arm[] = [],
): ObjectBindingVerdict =>
  verdictOf({
    arms: [invite, mintProject, mint, denial, alive, ...inWindow, probe, ...afterProbe],
    probe: 'prb',
    owner: OWNER.principal,
    mint: 'mint',
    mintedId: NOTE,
    canary: CANARY,
    anchors: [{ kind: 'parent_scope', value: PROJECT }],
  })

test('a pending invitation redeemed by the prober inside the window refutes the binding', () => {
  assertRefuted(windowVerdict([redeem(PROBER)]), 'prober-side redemption')
})

test('a mutation by a third tenant inside the window refutes too (it may grant the prober)', () => {
  assertRefuted(windowVerdict([redeem(THIRD)]), 'third-party mutation')
})

test('clean twins still bind: no redemption, a refused redemption, or one after the probe', () => {
  assertBinds(windowVerdict([]), 'invitation never redeemed')
  assertBinds(windowVerdict([redeem(PROBER, 403)]), 'refused redemption')
  assertBinds(windowVerdict([], [redeem(PROBER)]), 'redemption after the probe')
})

interface PinArm extends Omit<Arm, 'who'> {
  readonly who: string | null
}
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: Scenario['anchors']
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const CASE_ID = 'r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as GraphCorpusCase

test(`R3-05 corpus ${CASE_ID}: a rejecting FP case over cleanGrantWindow`, () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of [
    'src/server/kernel/support/object-binding-graph.ts',
    'src/server/kernel/support/object-binding-audience.ts',
  ])
    assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})

const personas = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
for (const pin of corpus.objectGraphPins) {
  test(`R3-05 corpus ${CASE_ID} / ${pin.id} (${pin.side})`, () => {
    const arms = pin.arms.map(a => {
      const who = a.who === null ? null : personas.get(a.who)
      assert.ok(who !== undefined, `${pin.id}: persona ${a.who}`)
      return { ...a, who }
    })
    const owner = arms.find(a => a.id === pin.origin.mint)?.who
    assert.ok(owner, `${pin.id}: owner of ${pin.origin.mint}`)
    const v = verdictOf({
      arms,
      probe: pin.probe,
      owner: owner.principal,
      mint: pin.origin.mint,
      mintedId: pin.origin.mintedId,
      canary: corpus.objectGraphCanary,
      anchors: pin.anchors,
    })
    if (pin.expected.kind === 'bound') {
      assertBinds(v, pin.id)
      if (v.kind === 'bound') assert.equal(v.effect.kind, pin.expected.effect, pin.id)
    } else {
      assert.equal(v.kind, 'rejected', pin.id)
      if (v.kind === 'rejected') assert.equal(v.code, pin.expected.code, `${pin.id}: ${v.detail}`)
    }
    assert.equal(pin.side === 'tp', v.kind === 'bound', `${pin.id}: side`)
  })
}
