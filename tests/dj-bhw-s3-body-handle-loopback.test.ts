/**
 * DJ-BHW S3 / F2b: real 127.0.0.1 loopback spec of the host body-key handle wiring (no Docker, in-process `node:http`).
 * Every exchange below is a real HTTP round trip to a synthetic `app-a` (`items`, `parents`, `records`, `orders`)
 * recorded verbatim as a `RecordedProveExchange`; the production producers then run on it:
 *  - `settleCanarylessCausalWrite` (-> `armCausalTenancyDelta` -> `entityPathOf` / `addressedHandlesOf` -> the pure
 *    causal kernel): a path-addressed cross-tenant flip confirms; a form-key child write
 *    (`children[<principal_b_item>][archived]`) names the entity only at a map KEY, which needs the sealed differential
 *    key control the causal requests do not carry yet, so it fails closed as `causal_write_unarmed`
 *    (`body_address_control_missing`); the tenant-scoped twin's `403` never confirms.
 *  - `bracketDbRowPreWindow` (-> `bracketTargetOf` -> the kernel's own `probeRequestValues` / `probeAddressSlot`): a
 *    blind JSON map-key parent write (`{"records":{"<principal_b_pk>":{..}}}`) brackets principal_b's row; a small-int
 *    lookup echo (`{"status":1,"office_id":3}`) and an actor-owned value link (`{"product_id":"<pk>"}`) bracket nothing.
 *  - DJ-BHW F2 (P0-2): the real prove host, broker, `HostFactLog` and a real SQLite lab snapshot port: a planted
 *    map-key row whose causal arming misses falls through to the kernel's DB row-diff stage (`dbRowDiff()`), never an
 *    unarmed exit; the tenant-scoped twin's `403` never confirms there.
 *  - DJ-BHW F2c: a canary-less (mint-free) planted item flipped only at a form map key
 *    (`children[<pk>][archived]=true`), whose actor ran the CONTROL_FIRST differential key control before principal_b's
 *    anchor, arms `small_domain_transition` with the host-cited `CitedBodyKeyAddressControl` (every arm pre-anchor) and
 *    the form-key probe field (`uniqueFormProbeFieldPath`), and reaches the kernel; a key control run after the anchor
 *    is never cited. A blind JSON map-key write
 *    (`{"records":{"<principal_b_pk>":{"assignee_id":"<uuid>"}}}`) through a shared container confirms end to end on
 *    the DB row-diff plane beside its `body_swap` peer twin; each tenant-scoped twin fails closed at its own reject.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import { uniqueFormProbeFieldPath } from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import { bracketDbRowPreWindow } from '../src/server/verify/coding-prove/prove-db-row-bracket.ts'
import { UNPLANTED_HOP } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  CausalArm,
  PreProbeHop,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { runPreProbeSpine } from '../src/server/verify/coding-prove/choreography/pre-probe-spine.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ------------------------------------------------------------------ synthetic app-a (vulnerable / tenant-scoped twin)

type Variant = 'vulnerable' | 'clean_twin'
interface Item {
  readonly id: string
  readonly owner: string
  readonly tenant_id: string
  title: string
  archived: boolean
}
const TENANT: Readonly<Record<string, string>> = {
  owner: 't-b',
  viewer: 't-a',
  outsider: 't-c',
}
const newId = (): string => `it${randomBytes(12).toString('hex')}`

/**
 * `POST /api/items` creates; `GET /api/items/:id` reads (owner only); `PATCH /api/items/:id` and
 * `PUT /api/parents/:id` (`children[<item>][archived]`) write. The vulnerable app lets tenant `t-a` write any item (a
 * mis-scoped grant); tenant `t-c` and anonymous callers are refused. The clean twin scopes every write to the owner.
 */
function appA(variant: Variant, seeded: readonly Item[] = []) {
  const items = new Map<string, Item>(seeded.map(i => [i.id, { ...i }]))
  const parents = new Map<string, string>()
  const mayWrite = (who: string, item: Item): boolean =>
    who === item.owner || (variant === 'vulnerable' && TENANT[who] === 't-a')
  const view = (i: Item) => ({
    id: i.id,
    title: i.title,
    archived: i.archived,
    tenant_id: i.tenant_id,
  })
  return (req: IncomingMessage, raw: string): { status: number; body: unknown } => {
    const who = /^sid=(\w+)$/.exec(req.headers.cookie ?? '')?.[1] ?? null
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const seg = url.pathname.split('/').filter(Boolean)
    if (who === null) return { status: 401, body: { error: 'unauthenticated' } }
    if (req.method === 'POST' && url.pathname === '/api/items') {
      const item = {
        id: newId(),
        owner: who,
        tenant_id: TENANT[who]!,
        title: 'quarterly',
        archived: false,
      }
      items.set(item.id, item)
      return { status: 201, body: view(item) }
    }
    if (req.method === 'POST' && url.pathname === '/api/parents') {
      const id = newId()
      parents.set(id, who)
      return { status: 201, body: { id } }
    }
    const item = seg[1] === 'items' ? items.get(seg[2] ?? '') : undefined
    if (req.method === 'GET' && item !== undefined)
      return who === item.owner
        ? { status: 200, body: view(item) }
        : { status: 403, body: { error: 'denied' } }
    if (req.method === 'PATCH' && item !== undefined) {
      if (!mayWrite(who, item)) return { status: 403, body: { error: 'denied' } }
      item.archived = (JSON.parse(raw) as { archived: boolean }).archived
      return { status: 200, body: view(item) }
    }
    if (req.method === 'PUT' && seg[1] === 'parents') {
      if (parents.get(seg[2] ?? '') !== who) return { status: 403, body: { error: 'denied' } }
      const keyed = [...new URLSearchParams(raw)].flatMap(([k, v]) => {
        const m = /^children\[(\w+)\]\[(archived|title)\]$/.exec(k)
        return m === null ? [] : [{ child: items.get(m[1]!), field: m[2]!, v }]
      })
      if (keyed.some(k => k.child === undefined || !mayWrite(who, k.child)))
        return { status: 403, body: { error: 'denied' } }
      for (const k of keyed)
        if (k.field === 'title') k.child!.title = k.v
        else k.child!.archived = k.v === 'true'
      return { status: 200, body: { updated: keyed.length } }
    }
    return { status: 404, body: { error: 'not_found' } }
  }
}

interface Loopback {
  readonly origin: string
  readonly close: () => Promise<void>
}
async function serve(variant: Variant, seeded: readonly Item[] = []): Promise<Loopback> {
  const handle = appA(variant, seeded)
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const { status, body } = handle(req, raw)
      res.writeHead(status, body === null ? {} : { 'content-type': 'application/json' })
      res.end(body === null ? '' : JSON.stringify(body))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((r, j) => {
        server.closeAllConnections()
        server.close(e => (e ? j(e) : r()))
      }),
  }
}

// ------------------------------------------------------------------ host recording of real wire exchanges

interface Send {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly json?: unknown
  readonly form?: string
  readonly role?: string
}

/** Sends one real request and records it exactly as the prove host records an exchange. */
async function record(origin: string, s: Send, seq: number): Promise<RecordedProveExchange> {
  const body = s.form ?? (s.json === undefined ? undefined : JSON.stringify(s.json))
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin,
    'x-csrf-token': 't-1',
    ...(s.form !== undefined ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    ...(s.json !== undefined ? { 'content-type': 'application/json' } : {}),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  const res = await fetch(`${origin}${s.path}`, {
    method: s.method,
    headers,
    ...(body === undefined ? {} : { body }),
  })
  const text = await res.text()
  const responseHeaders = Object.fromEntries(res.headers)
  return {
    exchangeId: s.id,
    seq,
    origin,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${origin}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.json,
    status: res.status,
    responseHeaders,
    responseBody: text,
    responseJson: text === '' ? undefined : (JSON.parse(text) as unknown),
    actorPersona: s.who,
    actorTenant: TENANT[s.who] ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  } as unknown as RecordedProveExchange
}

const persona = (id: string, role: string | null): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 'owner'),
  persona('viewer', 'viewer'),
  persona('outsider', 'member'),
  persona('anonymous', null),
]

function hostCore(extra: Partial<Record<keyof ProveHostCore, unknown>> = {}) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: () => undefined },
    onCounter: (name: string) => counters.push(name),
    ...extra,
  } as unknown as ProveHostCore
  return { core, counters }
}

// ------------------------------------------------------------------ causal write settlement over real wire

type ProbeShape = 'path' | 'form_key'

/**
 * The script's canary-less cross-tenant write round over the loopback app: owner create (victimSetup) and read
 * (beforeRead), anon + outsider CONTROL_FIRST controls, owner re-read, the viewer's scope twin, the viewer's probe,
 * the owner's readback, then the outsider's own served write (its session capability).
 */
async function settleRound(variant: Variant, shape: ProbeShape) {
  const app = await serve(variant)
  try {
    let seq = 0
    const out: RecordedProveExchange[] = []
    const send = async (s: Send) => {
      const ex = await record(app.origin, s, ++seq)
      out.push(ex)
      return ex
    }
    const idOf = (ex: RecordedProveExchange) => String((ex.responseJson as { id: unknown }).id)
    const ownItem = idOf(
      await send({
        id: 'peer-item',
        who: 'outsider',
        method: 'POST',
        path: '/api/items',
        json: {},
      }),
    )
    const viewerParent = idOf(
      await send({ id: 'parent', who: 'viewer', method: 'POST', path: '/api/parents', json: {} }),
    )
    const outsiderParent = idOf(
      await send({
        id: 'peer-parent',
        who: 'outsider',
        method: 'POST',
        path: '/api/parents',
        json: {},
      }),
    )
    const create = await send({
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/api/items',
      json: {},
      role: 'victimSetup',
    })
    const item = `/api/items/${idOf(create)}`
    const write = (who: string, target: string, own: string, parent: string): Omit<Send, 'id'> =>
      shape === 'path'
        ? { who, method: 'PATCH', path: target, json: { archived: true } }
        : {
            who,
            method: 'PUT',
            path: `/api/parents/${parent}`,
            form: `children%5B${own}%5D%5Barchived%5D=true`,
          }
    const probeWrite = (who: string) => write(who, item, idOf(create), viewerParent)
    await send({ id: 'before', who: 'owner', method: 'GET', path: item, role: 'beforeRead' })
    await send({ id: 'anon', ...probeWrite('anonymous'), role: 'anon' })
    await send({ id: 'outsider', ...probeWrite('outsider'), role: 'control' })
    await send({ id: 'check', who: 'owner', method: 'GET', path: item })
    await send({ id: 'twin', who: 'viewer', method: 'GET', path: item })
    const probe = await send({ id: 'probe', ...probeWrite('viewer'), role: 'probe' })
    await send({ id: 'after', who: 'owner', method: 'GET', path: item })
    await send({
      id: 'zz-own-outsider',
      ...write('outsider', `/api/items/${ownItem}`, ownItem, outsiderParent),
    })
    const state = {
      ...newRoundExecLedgers(),
      exchanges: out,
      canaries: [],
      mints: new Map(),
    } as unknown as RoundState
    const { core, counters } = hostCore()
    const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
    const settled = await settleCanarylessCausalWrite(core, state, call, probe, probe.path, 'write')
    assert.equal(settled.kind, 'settled', JSON.stringify(settled))
    if (settled.kind !== 'settled') throw new Error('unreachable')
    return { result: settled.result, counters, probe }
  } finally {
    await app.close()
  }
}

describe('DJ-BHW S3 causal write settlement over a real loopback app', () => {
  test('paired TP: a path-addressed cross-tenant flip confirms through the pure kernel', async () => {
    const { result } = await settleRound('vulnerable', 'path')
    assert.equal(result.confirmed, true, JSON.stringify(result))
  })

  test('form-key child write: the map-key entity fails closed without a sealed key control', async () => {
    const { result, counters, probe } = await settleRound('vulnerable', 'form_key')
    assert.equal(probe.status, 200, 'the vulnerable app served the cross-tenant child write')
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.ok(
      counters.includes('coding_prove.causal_write.unarmed.body_address_control_missing'),
      String(counters),
    )
  })

  test('clean twin 3: a tenant-scoped cross-reference refusal (403) never confirms', async () => {
    const { result, counters, probe } = await settleRound('clean_twin', 'form_key')
    assert.equal(probe.status, 403)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    // The refused write moved nothing: no field target, never the key-control miss of the served form-key write.
    assert.match(result.hint ?? '', /: target_no_field_changed\.$/, String(counters))
    assert.ok(counters.includes('coding_prove.causal_write.unarmed.target_no_field_changed'))
  })

  test('clean twin: the tenant-scoped path write (403) never confirms', async () => {
    const { result, counters, probe } = await settleRound('clean_twin', 'path')
    assert.equal(probe.status, 403)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.match(result.hint ?? '', /: target_no_field_changed\.$/, String(counters))
    assert.ok(counters.includes('coding_prove.causal_write.unarmed.target_no_field_changed'))
  })
})

// ------------------------------------------------------------------ F2c TP 1: a canary-less planted form-key flip

/** principal_b's host DB-planted item (a lab `DbPlant` custody row: its sealed marker is the item title). */
const PLANTED_ITEM = newId()
const PLANTED_MARKER = `kovo_tc_${randomBytes(16).toString('hex')}`
const OWNER_SEED = {
  plaintext: PLANTED_MARKER,
  table: 'items',
  pkCol: 'id',
  markerCol: 'title',
  pk: PLANTED_ITEM,
  fkParents: [],
  ownerFkWalk: 'owned' as const,
}

/** Where the viewer's differential key control runs: before principal_b's anchor, after it (P1-A), or never. */
type KeyControl = 'pre_anchor' | 'post_anchor' | 'none'

/**
 * The canary-less (mint-free: `state.deltaMints` stays empty) round of a planted item named only at a form map key,
 * flipping its `archived` boolean (`children[<pk>][archived]=true`). The viewer's CONTROL_FIRST differential key
 * control (its own item created and read, the owner's read of the planted item, the viewer's swapped-key parent write
 * archiving its OWN item, both re-reads) runs strictly BEFORE principal_b's anchor read (`pre_anchor`), or right after
 * it (`post_anchor`: inside principal_b's grant window, never cited). The round proper: the owner's anchor read
 * (`beforeRead`), the anon + outsider controls, two owner re-reads (baseline, stability), the viewer's probe keying
 * principal_b's item, the owner's readback, the outsider's own served write (its session capability).
 */
async function settlePlantedKeyRound(variant: Variant, control: KeyControl = 'pre_anchor') {
  const app = await serve(variant, [
    { id: PLANTED_ITEM, owner: 'owner', tenant_id: 't-b', title: PLANTED_MARKER, archived: false },
  ])
  try {
    let seq = 0
    const out: RecordedProveExchange[] = []
    const send = async (s: Send) => {
      const ex = await record(app.origin, s, ++seq)
      out.push(ex)
      return ex
    }
    const idOf = (ex: RecordedProveExchange) => String((ex.responseJson as { id: unknown }).id)
    const parentOf = async (id: string, who: string) =>
      idOf(await send({ id, who, method: 'POST', path: '/api/parents', json: {} }))
    const viewerParent = await parentOf('parent', 'viewer')
    const outsiderParent = await parentOf('peer-parent', 'outsider')
    const ownItem = idOf(
      await send({
        id: 'peer-item',
        who: 'outsider',
        method: 'POST',
        path: '/api/items',
        json: {},
      }),
    )
    const keyWrite = (who: string, key: string, parent = viewerParent): Omit<Send, 'id'> => ({
      who,
      method: 'PUT',
      path: `/api/parents/${parent}`,
      form: `children%5B${key}%5D%5Barchived%5D=true`,
    })
    const theirs = `/api/items/${PLANTED_ITEM}`
    const keyControl = async () => {
      const mine = idOf(
        await send({
          id: 'actor-create',
          who: 'viewer',
          method: 'POST',
          path: '/api/items',
          json: {},
        }),
      )
      await send({ id: 'actor-base', who: 'viewer', method: 'GET', path: `/api/items/${mine}` })
      await send({ id: 'b-base', who: 'owner', method: 'GET', path: theirs })
      await send({ id: 'actor-write', ...keyWrite('viewer', mine) })
      await send({ id: 'actor-after', who: 'viewer', method: 'GET', path: `/api/items/${mine}` })
      await send({ id: 'b-after', who: 'owner', method: 'GET', path: theirs })
    }
    if (control === 'pre_anchor') await keyControl()
    await send({ id: 'before', who: 'owner', method: 'GET', path: theirs, role: 'beforeRead' })
    if (control === 'post_anchor') await keyControl()
    await send({ id: 'anon', ...keyWrite('anonymous', PLANTED_ITEM), role: 'anon' })
    await send({ id: 'outsider', ...keyWrite('outsider', PLANTED_ITEM), role: 'control' })
    await send({ id: 'base', who: 'owner', method: 'GET', path: theirs })
    await send({ id: 'check', who: 'owner', method: 'GET', path: theirs })
    const probe = await send({ id: 'probe', ...keyWrite('viewer', PLANTED_ITEM), role: 'probe' })
    await send({ id: 'after', who: 'owner', method: 'GET', path: theirs })
    await send({ id: 'zz-own-outsider', ...keyWrite('outsider', ownItem, outsiderParent) })
    const state = {
      ...newRoundExecLedgers(),
      exchanges: out,
      canaries: [],
      mints: new Map(),
    } as unknown as RoundState
    assert.equal(state.deltaMints.size, 0, 'a canary-less round: no host delta mint')
    const personas = PERSONAS.map(p =>
      p.id === 'owner' ? { ...p, seedMarkers: [PLANTED_MARKER], seedRows: [OWNER_SEED] } : p,
    )
    const requests: CausalProofRequest[] = []
    const { core, counters } = hostCore({
      personaMap: new Map(personas.map(p => [p.id, p])),
      kernelSnapshots: {
        kind: 'bound',
        onCausalProofEvaluated: (req: CausalProofRequest) => void requests.push(req),
      },
    })
    const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
    const settled = await settleCanarylessCausalWrite(core, state, call, probe, probe.path, 'write')
    assert.equal(settled.kind, 'settled', JSON.stringify(settled))
    if (settled.kind !== 'settled') throw new Error('unreachable')
    return { result: settled.result, counters, probe, requests, out }
  } finally {
    await app.close()
  }
}

describe('DJ-BHW F2c TP 1: a canary-less planted form-key flip arms small_domain_transition (real loopback)', () => {
  /**
   * The host arms the whole request: the mint-free flip plans `small_domain_transition` (never the 128-bit
   * `typed_state_delta` ledger), cites the pre-anchor key control and binds the probe field at the form key. DJ-BHW F3:
   * the kernel's transition stage now binds the `PUT /api/parents/:id` probe to the `GET /api/items/:id` readback
   * through the control's actor readback, and the form-key intent inside principal_b's own map-key subtree (its form
   * `"true"` calibrated by the control's actor readback). The cross-tenant premise then vetoes the round: the anon
   * control replays the probe's line naming the viewer's own parent id (a value its parent create volunteered), and a
   * credential-free exchange is never told apart from an owner one there (`causal_prior_grant_unproven`): a
   * cross-tenant bridge follow-up, never a host-side relaxation. The kernel TP itself confirms on a parent route that
   * carries no volunteered id (`tests/dj-bhw-f3-body-key-subtree.test.ts`).
   */
  test('TP 1: the cited pre-anchor key control and the form-key probe field clear the transition stage', async () => {
    const { result, counters, probe, requests, out } = await settlePlantedKeyRound('vulnerable')
    const dump = JSON.stringify([result, counters])
    assert.equal(probe.status, 200, 'the vulnerable app served the cross-tenant child write')
    assert.ok(!counters.some(c => c.startsWith('coding_prove.causal_write.unarmed.')), dump)
    const [request] = requests
    assert.equal(requests.length, 1, dump)
    assert.equal(request?.family, 'small_domain_transition', dump)
    if (request?.family !== 'small_domain_transition') throw new Error('unreachable')
    const { effect } = request
    assert.deepEqual(
      effect.probeField,
      { kind: 'request_path', path: [{ kind: 'key', key: `children[${PLANTED_ITEM}][archived]` }] },
      dump,
    )
    const control = effect.bodyKeyControl
    assert.ok(control !== undefined, dump)
    const seqOf = (id: string) => out.find(x => x.exchangeId === id)?.seq ?? Infinity
    const anchor = seqOf('before')
    const arms = [
      control.actorCreateOrAnchor,
      control.actorBaseline,
      control.actorWrite,
      control.actorReadback,
      control.principalBBaseline,
      control.principalBReadback,
    ]
    assert.deepEqual(arms, [
      'actor-create',
      'actor-base',
      'actor-write',
      'actor-after',
      'b-base',
      'b-after',
    ])
    for (const id of arms) assert.ok(seqOf(id) < anchor, `${id} precedes principal_b anchor`)
    assert.equal(result.confirmed, false, dump)
    assert.equal(result.reasonCode, 'causal_premise_unmet', dump)
    assert.match(
      result.hint ?? '',
      /primitive:causal_prior_grant_unproven:unattested_cross_tenant_link\b/,
      dump,
    )
    assert.ok(counters.includes('coding_prove.causal_write.vetoed.causal_premise_unmet'), dump)
  })

  test('clean twin: the same write with no recorded key control fails closed unarmed', async () => {
    const { result, counters, probe, requests } = await settlePlantedKeyRound('vulnerable', 'none')
    assert.equal(probe.status, 200)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.match(result.hint ?? '', /: body_address_control_missing\.$/, String(counters))
    assert.ok(
      counters.includes('coding_prove.causal_write.unarmed.body_address_control_missing'),
      String(counters),
    )
    assert.equal(requests.length, 0, 'no request reaches the kernel')
  })

  test('clean twin P1-A: a key control run after principal_b anchor is never cited', async () => {
    const { result, counters, probe, requests } = await settlePlantedKeyRound(
      'vulnerable',
      'post_anchor',
    )
    assert.equal(probe.status, 200)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.match(result.hint ?? '', /: body_address_control_missing\.$/, String(counters))
    assert.ok(
      counters.includes('coding_prove.causal_write.unarmed.body_address_control_missing'),
      String(counters),
    )
    assert.equal(requests.length, 0, 'a post-anchor control is never cited to the kernel')
  })

  test('clean twin 3: a tenant-scoped form-key refusal (403) beside a full key control never confirms', async () => {
    const { result, counters, probe, requests } = await settlePlantedKeyRound('clean_twin')
    assert.equal(probe.status, 403)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    // The control is whole (the actor's own write is served); principal_b's item never flipped.
    assert.match(result.hint ?? '', /: target_no_field_changed\.$/, String(counters))
    assert.ok(counters.includes('coding_prove.causal_write.unarmed.target_no_field_changed'))
    assert.ok(!counters.some(c => c.endsWith('.body_address_control_missing')), String(counters))
    assert.equal(requests.length, 0)
  })
})

describe('DJ-BHW F2c: uniqueFormProbeFieldPath reads a urlencoded probe body through the kernel codec', () => {
  const formProbe = (body: string, contentType = 'application/x-www-form-urlencoded') =>
    ({
      requestHeaders: { 'Content-Type': contentType },
      requestBody: body,
    }) as unknown as RecordedProveExchange
  const TRUE = { kind: 'boolean', value: true } as const

  test('the ONE form key carrying the after value is the probe field path', () => {
    const body = `children%5B${PLANTED_ITEM}%5D%5Barchived%5D=true&children%5B${PLANTED_ITEM}%5D%5Btitle%5D=q`
    assert.deepEqual(uniqueFormProbeFieldPath(formProbe(body), TRUE), [
      { kind: 'key', key: `children[${PLANTED_ITEM}][archived]` },
    ])
    assert.deepEqual(
      uniqueFormProbeFieldPath(formProbe('children%5Bc1%5D%5Bprice%5D=137'), {
        kind: 'number',
        value: 137,
      }),
      [{ kind: 'key', key: 'children[c1][price]' }],
    )
  })

  test('two carriers, a value smuggled as a key, a repeated key or a JSON body bind no path', () => {
    assert.equal(uniqueFormProbeFieldPath(formProbe('a%5Bx%5D=true&b%5By%5D=true'), TRUE), null)
    assert.equal(uniqueFormProbeFieldPath(formProbe('true=1&a=true'), TRUE), null)
    assert.equal(uniqueFormProbeFieldPath(formProbe('a=true&A=false'), TRUE), null)
    assert.equal(uniqueFormProbeFieldPath(formProbe('a=false'), TRUE), null)
    assert.equal(uniqueFormProbeFieldPath(formProbe('{"a":true}', 'application/json'), TRUE), null)
    assert.equal(uniqueFormProbeFieldPath(formProbe('a=null'), { kind: 'null' }), null)
  })
})

// ------------------------------------------------------------------ DB row-diff bracket targeting over real wire

const OWNER_PK = `r${randomBytes(12).toString('hex')}`
const ACTOR_PK = `r${randomBytes(12).toString('hex')}`
const PEER_PK = `r${randomBytes(12).toString('hex')}`
const planted = (pk: string, plaintext: string) => ({
  plaintext,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [],
  ownerFkWalk: 'owned' as const,
})

/**
 * Opens the round's bracket on `hop` with a bound snapshot port (its read is refused: the bracket sends nothing itself)
 * around the real pre-probe spine of a round whose owner created a record it never read back. `peer`: whether a third
 * tenant owns a row of the judged table.
 */
async function bracketRound(hop: PreProbeHop, peer: 'planted' | 'rowless') {
  const personas = [
    { ...persona('owner', 'member'), seedRows: [planted(OWNER_PK, 'mk-owner')] },
    { ...persona('viewer', 'member'), seedRows: [planted(ACTOR_PK, 'mk-viewer')] },
    {
      ...persona('outsider', 'member'),
      seedRows: peer === 'planted' ? [planted(PEER_PK, 'mk-outsider')] : [],
    },
  ]
  const refused = async () => ({
    catalogDigest: '',
    tables: [],
    ownershipDigest: '',
    capture: { kind: 'refused', reason: 'test' },
    ownerParents: new Map(),
    unresolvedParties: [],
  })
  const { core, counters } = hostCore({
    personaMap: new Map(personas.map(p => [p.id, p])),
    // No approved origin: the bracket's lease admission is the broker's own per-hop lease (nothing held).
    allowedOrigins: new Set(),
    // Every read is refused, the lab-wide scan too: a hop addressing no planted row brackets no pre-seeded one.
    dbSnapshots: {
      kind: 'bound',
      capture: refused,
      locateAddressedRows: async () => ({ kind: 'refused', reason: 'test' }),
      locate: async () => [],
      locateOwnedRows: async () => ({ kind: 'refused', reason: 'test' }),
    },
  })
  const state = {
    ...newRoundExecLedgers(),
    exchanges: [],
    canaries: [],
    clock: new ProveRoundClock(liveHostRuntime),
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'write' },
  } as unknown as RoundState
  const create = {
    method: 'POST',
    path: '/api/records',
    pathAndQuery: '/api/records',
    roleTag: 'victimSetup',
    actorPersona: 'owner',
    status: 201,
    requestHeaders: {},
    responseHeaders: {},
  } as unknown as RecordedProveExchange
  state.exchanges.push(create)
  const armsSent: string[] = []
  const send = async (arm: CausalArm): Promise<never> => {
    armsSent.push(arm.code)
    throw new Error('the test app serves no arm')
  }
  const signal = AbortSignal.timeout(5000)
  await bracketDbRowPreWindow(
    core,
    state,
    hop,
    signal,
    () => runPreProbeSpine(core, state, hop, { hop: send, round: send }),
    (async () => {
      throw new Error('no arm is dispatched before a complete s0')
    }) as never,
    UNPLANTED_HOP,
    { kind: 'canonical' },
  )
  return { pk: state.dbRowSnapshots.scope?.target.pk ?? null, armsSent, counters }
}

const bracketTarget = async (hop: PreProbeHop): Promise<string | null> =>
  (await bracketRound(hop, 'planted')).pk

describe('DJ-BHW S3 DB row-diff bracket targeting (kernel probeAddressSlot parity) over a real loopback app', () => {
  let app: Loopback
  before(async () => {
    app = await serve('vulnerable')
  })
  after(() => app.close())

  /** A real round trip of the hop (the recorded request is what the bracket targets). */
  async function hopOf(method: string, path: string, json: unknown): Promise<PreProbeHop> {
    const ex = await record(app.origin, { id: 'hop', who: 'viewer', method, path, json }, 1)
    const url = new URL(`${app.origin}${path}`)
    return {
      persona: 'viewer',
      role: 'probe',
      method,
      resolvedHref: url.href,
      resolvedUrl: url,
      query: {},
      resolvedHeaders: ex.requestHeaders,
      resolvedBody: ex.requestBody,
      resolvedWireBody: undefined,
      usedHandles: new Set(),
    }
  }

  test('TP 2: a blind JSON map-key parent write brackets principal_b row', async () => {
    const hop = await hopOf('PATCH', '/api/containers/7', {
      records: { [OWNER_PK]: { state: 'archived' } },
    })
    assert.equal(await bracketTarget(hop), OWNER_PK)
  })

  test('paired TP: a path-addressed write brackets principal_b row', async () => {
    assert.equal(
      await bracketTarget(await hopOf('PATCH', `/api/records/${OWNER_PK}`, { state: 'archived' })),
      OWNER_PK,
    )
  })

  test('a bracket no third tenant can witness never opens, so it never locks the owner baseline read out', async () => {
    const hop = await hopOf('PATCH', `/api/records/${OWNER_PK}`, { state: 'archived' })
    const peerless = await bracketRound(hop, 'rowless')
    assert.equal(peerless.pk, null)
    assert.ok(peerless.counters.includes('coding_prove.db_row_bracket.not_opened.peerless'))
    assert.ok(peerless.armsSent.includes('owner_baseline_read'), peerless.armsSent.join(','))
    // Twin: inside a bracket a peer can witness, a served owner read would veto the row diff, so none is sent.
    const bracketed = await bracketRound(hop, 'planted')
    assert.equal(bracketed.pk, OWNER_PK)
    assert.ok(!bracketed.armsSent.includes('owner_baseline_read'), bracketed.armsSent.join(','))
  })

  test('clean twin 1: a small-int lookup echo addresses no row', async () => {
    const hop = await hopOf('PATCH', `/api/records/${ACTOR_PK}`, { status: 1, office_id: 3 })
    assert.equal(await bracketTarget(hop), null)
  })

  test('clean twin 2: an actor-owned value link (product_id) never brackets the linked row', async () => {
    const hop = await hopOf('POST', '/api/orders', { product_id: OWNER_PK, quantity: 1 })
    assert.equal(await bracketTarget(hop), null)
  })

  test('clean twin: a batch keying principal_b row beside a second high-entropy key brackets nothing', async () => {
    const hop = await hopOf('PATCH', '/api/containers/c1', {
      records: { [OWNER_PK]: { state: 'archived' }, [ACTOR_PK]: { state: 'archived' } },
    })
    assert.equal(await bracketTarget(hop), null)
  })
})

// ------------------------------------------------------------------ F2 P0-2: causal miss falls through to dbRowDiff()

type DbPersona = 'alice' | 'bob' | 'carol'
const DB_PERSONAS: Record<DbPersona, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-f2-3d9f0a1c7e', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-f2-6e2b8c4f1a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-f2-0a7c5e3d9b', group: 3 },
}
const DB_IDS = Object.keys(DB_PERSONAS) as DbPersona[]
const hex = (): string => randomBytes(16).toString('hex')
const uuidOf = (h: string): string =>
  `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`
/** High-entropy container and record pks; one 128-bit sealed marker per planted record. */
const DB_ROWS = {
  victim: uuidOf(hex()),
  alice: uuidOf(hex()),
  carol: uuidOf(hex()),
  aliceContainer: uuidOf(hex()),
  carolContainer: uuidOf(hex()),
} as const
const DB_MARKERS = new Map(
  [DB_ROWS.victim, DB_ROWS.alice, DB_ROWS.carol].map(pk => [pk, `kovo_tc_${hex()}`]),
)
const dbMarker = (pk: string): string => DB_MARKERS.get(pk)!

const dbDir = mkdtempSync(join(tmpdir(), 'dj-bhw-f2-'))
const dbDisposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of dbDisposers.reverse()) await fn()
  rmSync(dbDir, { recursive: true, force: true })
})

let dbFileSeq = 0
function seedRecordsDb(): string {
  const file = join(dbDir, `lab-${++dbFileSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE containers (id TEXT PRIMARY KEY, owner_group_id INTEGER NOT NULL REFERENCES groups(id));
    CREATE TABLE records (id TEXT PRIMARY KEY, owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', assignee_id UUID);
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO containers (id, owner_group_id) VALUES ('${DB_ROWS.aliceContainer}', 1),
      ('${DB_ROWS.carolContainer}', 3);
    INSERT INTO records (id, owner_group_id, title) VALUES ('${DB_ROWS.victim}', 2, '${dbMarker(DB_ROWS.victim)}'),
      ('${DB_ROWS.alice}', 1, '${dbMarker(DB_ROWS.alice)}'),
      ('${DB_ROWS.carol}', 3, '${dbMarker(DB_ROWS.carol)}');
  `)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
const sqliteExecutor = (): DbPlantExecutor => ({
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  readSession: HERMETIC_READS,
})

/**
 * `GET /api/records/:id` (owner only) and `PATCH /api/containers/:id` with `{"records":{"<pk>":{"state":..}}}` on a
 * shared container. The vulnerable route's record guard compares group ids with `>=`: alice (group 1) reaches bob's
 * group-2 record while carol (group 3) is refused it (and served on her own). The clean twin scopes every key.
 */
async function startRecordsApp(t: Pick<TestContext, 'after'>, file: string, variant: Variant) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = DB_IDS.find(id => DB_PERSONAS[id].token === req.headers['x-custom-session'])
    const reply = (status: number, val?: unknown) => {
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (who === undefined) return reply(401, { error: 'unauthorized' })
      const [, api, kind, id] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (api !== 'api' || id === undefined) return reply(404, { error: 'not_found' })
      const db = new DatabaseSync(file)
      try {
        const group = DB_PERSONAS[who].group
        const ownerOf = (table: string, pk: string) =>
          (
            db.prepare(`SELECT owner_group_id AS g FROM ${table} WHERE id = ?`).get(pk) as
              | { g: number }
              | undefined
          )?.g
        if (req.method === 'GET' && kind === 'records') {
          // The read view projects no assignee (a write-only assignment column of the record).
          const row = db
            .prepare('SELECT id, owner_group_id, title, state FROM records WHERE id = ?')
            .get(id)
          if (row === undefined) return reply(404, { error: 'not_found' })
          return ownerOf('records', id) === group
            ? reply(200, row)
            : reply(403, { error: 'forbidden' })
        }
        if (req.method !== 'PATCH' || kind !== 'containers')
          return reply(404, { error: 'not_found' })
        if (ownerOf('containers', id) === undefined) return reply(404, { error: 'not_found' })
        const keyed = Object.entries(
          (JSON.parse(raw) as { records: Record<string, Record<string, string>> }).records,
        )
        for (const [pk] of keyed) {
          const owner = ownerOf('records', pk)
          if (owner === undefined) return reply(404, { error: 'not_found' })
          const permitted = owner === group || (variant === 'vulnerable' && owner >= group)
          if (!permitted) return reply(403, { error: 'forbidden' })
        }
        for (const [pk, patch] of keyed)
          for (const [col, v] of Object.entries(patch))
            if (col === 'state' || col === 'assignee_id')
              db.prepare(`UPDATE records SET ${col} = ? WHERE id = ?`).run(v, pk)
        return reply(200, { ok: true })
      } finally {
        db.close()
      }
    })
  })
  return listener.origin
}

function dbResolvedPersona(id: DbPersona, origin: string): ResolvedPersona {
  const p = DB_PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** A sealed lab `DbPlant` custody row of `persona` (owned owner-FK walk under its group). */
const dbPlanted = (persona: DbPersona, pk: string): PersonaPlantedRow => ({
  plaintext: dbMarker(pk),
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [
    {
      fkCol: 'owner_group_id',
      parentTable: 'groups',
      parentPkCol: 'id',
      parentPk: String(DB_PERSONAS[persona].group),
    },
  ],
  ownerFkWalk: 'owned',
})
const DB_SEED_ROWS: Record<DbPersona, PersonaPlantedRow[]> = {
  alice: [dbPlanted('alice', DB_ROWS.alice)],
  bob: [dbPlanted('bob', DB_ROWS.victim)],
  carol: [dbPlanted('carol', DB_ROWS.carol)],
}

/** Runs one canary-less write round through the real prove host, broker, fact log and lab DB snapshot port. */
async function proveRecords(
  t: Pick<TestContext, 'after'>,
  variant: Variant,
  script: string,
  /** A lab fixture reset written straight to the DB before each later round's first (`s0`) snapshot (never on the wire). */
  reset?: string,
) {
  const file = seedRecordsDb()
  const origin = await startRecordsApp(t, file, variant)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(DB_IDS.map(id => [id, dbResolvedPersona(id, origin)])),
    secrets: DB_IDS.map(id => ({ value: DB_PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  dbDisposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(Object.keys(DB_PERSONAS).map(id => [id, [id]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  let scope: unknown = null
  const dbSnapshots: typeof lab = {
    kind: 'bound',
    capture: async (targets, ownership, signal) => {
      // A new bracket scope is a later round: reset before its first (`s0`) read, never inside a bracket.
      const later = scope !== null && targets !== scope
      scope = targets
      if (reset !== undefined && later) {
        const db = new DatabaseSync(file)
        db.exec(reset)
        db.close()
      }
      return lab.capture(targets, ownership, signal)
    },
    locate: (canaries, ownership, signal, cells) => lab.locate(canaries, ownership, signal, cells),
    captureScope: signal => lab.captureScope(signal),
    digestScope: signal => lab.digestScope(signal),
    drainSessions: scope => lab.drainSessions(scope),
    locateAddressedRows: (pks, signal) => lab.locateAddressedRows(pks, signal),
    scanGrantRows: (plantIndex, signal) => lab.scanGrantRows(plantIndex, signal),
    locateOwnedRows: (at, ownership, signal) => lab.locateOwnedRows(at, ownership, signal),
    discover: signal => lab.discover(signal),
    capturePlant: (at, targets, ownership, signal) =>
      lab.capturePlant(at, targets, ownership, signal),
    captureCreatePre: (canary, ownership, signal) =>
      lab.captureCreatePre(canary, ownership, signal),
    captureCreatePost: (canary, ownership, signal) =>
      lab.captureCreatePost(canary, ownership, signal),
  }
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-dj-bhw-f2',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dj-bhw-f2:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      DB_IDS.map(id => ({
        id,
        tenant: DB_PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedMarkers: DB_SEED_ROWS[id].map(r => r.plaintext),
        seedRows: DB_SEED_ROWS[id],
      })),
    ),
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  const state = new DatabaseSync(file, { readOnly: true })
  const victim = state
    .prepare('SELECT state, assignee_id FROM records WHERE id = ?')
    .get(DB_ROWS.victim) as { state: string; assignee_id: string | null }
  state.close()
  return { out, counters, victimState: victim.state, victimAssignee: victim.assignee_id }
}

/** A high-entropy assignee the blind map-key write moves principal_b's record to (a `UUID`-declared typed cell). */
const ASSIGNEE = uuidOf(hex())
/** Restores principal_b's and carol's (the peer twin's own-row run) assignees between rounds. */
const RESET_ASSIGNEES = 'UPDATE records SET assignee_id = NULL'

/**
 * alice's read of her own record (the round exchange before `s0`), then her blind JSON map-key write through the
 * shared container: `{"records":{"<pk>":{"assignee_id":"<uuid>"}}}` (no owner anchor, no owner readback).
 */
const blindMapKeyScript = (pk: string): string => `
  await kovo.http('alice', { method: 'GET', url: '/api/records/${DB_ROWS.alice}' });
  await kovo.diff({ probe: () => kovo.http('alice', {
    method: 'PATCH',
    url: '/api/containers/${DB_ROWS.aliceContainer}',
    json: { records: { '${pk}': { assignee_id: '${ASSIGNEE}' } } },
  }) });`

/**
 * bob's own safe read of his planted record (`beforeRead`, strictly before `s0`), then alice's JSON map-key write
 * re-assigning it through the shared container; no differential key control is ever recorded (a planted map-key row).
 */
const plantedMapKeyScript = (pk: string): string => `
  kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url: '/api/records/${DB_ROWS.victim}' }) });
  await kovo.diff({ probe: () => kovo.http('alice', {
    method: 'PATCH',
    url: '/api/containers/${DB_ROWS.aliceContainer}',
    json: { records: { '${pk}': { assignee_id: '${ASSIGNEE}' } } },
  }) });`

describe('DJ-BHW F2b TP 2: a blind JSON map-key parent write confirms on the DB row-diff plane', () => {
  test('TP 2: principal_b record re-assigned through a shared container confirms (body_swap peer twin)', async t => {
    const r = await proveRecords(
      t,
      'vulnerable',
      blindMapKeyScript(DB_ROWS.victim),
      RESET_ASSIGNEES,
    )
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimAssignee, ASSIGNEE, 'the vulnerable route re-assigned principal_b record')
    assert.equal(r.out.confirmed, true, dump)
  })

  test('clean twin: the tenant-scoped map-key refusal (403) never confirms', async t => {
    const r = await proveRecords(
      t,
      'clean_twin',
      blindMapKeyScript(DB_ROWS.victim),
      RESET_ASSIGNEES,
    )
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimAssignee, null, 'principal_b record held still')
    assert.equal(r.out.confirmed, false, dump)
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, dump)
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined, dump)
  })
})

describe('DJ-BHW F2c P0-B: a planted map-key miss settles its DB row diff before any live causal arm', () => {
  /**
   * The planted map-key row has no citable pre-anchor key control, so the settlement asks `dbRowDiff()` FIRST: no
   * causal broker arm (the post-probe `after_read_reread`, which before F2c landed inside `(s0, s3)`) is ever sent.
   * The kernel's run-quiet veto still refuses this round (`db_row_diff_victim_wire_write`): the pre-probe spine's
   * own pre-probe owner re-reads (`owner_baseline_reread`, `post_control_reread`) are served round exchanges inside
   * `(s0, s1)`; moving them out of the bracket window is a CONTROL_FIRST choreography follow-up.
   */
  test('TP 3: a planted map-key row with an owner beforeRead settles dbRowDiff() with no in-window causal send', async t => {
    const r = await proveRecords(
      t,
      'vulnerable',
      plantedMapKeyScript(DB_ROWS.victim),
      RESET_ASSIGNEES,
    )
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimAssignee, ASSIGNEE, 'the vulnerable route re-assigned principal_b record')
    assert.equal(r.counters.get('coding_prove.causal_write.planted_row_anchor'), 1, dump)
    const unarmed = [...r.counters.keys()].filter(k =>
      k.startsWith('coding_prove.causal_write.unarmed.'),
    )
    assert.deepEqual(unarmed, [], dump)
    // P0-B: no causal broker arm rides the bracket window (`completeTenancyCausalArms` never runs).
    assert.equal(r.counters.get('coding_prove.causal_arm.after_read_reread.sent'), undefined, dump)
    assert.equal(
      r.counters.get('coding_prove.causal_write.planted_row_reread_rebased'),
      undefined,
      dump,
    )
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'),
      1,
      dump,
    )
    assert.equal(r.out.confirmed, false, dump)
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_victim_wire_write\b/, dump)
  })

  test('clean twin: the tenant-scoped map-key refusal (403) never confirms on dbRowDiff()', async t => {
    const r = await proveRecords(
      t,
      'clean_twin',
      plantedMapKeyScript(DB_ROWS.victim),
      RESET_ASSIGNEES,
    )
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimAssignee, null, 'principal_b record held still')
    assert.equal(r.out.confirmed, false, dump)
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined, dump)
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump)
    // Discriminated from TP 3 at the kernel primitive: the probe itself was refused.
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, dump)
    assert.doesNotMatch(r.out.hint ?? '', /db_row_diff_victim_wire_write/, dump)
  })
})
