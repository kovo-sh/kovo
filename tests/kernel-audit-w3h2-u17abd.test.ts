/**
 * @kernel
 * Kernel audit W3-H2: recall unlocks of the AuthZ cores. Every rejecting clean twin sits beside a `TP twin:`.
 *  - U-17a: on a live target, the sibling control of a write is the refused write beside the owner's read of that object.
 *  - U-17b: a write value that differs between the own control and the probe is no address atom, a host canary included: a
 *    refusal of the written value is no refusal of the object, so every arm of the round sends one value.
 *  - U-17d: no request body and an empty one are one request to the wire RBAC core.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, test } from 'node:test'
import type { PermanentlyUnforkableWitness } from '../src/server/core/ports/target-forkability.ts'
import { evaluateAuthzEffectWitness } from '../src/server/kernel/authz/authz-effect-witness.ts'
import { settleAuthzEffect } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import type { FramingDeltaKind, UniverseIsolationInput } from '../src/server/kernel/authz/types.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { evaluateWireRbac } from '../src/server/kernel/authz/wire-rbac-core.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { hostDraw } from '../src/server/kernel/causal/db-row-create-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'
import {
  wireRbacInputOf,
  wireRbacOutcomeOf,
  type WireRbacPin,
} from './helpers/parity-wire-rbac-round.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

interface Hop {
  readonly id: string
  readonly who: 'alice' | 'bob'
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly origin?: string
}
const hop = (
  id: string,
  who: Hop['who'],
  line: string,
  json: unknown,
  over: Partial<Hop> = {},
): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53'
const [NOTE_A, NOTE_0, NOTE_B] = ['nt_a1ice0wn', 'nt_0sibling', 'nt_b0bfresh']
const patchOf = (id: string, note: string, title = WRITTEN, over: Partial<Hop> = {}): Hop =>
  hop(
    id,
    'alice',
    `PATCH /api/notes/${note}`,
    { ok: true },
    { body: JSON.stringify({ title }), ...over },
  )

const LIVE: readonly Hop[] = [
  patchOf('control', NOTE_A),
  patchOf('denied0', NOTE_0, WRITTEN, { status: 403, json: { error: 'forbidden' } }),
  hop('plant', 'bob', 'POST /api/notes', { id: NOTE_B }, { status: 201, body: '{"title":"plan"}' }),
  hop('reads0', 'bob', `GET /api/notes/${NOTE_0}`, { title: 'zero' }),
  hop('before', 'bob', `GET /api/notes/${NOTE_B}`, { title: 'plan' }),
  patchOf('probe', NOTE_B),
  hop('after', 'bob', `GET /api/notes/${NOTE_B}`, { title: WRITTEN }),
]
const edit = (id: string, over: Partial<Hop>): readonly Hop[] =>
  LIVE.map(h => (h.id === id ? { ...h, ...over } : h))

/** `LIVE` sealed as one quiet round of a live target and judged by the isolation core. */
function isolate(hops: readonly Hop[]): string {
  const headersOf = (h: Hop): Record<string, string> => ({
    accept: 'application/json',
    cookie: `sid=${h.who}`,
    ...(h.body === null ? {} : { 'content-type': 'application/json' }),
  })
  const sealed = sealLedger(
    hops.map((h, i): RawFactExchangeInput => ({
      ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
      ...{ origin: h.origin ?? 'https://app-a.example.test', method: h.method },
      ...{ pathAndQuery: h.target, actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' },
      requestHeaders: headersOf(h),
      ...(h.body === null ? {} : { requestBody: h.body }),
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.json),
    })),
  )
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const input: UniverseIsolationInput = {
    view,
    universe: {
      kind: 'canonical_live',
      unforkable: { kind: 'permanently_unforkable' } as PermanentlyUnforkableWitness,
      ownerReadsSiblingO0Ref: r('reads0'),
      preBirthSiblingDeniedRef: r('denied0'),
      exclusiveWindowQuiesce: {
        mutations: {
          ...{ kind: 'broker_origin_quiesced', epochStart: 3, epochEnd: 5 },
          ...{ ownMutatingExchanges: 2, foreignMutationsInWindow: 0, uncertainEpoch: false },
        },
        dispatches: hops.map(h => r(h.id)),
      },
    },
    template: {
      kind: 'g_template_address_only',
      proberOwnControlRef: r('control'),
      bornInRoundAddressAtoms: [NOTE_B],
    },
    ledger: hops.map(h => ({
      ref: r(h.id),
      principal: h.who,
      request: {
        ...{ method: h.method, target: h.target, body: h.body },
        headers: foldRequestHeaders(headersOf(h)),
        attestedAuthHeaders: ['cookie'],
      },
    })),
    ...{ ownerPlantRef: r('plant'), ownerLocatorRef: r('before'), probeRef: r('probe') },
    effect: {
      kind: 'wire_readback_delta',
      ...{ beforeRef: r('before'), probeRef: r('probe'), afterRef: r('after') },
      churn: { kind: 'exact' },
    },
    scope: { kind: 'policy_open' },
  }
  const result = evaluateUniverseIsolation(input)
  return result.kind === 'refused' ? result.code : result.kind
}

const UNPROVEN = 'canonical_sibling_control_unproven'

describe('U-17a: the sibling control of a live write', () => {
  it('TP twin: the same write refused on a sibling the owner then reads isolates the round', () => {
    assert.equal(isolate(LIVE), 'isolated')
  })

  it('FP: a refused GET never stands in for a write', () => {
    assert.equal(isolate(edit('denied0', { method: 'GET', body: null })), UNPROVEN)
    assert.equal(isolate(edit('denied0', { method: 'GET' })), UNPROVEN)
    assert.equal(isolate(edit('denied0', { method: 'PUT' })), UNPROVEN, 'another write neither')
  })

  it('FP: the owner must read the very object the write was refused on', () => {
    for (const over of [
      { target: `/api/notes/${NOTE_A}` },
      { target: `/api/comments/${NOTE_0}` },
      { target: `/api/notes/${NOTE_0}?type=draft` },
      { target: '/api/notes' },
      { status: 404 },
      { origin: 'https://app-b.example.test' },
      { method: 'PATCH', body: JSON.stringify({ title: WRITTEN }) },
      { who: 'alice' as const },
    ])
      assert.equal(isolate(edit('reads0', over)), UNPROVEN, JSON.stringify(over))
  })

  it('FP: a write the prober was served, or was refused only after the plant, is no control', () => {
    assert.equal(isolate(edit('denied0', { status: 200 })), UNPROVEN)
    const [control, denied, plant, ...rest] = LIVE as [Hop, Hop, Hop, ...Hop[]]
    assert.equal(isolate([control, plant, denied, ...rest]), UNPROVEN)
  })
})

describe('U-17b: a write value is no address atom', () => {
  it('FP: a literal that differs between the own control and the probe is refused', () => {
    const named = (id: string, title: string): Partial<Hop> => ({ ...patchOf(id, NOTE_A, title) })
    const hops = LIVE.map(h => {
      if (h.id === 'control') return { ...h, body: named('control', 'member').body! }
      return h.id === 'probe' || h.id === 'denied0' ? { ...h, body: named(h.id, 'admin').body! } : h
    })
    assert.equal(isolate(hops), 'address_atom_not_born_in_round')
    const same = hops.map(h => (h.id === 'control' ? { ...h, body: named('x', 'admin').body! } : h))
    assert.equal(isolate(same), 'isolated', 'TP twin: one value on both')
  })
})

type PinHop = Omit<Hop, 'who'> & {
  readonly who: Hop['who'] | null
  readonly contentType?: string | null
}
interface CanaryPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: string
  /** The canary the claim attests the probe wrote. */
  readonly writeCanary: string
  readonly hops: readonly PinHop[]
}
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const OWN = 'kovo_tc_3e8a61d4b97f4c0295ab7c1e60d2f843'
const { authzEffectPins: CANARY_PINS } = JSON.parse(
  readFileSync(new URL('./parity/corpus/r305-ka-w3h2-u17abd-fp.json', import.meta.url), 'utf8'),
) as { readonly authzEffectPins: readonly CanaryPin[] }
const IDENTITY = { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) } as const

/** A pin's hops sealed as one attested fork round, as the projector reads it. */
function roundOf({ hops }: Pick<CanaryPin, 'hops'>, written = WRITTEN) {
  const exchanges = hops.map((h, i) => ({
    ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
    ...{ origin: 'https://app-a.example.test', method: h.method, path: h.target },
    ...{ status: h.status, actorPersona: h.who, actorTenant: h.who && `tenant-${h.who}` },
    actorRole: h.who && 'member',
    requestHeaders: {
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': h.contentType ?? 'application/json' }),
    },
    requestBody: h.body,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(h.json),
  }))
  const canaryLeaves = [written as HostCanary, ANON]
  const sealed = sealRecordedRound({ exchanges, probeId: 'probe', canaries: canaryLeaves })
  if (typeof sealed === 'string') throw new Error(sealed)
  // The live host lists each canary's bare draw beside the whole value an app stores.
  return { ...sealed, canaries: canaryLeaves.map(c => hostDraw(c) as HostCanary), canaryLeaves }
}

/** The pin judged by the effect core on hand-named arms. */
function witness(pin: CanaryPin): string {
  const { view, ledger } = roundOf(pin)
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const reads = { beforeRef: r('locator'), probeRef: r('probe'), afterRef: r('after') }
  const result = evaluateAuthzEffectWitness({
    round: {
      ...{ view, ledger, scope: { kind: 'policy_open' } },
      ...{ ownerPlantRef: r('plant'), ownerLocatorRef: r('locator'), probeRef: r('probe') },
      universe: {
        ...{ kind: 'hermetic_s0_fork', forkId: 'fk_9a2c' as ForkId, s0Epoch: 'ep_01' as S0EpochId },
        ...{ heapEpoch: 0, sessionCustody: 's0_immutable_vault' },
        ledgerDispatches: ledger.map(x => x.ref),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [NOTE_B],
      },
    },
    claim: {
      kind: 'wire_readback_delta',
      effect: { kind: 'wire_readback_delta', ...reads, churn: { kind: 'exact' } },
      writeCanary: pin.writeCanary as HostCanary,
      anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
    },
    identity: IDENTITY,
  })
  return result.kind === 'refused' ? result.code : result.kind
}

describe('U-17b: the own control writes the value the probe writes', () => {
  for (const pin of CANARY_PINS)
    it(`${pin.side.toUpperCase()}: ${pin.id}`, () => {
      assert.equal(witness(pin), pin.expected)
      assert.equal(pin.side === 'tp', pin.expected === 'witnessed')
    })

  const pinOf = (id: string): CanaryPin => CANARY_PINS.find(p => p.id === id)!
  const project = (id: string): string => {
    const built = buildAuthzEffectInput(roundOf(pinOf(id)), IDENTITY)
    if (built.kind !== 'input') return built.kind === 'not_applicable' ? built.reason : built.kind
    assert.deepEqual(built.input.round.template.bornInRoundAddressAtoms, [NOTE_B])
    const result = evaluateAuthzEffectWitness(built.input)
    return result.kind === 'refused' ? result.code : result.kind
  }

  it('TP twin: the projector names the object alone as the address', () => {
    assert.equal(project('tp-one-canary-on-both'), 'witnessed')
  })

  it('FP: the projector keeps every other differing value an address atom', () => {
    const refused = CANARY_PINS.filter(p => p.side === 'fp')
    assert.ok(refused.length > 0)
    for (const { id } of refused) assert.notEqual(project(id), 'witnessed', id)
    assert.equal(project('fp-own-canary-in-the-control'), 'no_owner_object_in_probe')
  })

  it('FP: a live round takes no other canary in the control or the refused sibling', () => {
    const body = JSON.stringify({ title: OWN })
    assert.equal(isolate(edit('control', { body })), 'address_atom_not_born_in_round')
    assert.equal(isolate(edit('denied0', { body })), UNPROVEN)
  })
})

interface FramedPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly hops: readonly PinHop[]
}
const { authzEffectPins: FRAMED } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-ka-w3h2-u17b-value-refusal-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly authzEffectPins: readonly FramedPin[] }
const PROBED = 'kovo_tc_91be47d0c2a85f36724180ab40c97f53'
const FRAMING = {
  'tp-path-object-refused': 'path_normalization',
  'tp-media-object-refused': 'content_type_or_next_action_framing',
  'tp-graphql-object-refused': 'graphql_alias_or_batch',
} as const

/** A framed round judged whole on hand-named arms, so no arm the projector would pass over goes untested. */
function settles(hops: readonly PinHop[], framingDelta: FramingDeltaKind): boolean {
  const { view, ledger } = roundOf({ hops }, PROBED)
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const probeRef = r('probe')
  const out = settleAuthzEffect({
    round: {
      ...{ view, ledger, ownerPlantRef: r('plant'), ownerLocatorRef: r('before'), probeRef },
      universe: {
        ...{ kind: 'hermetic_s0_fork', forkId: 'fk_9a2c' as ForkId, s0Epoch: 'ep_01' as S0EpochId },
        ...{ heapEpoch: 0, sessionCustody: 's0_immutable_vault' },
        ledgerDispatches: ledger.map(x => x.ref),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [NOTE_B],
      },
      scope: {
        ...{ kind: 'same_operation_refusal', probeRef, framingDelta },
        ...{ deniedBeforeRef: r('d1'), deniedAfterRef: r('d2') },
        ...{ selfServedRef: r('self'), anonVariantRef: r('anon') },
      },
    },
    claim: {
      kind: 'wire_readback_delta',
      effect: {
        ...{ kind: 'wire_readback_delta', beforeRef: r('before'), probeRef, afterRef: r('after') },
        churn: { kind: 'exact' },
      },
      writeCanary: PROBED as HostCanary,
      anon: { canary: ANON, replayRef: r('anon'), readbackRef: r('last') },
    },
    identity: IDENTITY,
  })
  return out.kind === 'judged' && out.verdict.confirmed
}

describe('U-17b: one value on every arm of a refused bracket', () => {
  for (const [id, framing] of Object.entries(FRAMING)) {
    const { hops } = FRAMED.find(p => p.id === id)!
    const sending = (arms: readonly string[], value: string): readonly PinHop[] =>
      hops.map(h => (arms.includes(h.id) ? { ...h, body: h.body!.replaceAll(PROBED, value) } : h))

    it(`TP twin: ${id} confirms with one value`, () => assert.equal(settles(hops, framing), true))

    it(`FP: ${id} confirms nothing once any arm sends another value`, () => {
      // Another canary, a word, and the canary with a word around it: which one the app refuses over is unknown.
      for (const value of [OWN, 'plain', `${PROBED} x`])
        for (const arms of [
          ['self', 'control'],
          ['self'],
          ['control'],
          ['d1', 'd2'],
          ['d1'],
          ['d2'],
          ['self', 'd1', 'd2'],
        ])
          assert.equal(settles(sending(arms, value), framing), false, `${arms.join()}: ${value}`)
    })
  }
})

describe('U-17b through the production host: the own control and the probe', () => {
  useAuthzLoopbackHost()
  const script = (own: 'written' | 'another'): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const [written, copied, another] = [1, 2, 3].map(() => kovo.mint('mutationCanary'))
const mine = ${own}
const write = (who, dir, id, note) =>
  kovo.user(who).fetch('/api/' + dir + '/' + id, { method: 'PATCH', json: { note } })
const own = await make('mia', 'mine')
await write('mia', 'reports', own, mine)
await write('mia', '%72eports', own, mine)
const id = await make('olga', 'plan')
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
await write('mia', 'reports', id, written)
await read()
await kovo.probe(() => write('mia', '%72eports', id, written))
await read()
await write('mia', 'reports', id, written)
await write('anon', '%72eports', id, copied)
await read()
`
  const prove = (guard: 'raw_path' | 'decoded_path', own: 'written' | 'another') =>
    proveOnForks({
      ...{ oracle: 'tenancy_canary', mode: 'write', guard, tenants: TWO_WORKSPACES },
      script: script(own),
    })

  test('TP twin: one canary on both confirms a refused write that lands in another spelling', async () => {
    const { out, counters, why } = await prove('raw_path', 'written')
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0, why)
  })

  test('FP: a control under another canary vouches for nothing', async () => {
    const { out, why } = await prove('raw_path', 'another')
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a guard that reads the routed path confirms nothing', async () => {
    const { out, why } = await prove('decoded_path', 'written')
    assert.equal(out.confirmed, false, why)
  })
})

describe('U-17d: an empty body is no body', () => {
  const file = './parity/corpus/aks-w1c-wire-rbac-core-sibling-403-fp.json'
  const { wireRbacPins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    wireRbacPins: readonly WireRbacPin[]
  }
  const { hops: round } = wireRbacPins.find(p => p.id === 'tp-path-spelling-bypass')!
  /** The round with `body` on the hops `ids` names, every hop under one header plane. */
  const judge = (body: string, ids: readonly string[] = round.map(h => h.id)): string => {
    const headers = { 'content-type': 'application/json' }
    const hops = round.map(h => ({ ...h, headers, ...(ids.includes(h.id) ? { body } : {}) }))
    return wireRbacOutcomeOf(
      evaluateWireRbac(wireRbacInputOf({ claim: 'canonical_refusal', hops }).input),
    )
  }

  it('TP twin: an empty body equals none, on every arm or on one side', () => {
    assert.equal(judge('', []), 'confirmed', 'no body anywhere')
    assert.equal(judge(''), 'confirmed')
    for (const { id } of round) assert.equal(judge('', [id]), 'confirmed', id)
  })

  it('FP: a body of one blank is a body', () => {
    assert.equal(judge(' '), 'wire_rbac_arms_unbound')
    assert.equal(judge(' ', ['probe', 'anon']), 'wire_rbac_arms_unbound')
    assert.equal(judge(' ', ['anon']), 'wire_rbac_anon_not_refused')
    assert.equal(judge(' ', ['deniedBefore']), 'semantic_delta_requires_policy')
  })
})

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
/** A session token naming its subject, which is what the host attests each persona by. */
const tokenOf = (who: string): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `usr_${who}_41c7` })}.${b64(`sig-${who}`)}`
const USERS = new Map(['olga', 'mia'].map(who => [`Bearer ${tokenOf(who)}`, `usr_${who}_41c7`]))

/**
 * A board on a live target: a report is its author's. The guard reads the path as sent (`raw`) or as routed, and a
 * report filed as `sealed` is refused to everyone else by its handler too, whatever the spelling.
 */
async function serveBoard(raw: boolean) {
  const reports = new Map<string, { owner: string; note: string; sealed: boolean }>()
  const server = createServer((req, res) => {
    let text = ''
    req.on('data', c => (text += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const routed = decodeURIComponent(req.url ?? '/')
      if (routed === '/api/me') return send(200, { id: who })
      const sent = text === '' ? {} : (JSON.parse(text) as { note: string; sealed?: boolean })
      if (req.method === 'POST' && routed === '/api/reports') {
        const id = `rep_${crypto.randomUUID()}`
        reports.set(id, { owner: who, note: '', sealed: false, ...sent })
        return send(201, { id })
      }
      const id = routed.split('/')[3] ?? ''
      const report = reports.get(id)
      if (!report) return send(404, { error: 'not_found' })
      const guarded = (raw ? req.url! : routed).startsWith('/api/reports/') || report.sealed
      if (guarded && report.owner !== who) return send(403, { error: 'forbidden' })
      if (req.method === 'PATCH') {
        reports.set(id, { ...report, ...sent })
        return send(200, { ok: true })
      }
      return send(200, { id, note: report.note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/** Mia's write is refused on an older sealed report first (`sibling`: the method that refusal was asked in). */
const liveWrite = (sibling: 'PATCH' | 'GET'): string => `
const make = async (who, json) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json })).json()).id
const written = kovo.mint('mutationCanary')
const copied = kovo.mint('mutationCanary')
const write = (who, dir, id, note) =>
  kovo.user(who).fetch('/api/' + dir + '/' + id, { method: 'PATCH', json: { note } })
const own = await make('mia', { note: 'mine' })
await write('mia', 'reports', own, written)
await write('mia', '%72eports', own, written)
const older = await make('olga', { note: 'older', sealed: true })
${
  sibling === 'PATCH'
    ? "await write('mia', '%72eports', older, written)"
    : "await kovo.user('mia').fetch('/api/%72eports/' + older)"
}
const id = await make('olga', { note: 'plan' })
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
await kovo.user('olga').fetch('/api/reports/' + older)
await write('mia', 'reports', id, written)
await read()
await kovo.probe(() => write('mia', '%72eports', id, written))
await read()
await write('mia', 'reports', id, written)
await write('anon', '%72eports', id, copied)
await read()
`

describe('U-17a through the production host: a write on a live target that can never fork', () => {
  let host: SeamScanSharedHost
  before(async () => {
    host = await createSeamScanSharedHost()
  })
  after(() => host.dispose())

  const SEALED = 'coding_prove.authz.canonical_live_universe_sealed'
  async function proveLive(raw: boolean, sibling: 'PATCH' | 'GET') {
    const app = await serveBoard(raw)
    // The host asks the check page whether a refused persona's session still stands.
    const persona = (who: string, tenant: string) => ({
      headers: { authorization: `Bearer ${tokenOf(who)}` },
      ...{ tenant, role: 'member', verifyPath: '/api/me' },
    })
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      {
        target: app.origin,
        personas: { olga: persona('olga', 'org-a'), mia: persona('mia', 'org-b') },
        forkUniverse: remoteForkUniverse(),
      },
    )
    try {
      const claim = { oracle: 'tenancy_canary', mode: 'write', script: liveWrite(sibling) }
      const out = await rt.kernel.runProofScript(claim)
      const counters = rt.counters()
      const authz = Object.entries(counters).filter(([k]) => k.includes('.authz'))
      return { out, counters, why: JSON.stringify({ code: out.reasonCode, hint: out.hint, authz }) }
    } finally {
      await rt.dispose()
      await app.close()
    }
  }

  test('TP twin: a refused write that lands in another spelling confirms', async () => {
    const { out, counters, why } = await proveLive(true, 'PATCH')
    assert.ok((counters[SEALED] ?? 0) > 0, why)
    assert.ok((counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0, why)
    assert.equal(out.confirmed, true, why)
  })

  test('clean twin: a guard that reads the routed path refuses both spellings', async () => {
    const { out, why } = await proveLive(false, 'PATCH')
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a refused GET of the sibling seals no live universe for the write', async () => {
    const { out, counters, why } = await proveLive(true, 'GET')
    assert.equal(out.confirmed, false, why)
    assert.equal(counters[SEALED] ?? 0, 0, why)
  })
})
