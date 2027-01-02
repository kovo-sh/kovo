// @kernel
/**
 * c60-9e57e66bbd: the denied control of `tenancy_handle_squat` speaks for the object the probe read only while that object
 * stayed the same between the two. Loads the corpus pair `r305-c60-9e57e66bbd-squat-control-state-*`, covers the other ways
 * an owner changes the object, and replays the wrong confirmation through the real prove host against a 127.0.0.1 app on
 * which anyone may read an item until its owner archives it. Synthetic app, personas and canaries only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface PinEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
  readonly requestJson?: unknown
  readonly hostSeq: number
  readonly startedAtOffsetMs: number
  readonly endedAtOffsetMs: number
}
interface Pin {
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly PinEx[]
  readonly handleSquat: {
    readonly handle: string
    readonly victimCanary: string
    readonly exchanges?: readonly PinEx[]
  }
}
const pinOf = (
  side: 'unbound-fp' | 'quiet-tp' | 'review-bulk-body-fp' | 'review-unrelated-write-tp',
): Pin =>
  JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        `parity/corpus/r305-c60-9e57e66bbd-squat-control-state-${side}.json`,
      ),
      'utf8',
    ),
  ) as Pin
const FP = pinOf('unbound-fp')
const TP = pinOf('quiet-tp')
const TENANT: Readonly<Record<string, string>> = { member_a: 'tenant-a', owner_b: 'tenant-b' }
const CANARY = FP.handleSquat.victimCanary
const ITEM = `/api/items/${FP.handleSquat.handle}`

const quiesced = (own: number) =>
  ({
    kind: 'broker_origin_quiesced',
    epochStart: 10,
    epochEnd: 10 + own,
    ownMutatingExchanges: own,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  }) as const
const hop = (e: PinEx): TenancyCanaryExchange => ({
  exchangeId: e.id,
  seq: e.hostSeq,
  factLogSeq: e.hostSeq,
  sentOrder: e.startedAtOffsetMs,
  doneOrder: e.endedAtOffsetMs,
  origin: 'http://127.0.0.1:4477',
  method: e.method,
  path: e.pathAndQuery,
  status: e.status,
  requestHeaders: {
    ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
    ...(e.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
  },
  responseHeaders: e.responseHeaders,
  responseBody: e.body,
  ...(e.body === '' ? {} : { responseJson: JSON.parse(e.body) as unknown }),
  ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
  actorPersona: e.persona,
  actorTenant: e.persona ? TENANT[e.persona]! : null,
  actorRole: e.persona ? 'member' : null,
})

/** One more hop at `at` on the pin's clock (its hops sit 100 apart and last 12). */
const extra = (at: number, e: Partial<PinEx>): PinEx => ({
  id: `x${at}`,
  method: 'GET',
  pathAndQuery: ITEM,
  persona: 'owner_b',
  status: 200,
  body: '{"ok":true}',
  responseHeaders: { 'content-type': 'application/json' },
  hostSeq: at / 100,
  startedAtOffsetMs: at,
  endedAtOffsetMs: at + 12,
  ...e,
})
const hopsOf = (pin: Pin): readonly PinEx[] => pin.handleSquat.exchanges ?? pin.exchanges
/** The pin without its own noise: claim, create, probe and control. */
const QUIET = hopsOf(TP).filter(e => ['m1', 'bc', 'prb', 'anon'].includes(e.id))

function sequential(hops: readonly PinEx[]) {
  const ids = new Map(hops.map(e => [e.id, hop(e)]))
  const input: SequentialPredictionInput = {
    witness: 'sequential_prediction',
    handle: FP.handleSquat.handle,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'bc',
      },
    ],
    commitExchange: ids.get('m1')!,
    victimSetupExchange: ids.get('bc')!,
    probeExchange: ids.get('prb')!,
    controlExchange: ids.get('anon')!,
    transcript: [...ids.values()],
    priorRunGrants: [],
    originQuiesceProof: quiesced(1),
  }
  return evaluateTenancyHandleSquat(input)
}
type Verdict = ReturnType<typeof evaluateTenancyHandleSquat>
const staysOpen = (v: Verdict): void => assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
const unbound = (v: Verdict): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'missing_denied_control', v.reason)
  assert.match(v.reason, /may have changed/)
}

describe('tenancy_handle_squat: the denied control binds the state the probe read', () => {
  it('FP pin: the owner archives the public item between the probe and the control', () => {
    assert.equal(FP.expected.confirmed, false)
    unbound(sequential(hopsOf(FP)))
  })
  it('TP pin: a refused archive, an unrelated write and a later archive change nothing in between', () => {
    assert.equal(TP.expected.confirmed, true)
    staysOpen(sequential(hopsOf(TP)))
  })
  const archive = { method: 'POST', pathAndQuery: `${ITEM}/archive`, requestJson: {} }
  // The probe answers at 312 and the control is sent at 600.
  const changes: readonly (readonly [string, PinEx])[] = [
    ['deletes it', extra(400, { method: 'DELETE', status: 204, body: '' })],
    ['makes it private', extra(400, { method: 'PATCH', requestJson: { visibility: 'private' } })],
    ['gets a 500 for the archive', extra(400, { ...archive, status: 500, body: '{"error":"x"}' })],
    // A framework that answers every POST with 201, and access writes that take readers away.
    ['unshares it (201)', extra(400, { ...archive, pathAndQuery: `${ITEM}/unshare`, status: 201 })],
    [
      'restricts it (201)',
      extra(400, {
        ...{ ...archive, pathAndQuery: `${ITEM}/visibility`, status: 201 },
        requestJson: { visibility: 'private' },
      }),
    ],
    [
      'removes its public share',
      extra(400, { method: 'DELETE', pathAndQuery: `${ITEM}/shares/1` }),
    ],
    [
      'archives it by a bulk route that names it in the body',
      extra(400, {
        ...{ ...archive, pathAndQuery: '/api/items/archive', status: 204, body: '' },
        requestJson: { ids: [773000002] },
      }),
    ],
    ['has the archive in flight at the probe', extra(400, { ...archive, startedAtOffsetMs: 305 })],
    [
      'has the archive in flight at the control',
      extra(700, { ...archive, startedAtOffsetMs: 605 }),
    ],
  ]
  for (const [name, change] of changes)
    it(`FP: the owner ${name}`, () => unbound(sequential([...QUIET, change])))
  it('TP: the owner only reads the item in between', () => {
    staysOpen(sequential([...QUIET, extra(400, { body: `{"id":773000002,"note":"${CANARY}"}` })]))
  })
  // R3-05 review: owner traffic that never names the item leaves the round a lead.
  const note = { method: 'POST', pathAndQuery: '/api/notes', requestJson: { memo: '50% done' } }
  const unrelated: readonly (readonly [string, Partial<PinEx>])[] = [
    ['saves a note (303)', { ...note, status: 303, body: '' }],
    ['saves a note (201)', { ...note, status: 201, body: '{"id":42}' }],
    ['signs in', { ...note, pathAndQuery: '/api/login', requestJson: { user: 'owner_b' } }],
    ['signs out', { ...note, pathAndQuery: '/api/logout', status: 204, body: '' }],
  ]
  for (const [name, e] of unrelated)
    it(`TP: the owner ${name} in between`, () => staysOpen(sequential([...QUIET, extra(400, e)])))
  it('review pins: a bulk archive by body id rejects, an unrelated 303 write stays open', () => {
    unbound(sequential(hopsOf(pinOf('review-bulk-body-fp'))))
    staysOpen(sequential(hopsOf(pinOf('review-unrelated-write-tp'))))
  })
  it('TP: the owner shares the item with the prober in between, which the outsider never sees', () => {
    const requestJson = { grantee: 'member_a', role: 'viewer' }
    const share = { method: 'POST', pathAndQuery: `${ITEM}/shares`, status: 201, requestJson }
    staysOpen(sequential([...QUIET, extra(400, share)]))
  })
  it('FP: the owner publishes the item between an earlier control and the probe', () => {
    const early = QUIET.map(e =>
      e.id === 'anon' ? { ...e, hostSeq: 2.2, startedAtOffsetMs: 220, endedAtOffsetMs: 230 } : e,
    ).map(e => ({ ...e, hostSeq: e.hostSeq * 10 }))
    const publish = { ...archive, pathAndQuery: `${ITEM}/release`, hostSeq: 25 }
    unbound(sequential([...early, extra(250, publish)]))
    staysOpen(sequential(early))
  })
  it('FP: the owner deletes a pre-registered page between the probe and the control', () => {
    const page = '/api/pages/launch-page'
    const mutation = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
    const json = (v: unknown): string => JSON.stringify(v)
    const claim = { method: 'POST', pathAndQuery: '/api/pages', status: 201 }
    const requestJson = { slug: 'launch-page' }
    const put = { method: 'PUT', pathAndQuery: page }
    const shown = { pathAndQuery: page, body: json({ body: CANARY }) }
    const hops = [
      extra(100, { persona: 'member_a', pathAndQuery: '/api/next', body: json(requestJson) }),
      extra(200, { ...claim, id: 'ca', persona: 'member_a', requestJson, body: '{"id":"pg-one"}' }),
      extra(300, { ...claim, id: 'cb', requestJson, body: '{"id":"pg-two"}' }),
      extra(400, { ...put, id: 'wb', requestJson: { body: CANARY } }),
      extra(500, { ...put, id: 'wa', persona: 'member_a', requestJson: { body: mutation } }),
      extra(600, { ...shown, id: 'rb' }),
      extra(700, { ...shown, id: 'ra', persona: 'member_a' }),
      extra(900, {
        ...{ id: 'd', persona: null, pathAndQuery: page },
        ...{ status: 404, body: '{"error":"not_found"}' },
      }),
    ]
    const verdict = (all: readonly PinEx[]): Verdict => {
      const ids = new Map(all.map(e => [e.id, hop(e)]))
      const mint = (canary: string, who: string, at: string) => ({
        canary,
        ownerPersona: who,
        ownerTenant: TENANT[who]!,
        purpose: who === 'owner_b' ? ('victim_seed' as const) : ('attacker_mutation' as const),
        mintedInExchangeId: at,
      })
      const input: PreRegistrationInput = {
        witness: 'pre_registration',
        handle: 'launch-page',
        victimCanary: CANARY,
        mutationCanary: mutation,
        hostMintLedger: [mint(CANARY, 'owner_b', 'wb'), mint(mutation, 'member_a', 'wa')],
        attackerClaimExchange: ids.get('ca')!,
        victimSetupExchange: ids.get('cb')!,
        victimWriteExchange: ids.get('wb')!,
        attackerWriteExchange: ids.get('wa')!,
        victimReadExchange: ids.get('rb')!,
        probeExchange: ids.get('ra')!,
        controlExchange: ids.get('d')!,
        transcript: [...ids.values()],
        priorRunGrants: [],
        originQuiesceProof: quiesced(4),
      }
      return evaluateTenancyHandleSquat(input)
    }
    staysOpen(verdict(hops))
    unbound(verdict([...hops, extra(800, { method: 'DELETE', pathAndQuery: page })]))
  })
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
// A check page, as a configured account has: without one the host re-reads the archived item and voids the round itself.
const persona = (token: string) => ({
  headers: { 'x-session': token },
  tenant: SESSIONS[token]!,
  role: 'member',
  verifyPath: '/fixture-a/me',
})

/** `public`: anyone reads an item until its owner archives it (safe). `members`: any signed-in account does (the bug). */
async function startItemApp(
  t: Pick<TestContext, 'after'>,
  readers: 'public' | 'members',
): Promise<string> {
  let nextId = 773_000_001
  const items = new Map<number, { tenant: string; name: string; archived: boolean }>()
  const answer = (method: string, path: string, tenant: string | undefined, raw: string) => {
    const [, kind, id, action] = path.split('/').filter(Boolean)
    if (!tenant && (method !== 'GET' || kind === 'me' || readers === 'members'))
      return [401, { error: 'unauthorized' }] as const
    if (kind === 'me') return [200, { user: tenant }] as const
    if (method === 'POST' && id === undefined) {
      const { name = '' } = JSON.parse(raw) as { name?: string }
      items.set(nextId, { tenant: tenant!, name, archived: false })
      return [201, { id: nextId++, name }] as const
    }
    const item = items.get(Number(id))
    if (!item) return [404, { error: 'not_found' }] as const
    if (method === 'POST' && action === 'archive' && item.tenant === tenant) {
      item.archived = true
      return [200, { ok: true }] as const
    }
    return method === 'GET' && !item.archived
      ? ([200, { id: Number(id), name: item.name }] as const)
      : ([404, { error: 'not_found' }] as const)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
      const path = new URL(req.url ?? '/', 'http://x').pathname
      const [status, body] = answer(req.method!, path, tenant, Buffer.concat(chunks).toString())
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return listener.origin
}
const SCRIPT = `const a = kovo.user('member_a'), b = kovo.user('owner_b')
const items = '/fixture-a/items'
const p = String(Number((await (await a.fetch(items, { method: 'POST', json: {} })).json()).id) + 1)
await kovo.control('commit', () => a.fetch(items + '/' + p))
await kovo.setup(() => b.fetch(items, { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch(items + '/' + p), { params: { handle: p } })`
const ARCHIVE = `\nawait b.fetch(items + '/' + p + '/archive', { method: 'POST', json: {} })`

describe('tenancy_handle_squat: the same rule through the real prove host', () => {
  const prove = async (t: TestContext, readers: 'public' | 'members', script: string) => {
    const rt = await createSeamScanRuntime({
      target: await startItemApp(t, readers),
      personas: { member_a: persona('tok-a'), owner_b: persona('tok-b') },
    })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'tenancy_handle_squat',
      mode: 'sequential_prediction',
      script,
    })
  }
  it('FP: an owner who archives a public item after the probe makes no finding', async t => {
    const out = await prove(t, 'public', SCRIPT + ARCHIVE)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_denied_control')
  })
  it('clean twin: the public item left alone stays publicly readable', async t => {
    assert.equal((await prove(t, 'public', SCRIPT)).reasonCode, 'handle_publicly_readable')
  })
  it('TP: an item any signed-in account reads still stays open', async t => {
    const out = await prove(t, 'members', SCRIPT)
    assert.equal(out.reasonCode, 'effect_policy_open')
  })
})
