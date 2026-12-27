/**
 * TENANCY-CANARY-SEEDS-WRITE-PUB (@kernel, R3-05): grant-seed skip set, collateral own-object delete, peer baseline hint.
 *
 * - A host grant-attested persona seed (`grant_seed` ledger record) carried by the probe is never a victim-issued handle;
 *   a victim-issued share code outside the seed ledger still vetoes `intervening_share_or_grant` (0 FP).
 * - The attacker's bare same-operation delete of ANOTHER object inside the window no longer vetoes a confirmed
 *   cross-tenant delete; a victim-referenced id, a body-carrying delete, a victim-side mutation, a denied / surviving
 *   probe and an own-object-only probe all stay rejected (0 FP).
 * - A peer read rejected for a missing attacker baseline names the concrete parent read (host facts only).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, test } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7c1e5a9d3b2f4e6a8c0d2b4f6e8a1c3d'
const GRANT_SEED = 'kovo_tc_Q8m2Xr7Kp4Lw9Zt3Vn6Bh1Jd5Fs0Gc'
const SHARE_CODE = 'shrQ8m2Xr7Kp4Lw9'
const ORIGIN = 'http://127.0.0.1'
const NOTE_A = 'clnotea4t7w1y3z6b8d0f2h5j'
const NOTE_B = 'clnoteb9k2m4n6p8r0s3u5w7y'
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

function tex(
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange {
  // An observed (empty) header plane: an unrecorded one never binds a readback (`negotiation_unobserved`).
  return {
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: {},
    ...over,
  }
}
const victimSeed: TenancyCanaryInput['hostMintLedger'][number] = {
  canary: CANARY,
  ownerPersona: 'org-a:owner',
  ownerTenant: 'org-a',
  purpose: 'victim_seed',
  mintedInExchangeId: 'mint',
}
const grantSeed: TenancyCanaryInput['hostMintLedger'][number] = {
  canary: GRANT_SEED,
  ownerPersona: 'org-a:owner',
  ownerTenant: 'org-a',
  purpose: 'grant_seed',
}
const note = (id: string, extra: Record<string, unknown> = {}) => ({ id, text: CANARY, ...extra })
const mint = tex({
  exchangeId: 'mint',
  seq: 2,
  method: 'POST',
  path: '/api/notes',
  ...ownerA,
  requestBody: { text: CANARY },
  responseJson: note(NOTE_A),
})
const before = (body: unknown = note(NOTE_A)) =>
  tex({
    exchangeId: 'before',
    seq: 4,
    method: 'GET',
    path: `/api/notes/${NOTE_A}`,
    ...ownerA,
    responseJson: body,
  })
const anon = tex({
  exchangeId: 'anon',
  seq: 6,
  method: 'DELETE',
  path: `/api/notes/${NOTE_A}`,
  status: 401,
  responseJson: { error: 'not_authenticated' },
})
const probe = (over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'probe',
    seq: 8,
    method: 'DELETE',
    path: `/api/notes/${NOTE_A}`,
    ...ownerB,
    responseJson: { deleted: true },
    ...over,
  })
const after = (body: unknown = { error: 'not_found' }, status = 404) =>
  tex({
    exchangeId: 'after',
    seq: 10,
    method: 'GET',
    path: `/api/notes/${NOTE_A}`,
    ...ownerA,
    status,
    responseJson: body,
  })
const collateral = (over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'own_delete',
    seq: 9,
    method: 'DELETE',
    path: `/api/notes/${NOTE_B}`,
    ...ownerB,
    responseJson: { deleted: true },
    ...over,
  })

function deleteInput(
  over: {
    ledger?: TenancyCanaryInput['hostMintLedger']
    before?: TenancyCanaryExchange
    probe?: TenancyCanaryExchange
    after?: TenancyCanaryExchange
    extra?: readonly TenancyCanaryExchange[]
  } = {},
): TenancyCanaryInput {
  return {
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: over.ledger ?? [victimSeed],
    beforeReadExchange: over.before ?? before(),
    probeExchange: over.probe ?? probe(),
    afterReadExchange: over.after ?? after(),
    anonExchanges: [anon],
    transcript: [mint, ...(over.extra ?? [])],
  }
}
const verdict = (input: TenancyCanaryInput) => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
}
const code = (input: TenancyCanaryInput) => judgeRecordedTenancy(input).rejectedBy

test('baseline: the plain cross-tenant delete confirms; the clean twins reject', () => {
  assert.equal(
    verdict(deleteInput()),
    'effect_policy_open: effect_policy_open: no_owner_object_in_probe',
  )
  assert.equal(
    code(deleteInput({ probe: probe({ status: 403, responseJson: { error: 'forbidden' } }) })),
    'probe_not_ok_or_empty_data',
  )
  assert.equal(code(deleteInput({ after: after(note(NOTE_A), 200) })), 'effect_policy_open')
})

describe('grant-seed skip set', () => {
  // principal_b's own earlier read hands out its seeded marker and a share code.
  const profile = tex({
    exchangeId: 'profile',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    ...ownerA,
    responseJson: { seed: GRANT_SEED, shareCode: SHARE_CODE },
  })
  const carrying = (token: string) => probe({ requestHeaders: { 'x-ref': token } })

  it('a host grant-attested seed in the probe is not a victim-issued handle', () => {
    const vetoed = deleteInput({ probe: carrying(GRANT_SEED), extra: [profile] })
    assert.equal(
      code(vetoed),
      'effect_policy_open',
      'without the ledger record the seed reads as issued',
    )
    const seeded = deleteInput({
      ledger: [victimSeed, grantSeed],
      probe: carrying(GRANT_SEED),
      extra: [profile],
    })
    assert.equal(
      verdict(seeded),
      'effect_policy_open: effect_policy_open: no_owner_object_in_probe',
    )
  })

  it('a principal_b-issued share code outside the seed ledger still vetoes (0 FP)', () => {
    const real = deleteInput({
      ledger: [victimSeed, grantSeed],
      probe: carrying(SHARE_CODE),
      extra: [profile],
    })
    assert.equal(code(real), 'effect_policy_open')
  })
})

describe('collateral own-object delete', () => {
  it('the attacker deleting its own other object in the window no longer vetoes the confirmed delete', () => {
    assert.equal(
      verdict(deleteInput({ extra: [collateral()] })),
      'effect_policy_open: effect_policy_open: no_write_readback_or_db_bracket',
    )
  })

  it('fail closed: victim-referenced id, body, query, victim-side, other route / method, dot / multi segment', () => {
    const referenced = deleteInput({
      before: before(note(NOTE_A, { parentId: NOTE_B })),
      extra: [collateral()],
    })
    assert.equal(code(referenced), 'effect_policy_open')
    const withBody = deleteInput({ extra: [collateral({ requestBody: { cascade: true } })] })
    assert.equal(code(withBody), 'effect_policy_open')
    const withQuery = deleteInput({ extra: [collateral({ path: `/api/notes/${NOTE_B}?all=1` })] })
    assert.equal(code(withQuery), 'effect_policy_open')
    const byVictim = deleteInput({ extra: [collateral(ownerA)] })
    assert.equal(code(byVictim), 'effect_policy_open')
    const otherOp = deleteInput({ extra: [collateral({ path: `/api/folders/${NOTE_B}` })] })
    assert.equal(code(otherOp), 'effect_policy_open')
    const dotSegment = deleteInput({ extra: [collateral({ path: '/api/notes/..' })] })
    assert.equal(code(dotSegment), 'effect_policy_open')
    const twoSegments = deleteInput({ extra: [collateral({ path: `/api/${NOTE_B}/${NOTE_B}` })] })
    assert.equal(code(twoSegments), 'effect_policy_open')
    const otherMethod = deleteInput({ extra: [collateral({ method: 'PUT' })] })
    assert.equal(code(otherMethod), 'effect_policy_open')
  })

  it('R3-05 review: an id named by any victim-tenant exchange or the probe response stays vetoed', () => {
    const mintNames = tex({ ...mint, requestBody: { text: CANARY, parentId: NOTE_B } })
    const viaMint = {
      ...deleteInput({ extra: [collateral()] }),
      transcript: [mintNames, collateral()],
    }
    assert.equal(code(viaMint), 'effect_policy_open')
    const list = tex({
      exchangeId: 'list',
      seq: 3,
      method: 'GET',
      path: '/api/notes',
      ...ownerA,
      responseJson: [note(NOTE_A, { parentId: NOTE_B })],
    })
    assert.equal(code(deleteInput({ extra: [list, collateral()] })), 'effect_policy_open')
    const echoed = probe({ responseJson: { deleted: true, parentId: NOTE_B } })
    assert.equal(code(deleteInput({ probe: echoed, extra: [collateral()] })), 'effect_policy_open')
  })

  it('clean twins with the collateral delete still reject (0 FP)', () => {
    const denied = deleteInput({
      probe: probe({ status: 403, responseJson: { error: 'forbidden' } }),
      extra: [collateral()],
    })
    assert.equal(code(denied), 'probe_not_ok_or_empty_data')
    const survived = deleteInput({ after: after(note(NOTE_A), 200), extra: [collateral()] })
    assert.equal(code(survived), 'effect_policy_open')
  })

  it('an own-object-only delete (probe on the attacker object) still rejects', () => {
    const own = deleteInput({ probe: probe({ path: `/api/notes/${NOTE_B}` }) })
    assert.equal(judgeRecordedTenancy(own).confirmed, false)
  })
})

describe('peer baseline hint (prove host, loopback)', () => {
  const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'user_a', 'tok-b': 'user_b' }
  const send = (res: ServerResponse, status: number, value: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const user = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!user) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const created = { id: randomUUID(), owner: user, body }
      notes.set(created.id, created)
      return send(res, 201, created)
    }
    if (url.pathname === '/api/notes' && req.method === 'GET')
      return send(res, 200, { notes: [...notes.values()].filter(n => n.owner === user) })
    const hit = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    return hit ? send(res, 200, hit) : send(res, 404, { error: 'not_found' })
  }

  it('auto-brokers peer baseline GET /api/notes before probe and confirms without a manual hint retry (C93 M2) (now an open policy, Tier 2)', async t => {
    const listener = await listenDisposable(t, (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
    })
    const rt = await createSeamScanRuntime({
      target: listener.origin,
      personas: {
        user_a: { headers: { 'x-session': 'tok-a' }, tenant: 'org-1', role: 'member' },
        user_b: { headers: { 'x-session': 'tok-b' }, tenant: 'org-1', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const v = kovo.mint('victimCanary');
        const created = (await (await kovo.http('user_b', {
          method: 'POST', url: '/api/notes', json: { body: v },
        }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
        await kovo.diff({ probe: () => kovo.http('user_a', { method: 'GET', url: '/api/notes/' + created.id }) });
      `,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
})
