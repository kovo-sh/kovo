/**
 * @kernel BH48-RECEIPT-PROVENANCE-BINDING: the proof-receipt anon-control guard and the inline-key webhook rule bind
 * their controls to the claim's principal, operation, object and request plane.
 *
 * - Anon-control guard: an authenticated denied control skips the foreign-disclosure requirement only as a PEER denial,
 *   meaning another principal denied the probe's own operation on its exact object. The probe principal's own 404 on a bogus
 *   child id, or its own 403 on another verb, is no peer denial.
 * - Webhook rule: the tampered control and the accepted delivery must be request-plane equal (query + non-transport
 *   headers, the bidirectional BH39 primitive), so a parameter or header sent by only one arm never explains the 4xx.
 *
 * Clean twins still confirm: a peer principal's denial on the same object, a foreign-tenant key disclosure, and a
 * same-request-plane webhook pair. The anonymous-only own read stays rejected.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const HOOK_EVENT = { id: 'evt_bh48_7f3a91c2', type: 'invoice.paid' }
type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const ANON = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as Actor
const MEMBER_A = persona('member_a', 'tenant-one')
const MEMBER_B = persona('member_b', 'tenant-one')

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json: unknown,
  extra: Partial<ImpactStep> = {},
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0],
    pathAndQuery: path,
    status,
    json,
    body: JSON.stringify(json),
    actor,
    requestHeaders: actor.handle ? { authorization: `Bearer parity-bh48-${actor.handle}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
    ...extra,
  } as ImpactStep
}

function verdict(
  steps: readonly ImpactStep[],
  vulnClass: string,
): { confirmed: boolean; reason: string } {
  const recorded: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const entries =
    vulnClass === 'webhook_forgery' ? withDeliveryReadback(recorded, HOOK_EVENT) : recorded
  const probe = steps.find(s => s.arm === 'probe')!
  const receipt = {
    vulnClass,
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'BH48 receipt provenance binding pin.',
  } as unknown as ProofReceipt
  const res = verifyReceipt(
    receipt,
    vulnClass === 'webhook_forgery' ? withHostMintedWebhookKeys(entries) : { entries },
  )
  return { confirmed: res.confirmed, reason: res.reason ?? '' }
}

describe('BH48 anon-control guard: a denied control must be a principal-bound peer denial', () => {
  const KEYS = '/api/keys'
  const ownKeys = { keys: [{ id: 'key_a1', name: 'ci', secret: 'sk_live_0123456789abcdef' }] }
  const anon401 = step('ctl_anon', 'control', ANON, 'GET', KEYS, 401, { error: 'unauthenticated' })
  const ownRead = step('prb_own', 'probe', MEMBER_A, 'GET', KEYS, 200, ownKeys)

  it('clean twin: an anonymous-only control on the own key read rejects', () => {
    const v = verdict([anon401, ownRead], 'disclosure')
    assert.equal(v.confirmed, false, v.reason)
  })

  it("rejects when the denied sibling control is the probe principal's own 404 on a bogus child id", () => {
    const own404 = step('ctl_own404', 'control', MEMBER_A, 'GET', `${KEYS}/key_bogus_0000`, 404, {
      error: 'not found',
    })
    const v = verdict([anon401, own404, ownRead], 'disclosure')
    assert.equal(
      v.confirmed,
      false,
      `own-principal 404 skipped the anon-control guard: ${v.reason}`,
    )
  })

  it("rejects when the denied control is the probe principal's own 403 on another verb", () => {
    const own403 = step('ctl_own403', 'control', MEMBER_A, 'DELETE', KEYS, 403, {
      error: 'forbidden',
    })
    const v = verdict([anon401, own403, ownRead], 'disclosure')
    assert.equal(
      v.confirmed,
      false,
      `own-principal 403 skipped the anon-control guard: ${v.reason}`,
    )
  })

  it("rejects a peer principal's denial on a sibling object or another verb", () => {
    const sibling = step('ctl_peer_sib', 'control', MEMBER_B, 'GET', `${KEYS}/key_b7`, 403, {
      error: 'forbidden',
    })
    const verb = step('ctl_peer_verb', 'control', MEMBER_B, 'POST', KEYS, 403, {
      error: 'forbidden',
    })
    for (const ctl of [sibling, verb]) {
      const v = verdict([anon401, ctl, ownRead], 'disclosure')
      assert.equal(v.confirmed, false, `${ctl.id}: ${v.reason}`)
    }
  })

  it("rejects a control that shares the probe's credential under another handle", () => {
    const sameCred = step(
      'ctl_same_cred',
      'control',
      persona('member_a_alias', 'tenant-one'),
      'GET',
      KEYS,
      403,
      {
        error: 'forbidden',
      },
    )
    sameCred.requestHeaders = { authorization: 'Bearer parity-bh48-member_a' }
    const v = verdict([anon401, sameCred, ownRead], 'disclosure')
    assert.equal(v.confirmed, false, v.reason)
  })

  it('R3-05 review: a credential no host persona vouches for, or a 401, is never a peer principal', () => {
    const unissued = (id: string, status: number, headers: Record<string, string>): ImpactStep => {
      const s = step(id, 'control', ANON, 'GET', KEYS, status, { error: 'denied' })
      s.requestHeaders = headers
      return s
    }
    const anonLabel = step(
      'ctl_anon_label',
      'control',
      persona('anonymous', 'tenant-one'),
      'GET',
      KEYS,
      403,
      {
        error: 'forbidden',
      },
    )
    const peer401 = step('ctl_peer401', 'control', MEMBER_B, 'GET', KEYS, 401, {
      error: 'session expired',
    })
    const controls = [
      unissued('ctl_key401', 401, { 'x-api-key': 'parity-bh48-unissued-key' }),
      unissued('ctl_key403', 403, { 'x-api-key': 'parity-bh48-unissued-key' }),
      unissued('ctl_bearer401', 401, { authorization: 'Bearer parity-bh48-unissued-token' }),
      anonLabel,
      peer401,
    ]
    for (const ctl of controls) {
      const v = verdict([anon401, ctl, ownRead], 'disclosure')
      assert.equal(v.confirmed, false, `${ctl.id}: ${v.reason}`)
    }
  })

  it("R3-05 review: a control sharing any of the probe's credential values (a superset) is no peer", () => {
    const bearer = 'Bearer parity-bh48-member_a'
    const supersets: Array<Record<string, string>> = [
      { authorization: bearer, 'x-api-key': 'parity-bh48-extra-key' },
      { authorization: 'Bearer parity-bh48-member_b', cookie: 'sid=parity-bh48-a-session' },
    ]
    const probe = step('prb_cookie', 'probe', MEMBER_A, 'GET', KEYS, 200, ownKeys, {
      requestHeaders: { authorization: bearer, cookie: 'theme=dark; sid=parity-bh48-a-session' },
    })
    for (const headers of supersets) {
      const ctl = step('ctl_superset', 'control', MEMBER_B, 'GET', KEYS, 403, {
        error: 'forbidden',
      })
      ctl.requestHeaders = headers
      const v = verdict([anon401, ctl, probe], 'disclosure')
      assert.equal(v.confirmed, false, `${JSON.stringify(headers)}: ${v.reason}`)
    }
  })

  it("R3-05 review: a peer's denial recorded after the probe's own DELETE is the delete's effect", () => {
    const NOTE = '/api/notes/note_a1'
    const own = { id: 'note_a1', owner: 'member_a', tenant: 'tenant-one', text: 'own note' }
    const read = step('ctl_a_read', 'control', MEMBER_A, 'GET', NOTE, 200, own)
    const del = step('prb_del', 'probe', MEMBER_A, 'DELETE', NOTE, 200, { deleted: true })
    const peer = step('ctl_b_del', 'control', MEMBER_B, 'DELETE', NOTE, 404, { error: 'not found' })
    const after = step('ctl_a_after', 'control', MEMBER_A, 'GET', NOTE, 404, { error: 'not found' })
    const v = verdict([read, del, peer, after], 'bola')
    assert.equal(v.confirmed, false, `post-delete peer 404 bound as a peer denial: ${v.reason}`)
  })

  it("clean twin: a peer principal denied the probe's own operation on its exact object still confirms", () => {
    const peer403 = step('ctl_peer', 'control', MEMBER_B, 'GET', KEYS, 403, { error: 'forbidden' })
    const v = verdict([anon401, peer403, ownRead], 'disclosure')
    assert.equal(v.confirmed, true, v.reason)
  })

  const foreignKeys = {
    keys: [{ id: 'key_t2', tenant_id: 'tenant-two', secret: 'sk_live_fedcba9876543210' }],
  }

  it('QA 4c9322568 n13: a tenant-keyed string never observed on the wire is no foreign disclosure', () => {
    // `tenant-two` appears only as a body value under a `tenant_id` key; no recorded principal belongs to it, so
    // it may be a peer slug, a display label, or an own-tenant alias. Key names alone never prove foreignness.
    const foreign = step('prb_foreign', 'probe', MEMBER_A, 'GET', KEYS, 200, foreignKeys)
    const v = verdict([anon401, foreign], 'disclosure')
    assert.equal(v.confirmed, false, `key-name-only tenant value confirmed: ${v.reason}`)
  })

  it('clean twin: a disclosed tenant value bound to a recorded foreign principal still confirms', () => {
    const tenantTwo = persona('member_c', 'tenant-two')
    const anchor = step('ctl_t2_me', 'control', tenantTwo, 'GET', '/api/me', 200, {
      handle: 'member_c',
    })
    const foreign = step('prb_foreign', 'probe', MEMBER_A, 'GET', KEYS, 200, foreignKeys)
    const v = verdict([anon401, anchor, foreign], 'disclosure')
    assert.equal(v.confirmed, true, v.reason)
  })

  it('R3-05 review: a secondary probe mentioning a foreign tenant or carrying its own peer denial never vouches for the primary own-key probe', () => {
    const tenantTwo = persona('member_c', 'tenant-two')
    const anchor = step('ctl_t2_me', 'control', tenantTwo, 'GET', '/api/me', 200, {
      handle: 'member_c',
    })
    const secondaryForeign = step('prb_partners', 'probe', MEMBER_A, 'GET', '/api/partners', 200, {
      partners: [{ slug: 'tenant-two', name: 'Partner Two' }],
    })
    const foreignPiggyback = verdict([anon401, anchor, ownRead, secondaryForeign], 'disclosure')
    assert.equal(
      foreignPiggyback.confirmed,
      false,
      `secondary probe foreign mention vouched for own-key primary probe: ${foreignPiggyback.reason}`,
    )

    const peerOther = step('ctl_peer_other', 'control', MEMBER_B, 'GET', '/api/other', 403, {
      error: 'forbidden',
    })
    const probeOther = step('prb_other', 'probe', MEMBER_A, 'GET', '/api/other', 200, { ok: true })
    const peerPiggyback = verdict([anon401, peerOther, ownRead, probeOther], 'disclosure')
    assert.equal(
      peerPiggyback.confirmed,
      false,
      `secondary probe peer denial vouched for own-key primary probe: ${peerPiggyback.reason}`,
    )
  })

  it('R3-05 review: a peer denial overlapping a mutating probe in entry wall-clock time never binds; strictly preceding twin confirms', () => {
    const NOTE = '/api/notes/note_a1'
    const runWithPeerEnd = (peerEndedAt: number) => {
      const before = step('ctl_before', 'control', MEMBER_A, 'GET', NOTE, 200, {
        id: 'note_a1',
        role: 'member',
      })
      const peer403 = step(
        'ctl_peer',
        'control',
        MEMBER_B,
        'PATCH',
        NOTE,
        403,
        { error: 'forbidden' },
        { requestJson: { role: 'admin' } },
      )
      const patch = step(
        'prb_patch',
        'probe',
        MEMBER_A,
        'PATCH',
        NOTE,
        200,
        { id: 'note_a1', role: 'admin' },
        { requestJson: { role: 'admin' } },
      )
      const after = step('ctl_after', 'control', MEMBER_A, 'GET', NOTE, 200, {
        id: 'note_a1',
        role: 'admin',
      })
      const entries: ReceiptTranscriptEntry[] = [
        {
          exchangeId: 'ctl_before',
          seq: 1,
          origin: ORIGIN,
          startedAt: 100,
          endedAt: 150,
          step: before,
        },
        {
          exchangeId: 'ctl_peer',
          seq: 2,
          origin: ORIGIN,
          startedAt: 200,
          endedAt: peerEndedAt,
          step: peer403,
        },
        {
          exchangeId: 'prb_patch',
          seq: 3,
          origin: ORIGIN,
          startedAt: 300,
          endedAt: 400,
          step: patch,
        },
        {
          exchangeId: 'ctl_after',
          seq: 4,
          origin: ORIGIN,
          startedAt: 500,
          endedAt: 550,
          step: after,
        },
      ]
      const receipt = {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: NOTE },
        exchangeIds: entries.map(e => e.exchangeId),
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'R3-05 wall-clock overlap pin.',
      } as unknown as ProofReceipt
      return verifyReceipt(receipt, { entries })
    }
    const overlapping = runWithPeerEnd(350)
    assert.equal(
      overlapping.confirmed,
      false,
      `overlapping entry-timed peer denial bound: ${overlapping.reason}`,
    )
    const preceding = runWithPeerEnd(250)
    assert.equal(preceding.confirmed, true, preceding.reason)
  })
})

describe('BH48 webhook rule: the tampered control is request-plane equal to the accepted delivery', () => {
  const HOOK = '/hooks/inbound'
  const KEY = 'attacker-supplied-key-01'
  const signed = createHmac('sha256', KEY).update(JSON.stringify(HOOK_EVENT)).digest('hex')
  const delivery = (signature: string) => ({ event: HOOK_EVENT, signing_key: KEY, signature })
  const hook = (
    id: string,
    arm: ImpactStep['arm'],
    path: string,
    status: number,
    signature: string,
    headers: Record<string, string> = {},
  ): ImpactStep =>
    step(
      id,
      arm,
      ANON,
      'POST',
      path,
      status,
      status < 300 ? { received: true } : { error: 'bad signature' },
      {
        requestJson: delivery(signature),
        requestHeaders: { 'content-type': 'application/json', ...headers },
      },
    )
  const accepted = hook('prb_hook', 'probe', HOOK, 200, signed)
  const tampered = '0'.repeat(64)

  it('clean twin: a same-request-plane tampered control confirms', () => {
    const v = verdict(
      [hook('ctl_hook', 'control', HOOK, 400, tampered), accepted],
      'webhook_forgery',
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects a control whose extra query parameter explains the 4xx', () => {
    const ctl = hook('ctl_hook_q', 'control', `${HOOK}?strict=1`, 400, tampered)
    const v = verdict([ctl, accepted], 'webhook_forgery')
    assert.equal(v.confirmed, false, `control-only query parameter confirmed: ${v.reason}`)
  })

  it('rejects a control whose extra request header explains the 4xx', () => {
    const ctl = hook('ctl_hook_h', 'control', HOOK, 400, tampered, { 'x-hook-profile': 'strict' })
    const v = verdict([ctl, accepted], 'webhook_forgery')
    assert.equal(v.confirmed, false, `control-only header confirmed: ${v.reason}`)
  })
})
