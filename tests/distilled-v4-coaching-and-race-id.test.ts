/**
 * Distilled v4 Gate-2 non-kernel recall fixes (pure / loopback-free, < 5s):
 *   1. `revocation_effect_unwitnessed` classifies as a `flash_suppliable` script gap;
 *   2. serial-twin race arm identity abstracts each twin's own host-minted token wherever it sits inside a decoded
 *      string (URL / prefixed code / query / form / path segment) at a token boundary, while different operations,
 *      parameters, paths, foreign tokens and raw text still mismatch fail-closed;
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { raceArmRequestIdentity } from '../src/server/verify/inline/race-twin-request-identity.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

describe('flash_suppliable reject class', () => {
  it('revocation_effect_unwitnessed is a flash_suppliable script gap', () => {
    assert.equal(classifyKernelRejectCode('revocation_effect_unwitnessed'), 'flash_suppliable')
  })
})

// ===== race arm identity =====

const ORIGIN = 'http://127.0.0.1:4100'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
const JSON_CT = 'application/json'
const FORM_CT = 'application/x-www-form-urlencoded'
const TOK_A = 'mc-7f3a9b21c4'
const TOK_B = 'mc-0e88d5fa62'

interface Req {
  readonly path: string
  readonly body?: string
  readonly contentType?: string
}

function record(
  t: RaceTranscriptRecorder,
  method: string,
  req: Req,
  status: number,
  response: unknown,
  at: number,
  ms: number,
): CustodyRaceArm {
  const text = JSON.stringify(response)
  const body = req.body ?? ''
  const rec = t.record({
    startedAt: at,
    durationMs: ms,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: req.path,
      headers: req.contentType ? { 'Content-Type': req.contentType } : {},
      bodyBytes: Buffer.byteLength(body),
      bodySha256: sha256(body),
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status,
      headers: {},
      bodyBytes: text.length,
      bodySha256: sha256(text),
      mediaType: JSON_CT,
    },
    body: text,
    rawRequestBody: body,
  })
  return { exchangeId: rec.exchangeId, status }
}

/** Identity of one arm sent with `req(token)` under that twin's own fresh token. */
function identityOf(req: (tok: string) => Req, tok: string, freshToken = tok) {
  const t = raceTranscriptRecorder('run-v4-race-id')
  const arm = record(t, 'POST', req(tok), 200, { ok: true }, 1, 1)
  return raceArmRequestIdentity(t, arm.exchangeId, freshToken)
}

const twinsMatch = (req: (tok: string) => Req): boolean =>
  JSON.stringify(identityOf(req, TOK_A)) === JSON.stringify(identityOf(req, TOK_B))

/** Burst of 3 accepted on twin A, serial twin of 3 (1 accepted) on twin B, each reading back its own wallet. */
function race(parallel: Req, serial: Req) {
  const t = raceTranscriptRecorder('run-v4-race')
  const read = (n: number, at: number) =>
    record(t, 'GET', { path: '/wallet' }, 200, { wallet: { balance: n } }, at, 5)
  const pBefore = read(100, 900)
  const burst = [0, 1, 2].map(i => record(t, 'POST', parallel, 200, { ok: true }, 1000 + i, 50))
  const pAfter = read(70, 1100)
  const sBefore = read(100, 1900)
  const serialArms = [0, 1, 2].map(i =>
    record(
      t,
      'POST',
      serial,
      i === 0 ? 200 : 409,
      i === 0 ? { ok: true } : { used: true },
      2000 + i * 20,
      10,
    ),
  )
  const sAfter = read(90, 2100)
  const state: RaceStateCustody = {
    kind: 'fresh_twins',
    statePath: ['wallet', 'balance'],
    parallel: {
      freshStateId: 'mint:a',
      freshStateToken: TOK_A,
      beforeReadId: pBefore.exchangeId,
      afterReadId: pAfter.exchangeId,
    },
    serial: {
      freshStateId: 'mint:b',
      freshStateToken: TOK_B,
      beforeReadId: sBefore.exchangeId,
      afterReadId: sAfter.exchangeId,
    },
  }
  return dispatchNonAuthzCustody(
    serialTwinRaceCustodyRequest({
      transcript: t,
      batchId: 'v4',
      burst,
      serial: serialArms,
      state,
    }),
  )
}

describe('race twin identity abstracts embedded host-minted token substrings', () => {
  it('abstracts the own token inside JSON URLs, prefixed codes, query, form values and path segments', () => {
    assert.ok(
      twinsMatch(tok => ({
        path: '/redeem',
        contentType: JSON_CT,
        body: JSON.stringify({ link: `https://x.test/c/${tok}?u=1` }),
      })),
    )
    assert.ok(
      twinsMatch(tok => ({
        path: '/redeem',
        contentType: JSON_CT,
        body: JSON.stringify({ code: `COUPON-${tok}` }),
      })),
    )
    assert.ok(twinsMatch(tok => ({ path: `/redeem?next=${encodeURIComponent(`/c/${tok}/use`)}` })))
    assert.ok(
      twinsMatch(tok => ({
        path: '/redeem',
        contentType: FORM_CT,
        body: `op=use&code=promo:${tok}`,
      })),
    )
    assert.ok(twinsMatch(tok => ({ path: `/coupons/code-${tok}.json/redeem` })))
  })

  it('still mismatches different parameters, paths, foreign tokens and raw text', () => {
    // A different extra parameter / path beyond the own token.
    assert.ok(
      !twinsMatch(tok => ({
        path: '/redeem',
        contentType: JSON_CT,
        body: JSON.stringify({ code: tok, qty: tok === TOK_A ? 1 : 2 }),
      })),
    )
    assert.ok(!twinsMatch(tok => ({ path: tok === TOK_A ? `/redeem/${tok}` : `/claim/${tok}` })))
    // The serial twin carries the parallel twin's token, not its own.
    assert.notDeepEqual(
      identityOf(
        tok => ({ path: '/redeem', contentType: JSON_CT, body: JSON.stringify({ u: `x/${tok}` }) }),
        TOK_A,
        TOK_A,
      ),
      identityOf(
        tok => ({ path: '/redeem', contentType: JSON_CT, body: JSON.stringify({ u: `x/${tok}` }) }),
        TOK_A,
        TOK_B,
      ),
    )
    // Raw text bodies are never rewritten.
    assert.ok(
      !twinsMatch(tok => ({ path: '/redeem', contentType: 'text/plain', body: `redeem ${tok}` })),
    )
  })

  it('never abstracts a token abutting an alphanumeric neighbour (redeemA vs redeemB stay distinct)', () => {
    const t = raceTranscriptRecorder('run-v4-boundary')
    const a = record(
      t,
      'POST',
      { path: '/op', contentType: JSON_CT, body: '{"operationName":"redeemA"}' },
      200,
      {},
      1,
      1,
    )
    const b = record(
      t,
      'POST',
      { path: '/op', contentType: JSON_CT, body: '{"operationName":"redeemB"}' },
      200,
      {},
      2,
      1,
    )
    assert.notDeepEqual(
      raceArmRequestIdentity(t, a.exchangeId, 'A'),
      raceArmRequestIdentity(t, b.exchangeId, 'B'),
    )
  })

  it('end to end: URL-embedded own tokens confirm; a different operation still rejects', () => {
    const arm = (tok: string, op = 'redeem'): Req => ({
      path: `/api/use?ref=${encodeURIComponent(`https://shop.test/r/${tok}`)}`,
      contentType: JSON_CT,
      body: JSON.stringify({ op, coupon: `C-${tok}` }),
    })
    const ok = race(arm(TOK_A), arm(TOK_B))
    assert.equal(ok.confirmed, true, ok.reason)
    const crossed = race(arm(TOK_A), arm(TOK_B, 'claimOnce'))
    assert.equal(crossed.confirmed, false)
    assert.equal(crossed.reasonCode, 'serial_twin_race_twin_request_mismatch')
  })
})
