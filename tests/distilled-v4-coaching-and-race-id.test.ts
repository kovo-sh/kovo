/**
 * Distilled v4 Gate-2 non-kernel recall fixes (pure / loopback-free, < 5s):
 *   1. a `flash_suppliable` reject never defaults to `retry_unchanged`: only proof-window scheduling artifacts retry
 *      unchanged; a named missing control is a concrete `fix_script`, any other code a script evidence gap;
 *   2. serial-twin race arm identity abstracts each twin's own host-minted token wherever it sits inside a decoded
 *      string (URL / prefixed code / query / form / path segment) at a token boundary, while different operations,
 *      parameters, paths, foreign tokens and raw text still mismatch fail-closed;
 *   3. object-binding / attackerBaseline rejects carry a concrete binding repair.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { mergeRejectCodeTable } from '../src/server/verify/leads/reject-codes/registry.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  objectBindingRepairOf,
  victimObjectBindingNote,
} from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  dispatchNonAuthzCustody,
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { raceArmRequestIdentity } from '../src/server/verify/inline/race-twin-request-identity.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const nextMove = (reasonCode: string, status: number | undefined = 200) =>
  proveNextMoveOf({
    reasonCode,
    fix: [],
    visibility: null,
    probe: status === undefined ? undefined : { status },
  })

describe('flash_suppliable next move is concrete, never a blanket unchanged retry', () => {
  it('revocation_effect_unwitnessed names the effectBefore / effectAfter reads (fix_script)', () => {
    const m = nextMove('revocation_effect_unwitnessed', undefined)
    assert.equal(classifyKernelRejectCode('revocation_effect_unwitnessed'), 'flash_suppliable')
    assert.equal(m.category, 'fix_script', m.line)
    assert.match(m.line, /role:'effectBefore'/)
    assert.match(m.line, /role:'effectAfter'/)
    assert.match(m.line, /effectBefore -> revocationEvent -> effectAfter -> postRevokeReplay/)
    assert.doesNotMatch(m.line, /re-run the same script unchanged/)
  })

  it('missing_attacker_baseline_control names the attackerBaseline step; a denied probe still pivots', () => {
    const m = nextMove('missing_attacker_baseline_control')
    assert.equal(m.category, 'fix_script', m.line)
    assert.match(m.line, /role:'attackerBaseline'/)
    assert.match(m.line, /parent collection/)
    assert.equal(
      nextMove('missing_attacker_baseline_control', 403).category,
      'target_enforced_pivot',
    )
  })

  it('only proof-window scheduling artifacts retry unchanged', () => {
    for (const code of ['anon_window_tainted', 'origin_unquiesced', 'foreign_mutations_in_window'])
      assert.equal(nextMove(code).category, 'retry_unchanged', code)
    for (const code of [
      'missing_serial_twin',
      'twin_operation_mismatch',
      'race_fresh_state_unbound',
    ]) {
      const m = nextMove(code)
      assert.equal(m.category, 'evidence_gap', code)
      assert.match(m.line, /refused identically/)
    }
  })

  it('totality: at most the window-artifact codes of the flash_suppliable class retry unchanged', () => {
    const flash = Object.entries({
      ...mergeRejectCodeTable('kernel'),
      ...mergeRejectCodeTable('host'),
    }).flatMap(([code, cls]) => (cls === 'flash_suppliable' ? [code] : []))
    assert.ok(flash.length > 50)
    const retried = flash.filter(code => nextMove(code).category === 'retry_unchanged').sort()
    const windowArtifacts = [
      'anon_control_inconclusive',
      'anon_window_tainted',
      'burst_not_concurrent',
      'foreign_activity_in_window',
      'foreign_mutations_in_window',
      'intervening_mutation',
      'intervening_mutations_not_excluded',
      'origin_quiesce_uncertain_epoch',
      'origin_unquiesced',
      'stale_generation_evidence',
      'twin_windows_interleave',
    ]
    assert.deepEqual(retried, windowArtifacts)
  })
})

describe('object-binding / attackerBaseline repair', () => {
  it('victim_object_binding_missing names the victimSetup binding instead of the generic custody line', () => {
    const m = nextMove('victim_object_binding_missing')
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /role:'victimSetup' 2xx JSON response/)
    assert.match(m.line, /innermost object carrying the minted victimCanary must also carry its id/)
    assert.equal(objectBindingRepairOf('not_a_binding_code'), undefined)
  })

  it('an adopt shadowed by a victimCanary mint names both concrete repairs', () => {
    const probe: RecordedProveExchange = {
      exchangeId: 'r:p',
      seq: 1,
      origin: 'http://127.0.0.1:9',
      method: 'GET',
      path: '/api/items/1',
      pathAndQuery: '/api/items/1',
      query: {},
      rawRequestUrl: '/api/items/1',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      responseJson: {},
      actorPersona: 'bob',
      actorTenant: 't-b',
      actorRole: 'member',
      credentialFingerprint: 'fp-b',
      roleTag: 'probe',
      usedHandles: [],
    }
    const note = victimObjectBindingNote([probe], undefined, probe, 'kovo-canary-zz', 2)
    assert.match(note, /adoptShadowedByMint=true \(2 kovo\.adopt call\(s\) ignored/)
    assert.match(note, /fix: either drop kovo\.mint\("victimCanary"\)/)
    assert.match(note, /keep the mint and make the role:'victimSetup' 2xx response return/)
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
  t: TranscriptStore,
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
    op: 'http',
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
  const t = new TranscriptStore(undefined, { runId: 'run-v4-race-id' })
  const arm = record(t, 'POST', req(tok), 200, { ok: true }, 1, 1)
  return raceArmRequestIdentity(t, arm.exchangeId, freshToken)
}

const twinsMatch = (req: (tok: string) => Req): boolean =>
  JSON.stringify(identityOf(req, TOK_A)) === JSON.stringify(identityOf(req, TOK_B))

/** Burst of 3 accepted on twin A, serial twin of 3 (1 accepted) on twin B, each reading back its own wallet. */
function race(parallel: Req, serial: Req) {
  const t = new TranscriptStore(undefined, { runId: 'run-v4-race' })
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
    const t = new TranscriptStore(undefined, { runId: 'run-v4-boundary' })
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
