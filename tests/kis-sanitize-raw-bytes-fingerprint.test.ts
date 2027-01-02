/**
 * c60-9eb05ce9a4 KIS sanitization (< 5s, read-only): recorded digest stand-ins survive sanitization verbatim on every
 * plane (text body, JSON credential leaf, credential header), so a raw-bytes-beside-hashed-part capsule replays the
 * same verdict live and sanitized, while every raw secret beside a stand-in is still redacted / fingerprinted.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { observedCustodyText } from '../src/server/core/http/body-observation.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  digestStandInSegments,
  sealKeepingStandIns,
} from '../src/server/verify/replay/kis-digest-stand-ins.ts'
import {
  captureTenancyCanarySnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { redactKeepingCanaries } from '../src/server/verify/replay/kis-wire-fidelity.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'r305-c60-9eb0-raw-bytes-beside-hashed-token-anchor-fp'
const HEX = 'ef'.repeat(32)
const CANONICAL = `[binary sha256:${HEX} bytes:24]`
const LEGACY_BODY = `[binary body sha256:${'ab'.repeat(32)} bytes:7]`
const BARE = `sha256:${'cd'.repeat(32)} bytes:13`
const SECRET = ['sk', 'live', '9f3e1d7c5b3a19f3e1d7c5b3a1'].join('_')

const verdictOf = (json: string) => {
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed)
  const r = evaluateSnapshot(parsed)
  assert.ok(r)
  return { confirmed: r.confirmed, reasonCode: r.confirmed ? null : r.reasonCode }
}

describe('KIS sanitization keeps recorded digest stand-ins (c60 raw bytes beside a hashed part)', () => {
  it('the raw-bytes-beside-hashed-token capsule replays its live verdict and reason after sanitization', () => {
    const c = loadInlineTenancyCorpus().find(x => x.id === PIN)
    assert.ok(c, `missing pinned capsule ${PIN}`)
    const input = corpusTenancyInput(c)
    const v = judgeRecordedTenancy(input)
    const live = { confirmed: v.confirmed, reasonCode: v.confirmed ? null : (v.rejectedBy ?? null) }
    assert.equal(live.confirmed, false)
    const captured = captureTenancyCanarySnapshot(input, v, {})
    const sanitized = sanitizeKernelInputSnapshot(captured)
    assert.deepEqual(verdictOf(JSON.stringify(sanitized)), live)
    const body = JSON.stringify(sanitized)
    assert.ok(body.includes(HEX), 'the hashed api_token stand-in stays verbatim')
    assert.deepEqual(sanitizeKernelInputSnapshot(sanitized), sanitized, 'idempotent')
  })

  it('segments every stand-in spelling exactly, around NUL bytes and transfer-encoding heads', () => {
    const text = `a\0-${CANONICAL}${LEGACY_BODY}"x":"${BARE}"\nContent-Transfer-Encoding: b\0`
    const segs = digestStandInSegments(text)
    assert.equal(segs.map(s => s.text).join(''), text)
    assert.deepEqual(
      segs.filter(s => s.standIn).map(s => s.text),
      [`${CANONICAL}${LEGACY_BODY}`, BARE],
    )
    assert.deepEqual(digestStandInSegments('plain'), [{ standIn: false, text: 'plain' }])
  })

  it('body plane: a stand-in in a secret-keyed slot survives redaction, the raw secret beside it does not', () => {
    const body = `{"api_token":"${CANONICAL}","password":"${SECRET}","attachment":"PK\u0003\u0004\0"}`
    const out = redactKeepingCanaries(body, [])
    assert.ok(out.includes(`"api_token":"${CANONICAL}"`), out)
    assert.ok(!out.includes(SECRET), out)
    assert.equal(observedCustodyText(out), null, 'the sanitized body still reads as unread')
  })

  it('JSON / header plane: a credential value keeps its stand-ins and fingerprints only the text around them', () => {
    const seal = (t: string) => `fp(${t.length})`
    assert.equal(sealKeepingStandIns(CANONICAL, seal), CANONICAL)
    assert.equal(sealKeepingStandIns(`${SECRET} ${BARE}`, seal), `fp(${SECRET.length + 1})${BARE}`)
    assert.equal(sealKeepingStandIns(SECRET, seal), `fp(${SECRET.length})`)
  })
})
