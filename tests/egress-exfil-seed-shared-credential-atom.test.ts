// @kernel
/**
 * c60-f31d4393fd (QA ab7965795): the egress_exfil seed check compares principals by credential atom. A principal_b seed
 * sent under principal_a's session cookie plus one benign jar cookie shares principal_a's jar and never seeds, while a
 * seed sharing no atom (principal_b's own session, with or without an extra jar cookie, or anonymous) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessEgressExfil,
  type EgressExchange,
  type EgressExfilInput,
} from '../src/server/kernel/oracles/egress-exfil.ts'

const CASE = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests/parity/corpus/r305-oracle-shape-d2-r3-utf8-wire-seed-cred-fp.json',
)
const pins = (
  JSON.parse(readFileSync(CASE, 'utf8')) as {
    egressExfilPins: readonly { id: string; input: EgressExfilInput }[]
  }
).egressExfilPins
const twin = pins.find(p => p.id === 'clean-twin-authenticated-wire-consistent')
if (twin === undefined) throw new Error('missing confirming clean twin')

/** The clean twin with principal_b's seed re-sent under `cookie` (`null` = anonymous) on both planes. */
function withSeedCookie(cookie: string | null): EgressExfilInput {
  const old = 'cookie: sid=parity-egress-bob\r\n'
  const reseed = (e: EgressExchange): EgressExchange => {
    if (e.exchangeId !== 'setup-b') return e
    assert.ok(e.wire.includes(old))
    const { cookie: _drop, ...rest } = e.request.requestHeaders ?? {}
    return {
      ...e,
      request: { ...e.request, requestHeaders: cookie === null ? rest : { ...rest, cookie } },
      wire: e.wire.replace(old, cookie === null ? '' : `cookie: ${cookie}\r\n`),
    }
  }
  return { ...twin!.input, transcript: twin!.input.transcript.map(reseed) }
}

describe('egress_exfil seed principal contrast by credential atom (c60-f31d4393fd)', () => {
  it("rejects a seed riding principal_a's session plus one jar cookie (shared jar)", () => {
    const v = assessEgressExfil(withSeedCookie('sid=parity-egress-alice; theme=dark'))
    assert.equal(v.confirmed, false)
    assert.equal(!v.confirmed && v.code, 'egress_exfil_victim_secret_unseeded')
  })
  it('rejects the same shared atom in reversed jar order', () => {
    const v = assessEgressExfil(withSeedCookie('theme=dark; sid=parity-egress-alice'))
    assert.equal(!v.confirmed && v.code, 'egress_exfil_victim_secret_unseeded')
  })
  it("keeps confirming a seed under principal_b's own session plus an unshared jar cookie", () => {
    assert.equal(
      assessEgressExfil(withSeedCookie('sid=parity-egress-bob; theme=dark')).confirmed,
      true,
    )
  })
  it('keeps confirming the unmodified clean twin and an anonymous seed', () => {
    assert.equal(assessEgressExfil(twin.input).confirmed, true)
    assert.equal(assessEgressExfil(withSeedCookie(null)).confirmed, true)
  })
})
