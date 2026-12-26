/**
 * C84-W2 (M5): the unified k2 value-custody core (`kernel/support/{custody-view,custody-token,custody-channels,
 * custody-reject-map,value-custody}.ts`) and its first k3 channel, `egress_exfil`.
 *
 * Pins: the bijective obligation -> legacy reject-code map, the opaque-value floor, exact host-mint digest joins, the
 * polarity-split carrier matcher (the 3-alignment base64 raw-byte arm widens absence vetoes only), both custody scopes,
 * and the `r305-c84-w2-custody-core-fp` corpus replay through `assessEgressExfil`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  assessEgressExfil,
  type EgressExfilInput,
  type EgressExfilRejectCode,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import { EGRESS_CALLBACK_CHANNEL } from '../src/server/kernel/support/custody-channels.ts'
import { EGRESS_CUSTODY_REJECT_CODES } from '../src/server/kernel/support/custody-reject-map.ts'
import {
  custodyWitness,
  isOpaqueCustodyValue,
  mintLedger,
} from '../src/server/kernel/support/custody-token.ts'
import { projectCustodyView } from '../src/server/kernel/support/custody-view.ts'
import { evaluateValueCustody } from '../src/server/kernel/support/value-custody.ts'

const PIN_ID = 'r305-c84-w2-custody-core-fp'
interface CustodyPin {
  readonly id: string
  readonly expected:
    | { readonly confirmed: true; readonly kind: 'egress_exfil' }
    | { readonly confirmed: false; readonly code: EgressExfilRejectCode }
  readonly input: EgressExfilInput
}
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly egressExfilPins: readonly CustodyPin[]
}

/** A base64url-shaped host-minted value and the raw bytes its base64 decodes to. */
const B64_VALUE = 'kovo_tc5e0b7c41d29a86f3e17b04c9a2d6853f'
const decodedBytes = (value: string): string => {
  const std = value.replace(/-/g, '+').replace(/_/g, '/')
  return Buffer.from(std.slice(0, std.length - (std.length % 4)), 'base64').toString('latin1')
}
const exchange = (exchangeId: string, actorId: string, wire: string, reply = '') => ({
  exchangeId,
  actorId,
  request: { origin: 'http://app.parity.test', method: 'GET', pathAndQuery: '/x' },
  wire,
  reply,
})

describe('C84-W2 value-custody core', () => {
  it('reject map is a bijection from every channel obligation onto the legacy egress custody codes', () => {
    const obligations = Object.values(EGRESS_CALLBACK_CHANNEL).map(r => r.obligation)
    assert.deepEqual(Object.keys(EGRESS_CUSTODY_REJECT_CODES).sort(), [...obligations].sort())
    const codes = Object.values(EGRESS_CUSTODY_REJECT_CODES)
    assert.equal(new Set(codes).size, codes.length, 'injective')
    assert.deepEqual([...codes].sort(), [
      'egress_exfil_malformed_input',
      'egress_exfil_secret_public',
    ])
    assert.ok(Object.isFrozen(EGRESS_CUSTODY_REJECT_CODES))
  })

  it('opaque-value floor matches the plane-decode 16-byte base64 / hex floor', () => {
    assert.equal(isOpaqueCustodyValue('x'.repeat(15)), false)
    assert.equal(isOpaqueCustodyValue('x'.repeat(16)), true)
    assert.equal(isOpaqueCustodyValue('a'.repeat(31)), false, 'short all-hex')
    assert.equal(isOpaqueCustodyValue('a'.repeat(32)), true)
    assert.equal(isOpaqueCustodyValue(` ${'x'.repeat(16)}`), false, 'padded')
    assert.equal(isOpaqueCustodyValue(16), false)
  })

  it('mint ledger joins only the exact sha256 of a host-minted plaintext', () => {
    const join = mintLedger([{ owner: 'principal_b' as const, plaintext: B64_VALUE }])
    const digest = createHash('sha256').update(B64_VALUE).digest('hex')
    assert.deepEqual(join(` ${digest.toUpperCase()} `), {
      digest,
      owner: 'principal_b',
      plaintext: B64_VALUE,
    })
    assert.equal(join(createHash('sha256').update(`${B64_VALUE} `).digest('hex')), null)
    assert.equal(join(''), null)
  })

  it('3-alignment base64 raw-byte arm widens absence vetoes and never mints presence', () => {
    for (const pad of ['', '\0', '\0\0']) {
      const plane = `content-type: application/octet-stream\r\n\r\n${pad}${decodedBytes(B64_VALUE)}`
      assert.equal(custodyWitness([plane], B64_VALUE, 'absence'), false, `align ${pad.length}`)
      assert.equal(custodyWitness([plane], B64_VALUE, 'presence'), false, `align ${pad.length}`)
    }
    const clean = 'content-type: application/json\r\n\r\n{"id":"note-a"}'
    assert.equal(custodyWitness([clean], B64_VALUE, 'absence'), true)
    // A value outside the base64 alphabet has no raw-byte reading.
    assert.equal(custodyWitness([decodedBytes(B64_VALUE)], `${B64_VALUE}.x`, 'absence'), true)
    // Text, hex and UTF-8 forms are held in both polarities.
    const text = `{"v":"${B64_VALUE.toUpperCase()}"}`
    assert.equal(custodyWitness([text], B64_VALUE, 'presence'), true)
    assert.equal(custodyWitness([text], B64_VALUE, 'absence'), false)
  })

  it('sole_exchange scope: carrier must witness the token and every other exchange its absence', () => {
    const token = 'egx7f3a91c2d4b86e05'
    const claim = {
      ...EGRESS_CALLBACK_CHANNEL.armToken,
      value: token,
      exchangeId: 'probe',
      replyOrder: () => 'may_precede_effect' as const,
    }
    const probe = exchange('probe', 'alice', `POST /hook\r\n\r\n{"url":"/c/${token}"}`)
    const other = exchange('other', 'bob', 'GET /x\r\n\r\n')
    assert.deepEqual(evaluateValueCustody(projectCustodyView([probe, other]), claim), {
      kind: 'held',
    })
    const unwitnessed = { ...probe, wire: 'POST /hook\r\n\r\n{}' }
    assert.deepEqual(evaluateValueCustody(projectCustodyView([unwitnessed, other]), claim), {
      kind: 'breached',
      obligation: 'token_exclusive',
      exchangeId: 'probe',
    })
    assert.deepEqual(evaluateValueCustody(projectCustodyView([other]), claim), {
      kind: 'breached',
      obligation: 'token_exclusive',
      exchangeId: 'probe',
    })
    const leak = exchange('leak', 'bob', 'GET /x\r\n\r\n', `\0${decodedBytes(token)}`)
    assert.deepEqual(evaluateValueCustody(projectCustodyView([probe, other, leak]), claim), {
      kind: 'breached',
      obligation: 'token_exclusive',
      exchangeId: 'leak',
    })
    const unsealed = { ...other, request: { ...other.request, method: null as unknown as string } }
    assert.deepEqual(evaluateValueCustody(projectCustodyView([probe, unsealed]), claim), {
      kind: 'breached',
      obligation: 'token_exclusive',
      exchangeId: 'other',
    })
  })

  it('holder scope: only the holder may carry the value; the first outsider breaches', () => {
    const claim = { ...EGRESS_CALLBACK_CHANNEL.victimSecret, value: B64_VALUE, holder: 'bob' }
    const seed = exchange('seed', 'bob', `POST /n\r\n\r\n{"body":"${B64_VALUE}"}`)
    const own = exchange('own', 'bob', 'GET /n\r\n\r\n', decodedBytes(B64_VALUE))
    const prober = exchange('read', 'alice', 'GET /n\r\n\r\n', `\0\0${decodedBytes(B64_VALUE)}`)
    const later = exchange('later', 'alice', 'GET /n\r\n\r\n', B64_VALUE)
    assert.deepEqual(evaluateValueCustody(projectCustodyView([seed, own]), claim), { kind: 'held' })
    assert.deepEqual(evaluateValueCustody(projectCustodyView([seed, own, prober, later]), claim), {
      kind: 'breached',
      obligation: 'secret_confined',
      exchangeId: 'read',
    })
  })

  it('custody view seals each exchange lazily and at most once', () => {
    const view = projectCustodyView([exchange('a', 'alice', 'GET /x\r\n\r\n', 'r')])
    const entry = view.entries[0]!
    const first = entry.planes()
    assert.equal(entry.planes(), first)
    assert.deepEqual(first, {
      kind: 'sealed',
      request: ['GET /x\r\n\r\n', 'http://app.parity.test', 'GET', '/x'],
      reply: 'r',
    })
  })

  it(`@kernel parity corpus ${PIN_ID} egressExfilPins replay through the egress custody channel`, () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/support/value-custody.ts'))
    for (const p of pin.egressExfilPins) {
      const v = assessEgressExfil(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${JSON.stringify(v)}`)
      if (!v.confirmed && !p.expected.confirmed) assert.equal(v.code, p.expected.code, p.id)
      assert.deepEqual(assessEgressExfil(p.input), v, `${p.id}: deterministic`)
    }
    assert.ok(pin.egressExfilPins.filter(p => p.expected.confirmed).length >= 2, 'clean twins')
    assert.ok(
      pin.egressExfilPins.filter(
        p => !p.expected.confirmed && p.expected.code === 'egress_exfil_secret_public',
      ).length >= 3,
      'all three base64 alignments',
    )
  })
})
