// @kernel
/**
 * Kernel zero-FP fortress: signed OOB custody token verification (`verifySignedOobCustodyToken`), and the recorded
 * `anti_abuse_parity` rounds no Tier-1 evaluator judges any more. Runs every `tests/parity/corpus/c10-fp-abuse-oob-*.json`
 * `c10Pins` entry (an OOB pin on its verifier, an anti-abuse pin as unconfirmable), plus edge-case guards.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { verifySignedOobCustodyToken, type OobCustodyBinding } from '../src/server/kernel/oracles/flow-canary.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')

interface AbusePin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'anti_abuse_parity'
  input: Omit<AntiAbuseParityInput, 'authCustody'>
  expected: { confirmed: boolean; rejectedBy: string | null }
}
interface OobPin {
  id: string; side: 'fp' | 'tp'; oracle: 'oob_custody'; token: string; binding: OobCustodyBinding; consumedTokens?: string[]
  expected: { ok: boolean; reasonCode: string }
}
interface C10Case { id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] }; paths: Record<string, boolean>; c10Pins: Array<AbusePin | OobPin> }

const cases: C10Case[] = readdirSync(CORPUS_DIR).filter(f => /^c10-fp-abuse-oob-.*\.json$/.test(f)).sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C10Case)

const runOob = (p: OobPin) => verifySignedOobCustodyToken(p.token, { ...p.binding, consumedTokens: new Set(p.consumedTokens ?? []) })

describe('c10 corpus pins (@kernel)', () => {
  it('ships >= 4 rejecting FP corpus cases, each with both sides', () => {
    assert.ok(cases.length >= 4, `expected >= 4 c10-fp-abuse-oob cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(c.c10Pins.some(p => p.side === 'fp'), `${c.id}: needs an FP pin`)
      assert.ok(c.c10Pins.some(p => p.side === 'tp'), `${c.id}: needs a clean twin`)
    }
    const all = cases.flatMap(c => c.c10Pins.map(p => p.id))
    assert.equal(new Set(all).size, all.length, 'pin ids are unique')
  })

  for (const c of cases) {
    for (const p of c.c10Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        if (p.oracle === 'anti_abuse_parity') {
          assert.ok(c.covers.files.includes('src/server/kernel/oracles/anti-abuse-parity.ts'))
          assert.equal(p.expected.confirmed, false, p.id)
          assertAntiAbuseUnconfirmable(p.input, p.id)
          // No XFF delegate route: an anti-abuse-only input must never be relabeled as an XFF verdict.
          assertXffCaseUnconfirmable({ antiAbuseParity: p.input }, p.id)
        } else {
          assert.ok(c.covers.files.includes('src/server/kernel/oracles/flow-canary.ts'))
          const r = runOob(p)
          assert.deepEqual({ ok: r.ok, reasonCode: r.reasonCode }, p.expected, p.id)
          assert.ok(Object.isFrozen(r))
        }
      })
    }
  }
})

const KEY = 'c10-unit-oob-custody-hmac-key-0123456789abcdef'
const T0 = 1_796_200_000_000
const mint = (run: string, probe: string, origin: string, at: number, key: string | Uint8Array = KEY): string => {
  const sig = createHmac('sha256', key).update(['kovo-oob1', run, probe, origin, String(at)].join('\0')).digest('base64url')
  return `kovo-oob1.${at}.${sig}`
}
const bind = (o: Partial<OobCustodyBinding> = {}): OobCustodyBinding => ({
  runNonce: 'run_unit_alpha_0001', probeExchangeId: 'ex_probe_0042', targetOrigin: 'https://media.example.test',
  hmacKey: KEY, receivedAtMs: T0 + 5_000, consumedTokens: new Set<string>(), ...o,
})
const TOKEN = mint('run_unit_alpha_0001', 'ex_probe_0042', 'https://media.example.test', T0)

describe('verifySignedOobCustodyToken (@kernel)', () => {
  it('accepts a run/probe/origin-bound token received inside the window', () => {
    assert.deepEqual({ ...verifySignedOobCustodyToken(TOKEN, bind()) }, { ok: true, reasonCode: 'ok' })
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 })).ok, true)
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 + 600_000 })).ok, true)
  })

  it('normalizes the target origin (case, default port) before binding', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ targetOrigin: 'HTTPS://Media.Example.Test:443' })).ok, true)
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ targetOrigin: 'https://media.example.test:8443' })).reasonCode, 'oob_bad_signature')
  })

  it('accepts Uint8Array keys equivalently to string keys', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: Buffer.from(KEY) })).ok, true)
  })

  it('rejects non-canonical base64url signature encodings (no replay-set evasion by malleability)', () => {
    const sig = TOKEN.slice(TOKEN.lastIndexOf('.') + 1)
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    const last = alphabet.indexOf(sig.at(-1)!)
    const twin = alphabet[last ^ 1]! // flips one of the 2 padding bits ignored by lenient decoders
    const forged = TOKEN.slice(0, -1) + twin
    assert.deepEqual(Buffer.from(forged.split('.')[2]!, 'base64url'), Buffer.from(sig, 'base64url'))
    assert.equal(verifySignedOobCustodyToken(forged, bind()).reasonCode, 'oob_bad_signature')
  })

  it('fails closed on malformed tokens and bindings', () => {
    for (const t of [undefined, null, 42, '', TOKEN.toUpperCase(), `${TOKEN}.x`, TOKEN.replace('kovo-oob1', 'kovo-oob2'), ` ${TOKEN}`]) {
      assert.equal(verifySignedOobCustodyToken(t, bind()).reasonCode, 'oob_malformed', String(t))
    }
    for (const b of [
      bind({ targetOrigin: 'ftp://media.example.test' }), bind({ targetOrigin: 'not a url' }), bind({ runNonce: 'short' }),
      bind({ probeExchangeId: 'ex probe 42' }), bind({ receivedAtMs: Number.NaN }), bind({ receivedAtMs: 1.5 }),
    ]) assert.equal(verifySignedOobCustodyToken(TOKEN, b).reasonCode, 'oob_malformed', JSON.stringify(b))
    assert.equal(verifySignedOobCustodyToken(TOKEN, null as unknown as OobCustodyBinding).reasonCode, 'oob_malformed')
    // Replay protection is not opt-in: a binding without a consumed-token Set fails closed.
    for (const consumedTokens of [undefined, null, ['x'], { has: () => false }]) {
      const b = { ...bind(), consumedTokens } as unknown as OobCustodyBinding
      assert.equal(verifySignedOobCustodyToken(TOKEN, b).reasonCode, 'oob_malformed', String(consumedTokens))
    }
  })

  it('rejects weak or missing HMAC keys', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: 'short-key' })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: undefined as unknown as string })).reasonCode, 'oob_weak_key')
    // Placeholder keys of sufficient length but trivial entropy (all-zero bytes, repeated char) are refused.
    assert.equal(verifySignedOobCustodyToken(mint('run_unit_alpha_0001', 'ex_probe_0042', 'https://media.example.test', T0, Buffer.alloc(32)),
      bind({ hmacKey: Buffer.alloc(32) })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: 'a'.repeat(64) })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: Buffer.from('0123456789abcdef'.repeat(4), 'hex') })).reasonCode, 'oob_bad_signature')
  })

  it('caps and honours the custody window; non-finite windows fail closed', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 + 600_001 })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: 1_000 })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: Number.NaN })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: -5 })).reasonCode, 'oob_out_of_window')
  })

  it('rejects a token already consumed by an earlier receipt', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ consumedTokens: new Set([TOKEN]) })).reasonCode, 'oob_replayed')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ consumedTokens: new Set(['other']) })).ok, true)
  })
})
