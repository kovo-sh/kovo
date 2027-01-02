/**
 * Rung-1 guard (<2s, $0, no wire) for the proof realm's deterministic `crypto.subtle` and the bounded `archive.zip` /
 * `archive.tar` builders (`installProveBinaryRealm`):
 *
 *   1. HMAC-SHA256 / Ed25519 / AES-GCM / PBKDF2 inside the `node:vm` realm produce the exact host WebCrypto bytes;
 *      the realm surface is frozen, keys stay host-side, and nothing reaches host globals or host `Function`.
 *   2. `archive.zip` keeps the exact caller-chosen entry name (an escaping `../` name is never normalized) with the
 *      stored data's CRC-32, and the kernel ZIP parser accepts it.
 *   3. `archive.tar` writes a POSIX ustar header with the exact checksum (long paths split into prefix + name).
 *   4. An archive past the in-memory request body bound fails closed before allocation (`request_body_too_large`).
 *   5. A real proof round exposes both globals and an archive rides `user.fetch` as an uploaded file's bytes.
 *   6. Realm `Buffer` search and fill return exactly what host Node `Buffer` returns for bytes, strings and encodings.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createHmac, generateKeyPairSync, sign as hostSign, webcrypto } from 'node:crypto'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'
import { crc32 } from 'node:zlib'

import { parseZipBoundary } from '../src/server/kernel/wire-archive-leaves.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import {
  ProveRoundClock,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { SANDBOX_SUBTLE_MAX_INPUT_BYTES } from '../src/server/run-safety-budgets.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

const ESCAPE_FLAG = '__kovoWebCryptoRealmEscape'
const ESCAPE_BODY = `return (globalThis.${ESCAPE_FLAG} = typeof process)`

function realm() {
  const kovo = Object.freeze({ http: async () => Object.freeze({ status: 200 }) })
  return buildProveSandboxGlobals(
    kovo,
    Object.freeze({ log: () => undefined }),
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
}

async function run(src: string): Promise<unknown> {
  const ctx = realm()
  return settleFromRealm(ctx, new Script(`(async () => { ${src} })()`).runInContext(ctx))
}

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')

describe('proof realm crypto.subtle (deterministic WebCrypto)', () => {
  it('HMAC-SHA256 sign produces the exact RFC 4231 / host bytes and verifies', async () => {
    const out = (await run(`
      const enc = new TextEncoder()
      const key = await crypto.subtle.importKey('raw', enc.encode('Jefe'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
      const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('what do ya want for nothing?')))
      const ok = await crypto.subtle.verify('HMAC', key, mac, enc.encode('what do ya want for nothing?'))
      const bad = await crypto.subtle.verify('HMAC', key, mac, enc.encode('tampered'))
      return [Buffer.from(mac).toString('hex'), ok, bad, key.type, key.algorithm.name, key.algorithm.hash.name, key.usages.join()]
    `)) as unknown[]
    const expected = createHmac('sha256', 'Jefe')
      .update('what do ya want for nothing?')
      .digest('hex')
    assert.equal(expected, '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843')
    assert.deepEqual([...out], [expected, true, false, 'secret', 'HMAC', 'SHA-256', 'sign,verify'])
  })

  it('digest, Ed25519 (pkcs8), AES-GCM and PBKDF2 match host WebCrypto byte for byte', async () => {
    const { privateKey } = generateKeyPairSync('ed25519')
    const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64')
    const msg = 'header.payload'
    const out = (await run(`
      const enc = new TextEncoder()
      const digest = await crypto.subtle.digest('SHA-512', enc.encode('abc'))
      const ed = await crypto.subtle.importKey('pkcs8', Buffer.from('${pkcs8}', 'base64'), 'Ed25519', false, ['sign'])
      const edSig = await crypto.subtle.sign('Ed25519', ed, enc.encode('${msg}'))
      const aes = await crypto.subtle.importKey('raw', new Uint8Array(16).fill(7), 'AES-GCM', true, ['encrypt', 'decrypt'])
      const iv = new Uint8Array(12).fill(1)
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, enc.encode('secret'))
      const pt = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aes, ct))
      const jwk = await crypto.subtle.exportKey('jwk', aes)
      const base = await crypto.subtle.importKey('raw', enc.encode('password'), 'PBKDF2', false, ['deriveBits'])
      const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('salt'), iterations: 2 }, base, 256)
      const hexOf = b => Buffer.from(new Uint8Array(b)).toString('hex')
      return [hexOf(digest), hexOf(edSig), hexOf(ct), pt, jwk.kty, jwk.k, digest instanceof ArrayBuffer, hexOf(bits)]
    `)) as unknown[]
    const subtle = webcrypto.subtle
    const enc = new TextEncoder()
    const aes = await subtle.importKey('raw', new Uint8Array(16).fill(7), 'AES-GCM', true, [
      'encrypt',
    ])
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv: new Uint8Array(12).fill(1) },
      aes,
      enc.encode('secret'),
    )
    assert.deepEqual(
      [...out],
      [
        hex(new Uint8Array(await subtle.digest('SHA-512', enc.encode('abc')))),
        hex(hostSign(null, Buffer.from(msg), privateKey)),
        hex(new Uint8Array(ct)),
        'secret',
        'oct',
        Buffer.from(new Uint8Array(16).fill(7)).toString('base64url'),
        true,
        'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43', // PBKDF2-HMAC-SHA256, c=2
      ],
    )
  })

  it('rejects disallowed algorithms and over-ceiling PBKDF2 / deriveBits / input sizes fail-closed', async () => {
    const out = (await run(`
      const enc = new TextEncoder()
      const err = async f => { try { await f(); return 'ok' } catch (e) { return e.name } }
      const base = await crypto.subtle.importKey('raw', enc.encode('pw'), 'PBKDF2', false, ['deriveBits'])
      const p = (iterations, hash = 'SHA-256') => ({ name: 'PBKDF2', hash, salt: enc.encode('s'), iterations })
      return [
        await err(() => crypto.subtle.deriveBits(p(1e9), base, 256)),
        await err(() => crypto.subtle.deriveBits(p(1), base, 100_000_000)),
        await err(() => crypto.subtle.deriveBits(p(1, 'SHA-1'), base, 256)),
        await err(() => crypto.subtle.digest('SHA-1', enc.encode('x'))),
        await err(() => crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CTR', false, ['encrypt'])),
        await err(() => crypto.subtle.digest('SHA-256', new Uint8Array(${SANDBOX_SUBTLE_MAX_INPUT_BYTES + 1}))),
        await err(() => crypto.subtle.deriveBits(p(2), base, 256)),
        await err(() => crypto.subtle.digest('sha-256', new Uint8Array(${SANDBOX_SUBTLE_MAX_INPUT_BYTES}))),
      ]
    `)) as unknown[]
    assert.deepEqual(
      [...out],
      ['RangeError', 'RangeError', 'TypeError', 'TypeError', 'TypeError', 'RangeError', 'ok', 'ok'],
    )
  })

  it('is frozen, keeps keys host-side, has no randomness source, and never reaches host globals', async () => {
    const hostDigest = webcrypto.subtle.digest
    const out = (await run(`
      'use strict'
      const tries = []
      for (const f of [
        () => { crypto.subtle.digest = () => 'x' },
        () => { crypto.subtle = {} },
        () => { Object.getPrototypeOf(crypto.subtle).polluted = 1 },
      ]) { try { f(); tries.push('mutated') } catch (e) { tries.push(e.name) } }
      const key = await crypto.subtle.importKey('raw', new Uint8Array(8), { name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])
      let forged = 'accepted'
      try { await crypto.subtle.sign('HMAC', { type: 'secret' }, new Uint8Array(1)) } catch (e) { forged = e.name }
      let escaped = 'blocked'
      for (const v of [crypto.subtle.digest, key, crypto.subtle.sign('HMAC', key, new Uint8Array(1))]) {
        try { v.constructor.constructor('${ESCAPE_BODY}')(); escaped = 'escaped' } catch {}
      }
      return [tries.join(), forged, escaped, Object.getOwnPropertyNames(key).length,
        Object.isFrozen(crypto) && Object.isFrozen(crypto.subtle) && Object.isFrozen(key.algorithm),
        typeof crypto.getRandomValues, typeof crypto.subtle.generateKey]
    `)) as unknown[]
    assert.deepEqual(
      [...out],
      ['TypeError,TypeError,TypeError', 'TypeError', 'blocked', 0, true, 'undefined', 'undefined'],
    )
    assert.equal(webcrypto.subtle.digest, hostDigest)
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    assert.equal((Object.prototype as Record<string, unknown>)['polluted'], undefined)
  })
})

/** Central-directory names of a ZIP (parsed by hand: no extractor normalization). */
function zipNames(zip: Buffer): string[] {
  const eocd = zip.length - 22
  assert.equal(zip.readUInt32LE(eocd), 0x06054b50)
  const names: string[] = []
  let at = zip.readUInt32LE(eocd + 16)
  for (let i = 0; i < zip.readUInt16LE(eocd + 10); i++) {
    assert.equal(zip.readUInt32LE(at), 0x02014b50)
    const n = zip.readUInt16LE(at + 28)
    names.push(zip.subarray(at + 46, at + 46 + n).toString('utf8'))
    at += 46 + n
  }
  return names
}

describe('proof realm archive.zip / archive.tar', () => {
  it('zip keeps the exact traversal entry name and the stored data CRC-32', async () => {
    const out = (await run(`
      const z = archive.zip([{ name: '../escape.txt', data: 'hello' }, { name: 'ok/b.bin', data: new Uint8Array([0, 255]) }])
      return [z instanceof Uint8Array, Buffer.isBuffer(z), z.toString('base64')]
    `)) as unknown[]
    assert.deepEqual([...out.slice(0, 2)], [true, true])
    const zip = Buffer.from(out[2] as string, 'base64')
    assert.equal(zip.readUInt32LE(0), 0x04034b50)
    assert.equal(zip.readUInt16LE(8), 0, 'stored')
    assert.equal(zip.readUInt32LE(14), crc32('hello'))
    assert.equal(crc32('hello'), 0x3610a686)
    assert.equal(zip.readUInt32LE(18), 5)
    assert.equal(zip.subarray(30, 30 + 13).toString('utf8'), '../escape.txt')
    assert.equal(zip.subarray(43, 48).toString('utf8'), 'hello')
    assert.deepEqual(zipNames(zip), ['../escape.txt', 'ok/b.bin'])
    const parsed = parseZipBoundary(zip)
    assert.ok(parsed.ok, JSON.stringify(parsed))
    assert.deepEqual(
      parsed.entries.map(e => [e.name, e.escapesRoot]),
      [
        ['../escape.txt', true],
        ['ok/b.bin', false],
      ],
    )
    assert.equal(
      (await run(`return archive.zip([{ name: 'a', data: 'x' }]).toString('hex')`)) as string,
      (await run(`return archive.zip([{ name: 'a', data: 'x' }]).toString('hex')`)) as string,
      'deterministic',
    )
  })

  it('tar writes a POSIX ustar header with the exact checksum; long paths split into prefix + name', async () => {
    const long = `${'d'.repeat(120)}/${'f'.repeat(90)}`
    const b64 = (await run(
      `return archive.tar([{ name: 'nested/ok.txt', data: 'world' }, { name: '${long}', data: '' }]).toString('base64')`,
    )) as string
    const tar = Buffer.from(b64, 'base64')
    assert.equal(tar.length, 512 + 512 + 512 + 1024)
    const h = tar.subarray(0, 512)
    const field = (at: number, len: number) =>
      h
        .subarray(at, at + len)
        .toString('latin1')
        .replace(/\0+$/, '')
    assert.equal(field(0, 100), 'nested/ok.txt')
    assert.equal(field(124, 12), '00000000005')
    assert.equal(field(156, 1), '0')
    assert.equal(h.subarray(257, 265).toString('latin1'), 'ustar\x0000')
    let sum = 0
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i]!
    assert.equal(h.subarray(148, 156).toString('latin1'), `${sum.toString(8).padStart(6, '0')}\0 `)
    assert.equal(tar.subarray(512, 517).toString('utf8'), 'world')
    assert.ok(tar.subarray(517, 1024).every(b => b === 0))
    const h2 = tar.subarray(1024, 1536)
    const name2 = h2.subarray(0, 100).toString('latin1').replace(/\0+$/, '')
    const prefix2 = h2.subarray(345, 500).toString('latin1').replace(/\0+$/, '')
    assert.equal(`${prefix2}/${name2}`, long)
    assert.ok(
      tar.subarray(1536).every(b => b === 0),
      'two zero end-of-archive blocks',
    )
    const unsplittable = (await run(`
      try { archive.tar([{ name: '${'x'.repeat(101)}', data: '' }]); return 'built' } catch (e) {
        return e.reasonCode + ': ' + e.message
      }
    `)) as string
    assert.match(
      unsplittable,
      /^sandbox_api_misuse: archive\.tar entry 0: the 101-byte name has no '\/'/,
    )
  })

  it('an oversized archive fails closed before allocation (request_body_too_large), bad entries are TypeErrors', async () => {
    const max = PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes
    const ctx = realm()
    const isRealmTypeError = new Script('e => e instanceof TypeError').runInContext(ctx) as (
      e: unknown,
    ) => unknown
    const started = Date.now()
    for (const src of [
      `archive.zip([{ name: 'big', data: new Uint8Array(${max}) }])`,
      `archive.tar(Array.from({ length: 3 }, (_, i) => ({ name: 'p' + i, data: 'x'.repeat(${Math.ceil(max / 3)}) })))`,
      `archive.zip([{ name: 'huge', data: 'x'.repeat(${8 * max}) }])`,
    ]) {
      assert.throws(
        () => new Script(src).runInContext(ctx),
        (err: { name: string; reasonCode: string; message: string }) =>
          // What a script sees of it: its own realm's `TypeError`, by name and reason code.
          isRealmTypeError(err) === true &&
          err.name === 'ProveHttpBodyError' &&
          err.reasonCode === 'request_body_too_large' &&
          String(max) !== '' &&
          err.message.includes(`${max}-byte`),
      )
    }
    checkPerfBudget({
      file: import.meta.filename,
      name: 'oversized-body-rejections',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
    for (const src of [
      `archive.zip('a.txt')`,
      `archive.zip([{ path: 'a', data: 'x' }])`,
      `archive.zip([{ name: '', data: 'x' }])`,
      `archive.tar([{ name: 'a', data: 42 }])`,
    ]) {
      assert.throws(() => new Script(src).runInContext(ctx), { name: 'TypeError' }, src)
    }
    const fits = new Script(
      `archive.zip([{ name: 'x', data: new Uint8Array(${max - 1024}) }]).length`,
    ).runInContext(ctx)
    assert.equal(fits, max - 1024 + 30 + 46 + 2 + 22)
  })
})

describe('proof realm Buffer search and fill', () => {
  /** Evaluate one expression in the realm and on host Node: the realm must agree with Node, including on throws. */
  const sameAsNode = (exprs: readonly string[]) => {
    const ctx = realm()
    const outcome = (expr: string) =>
      `(() => { try { const v = ${expr}; return JSON.stringify(v) } catch (e) { return 'throws ' + e.name } })()`
    const diffs = exprs.flatMap(expr => {
      const script = new Script(outcome(expr))
      const [got, want] = [script.runInContext(ctx), script.runInThisContext()]
      return got === want ? [] : [`${expr}: realm ${got}, node ${want}`]
    })
    assert.deepEqual(diffs, [])
  }

  it('TP: finds a canary by string, bytes and byte value, and fills repeating patterns', async () => {
    const out = (await run(`
      const canary = 'kovo-canary-\u00e9'
      const body = Buffer.concat([Buffer.from([0, 255, 0x89]), Buffer.from(canary), Buffer.from([0]), Buffer.from(canary)])
      return [
        body.includes(canary), body.includes(Buffer.from(canary)), body.includes(new TextEncoder().encode(canary)),
        body.includes(255), body.indexOf(canary), body.indexOf(canary, 4), body.lastIndexOf(canary),
        body.indexOf('ff89', 'hex'), Buffer.alloc(5).fill('ab').toString(),
        Buffer.alloc(4).fill('0aff', 'hex').toString('hex'), Buffer.alloc(4).fill(7, 1, 3).toString('hex'),
      ]
    `)) as unknown[]
    assert.deepEqual(
      [...out],
      [true, true, true, true, 3, 18, 18, 1, 'ababa', '0aff0aff', '00070700'],
    )
  })

  it('clean twin: absent, near-miss, past-offset and misaligned values never match', async () => {
    const out = (await run(`
      const body = Buffer.from('kovo-canarx kovo-canar')
      return [
        body.includes('kovo-canary'), body.indexOf('kovo-canary'), body.lastIndexOf('kovo-canary'),
        body.includes(Buffer.from('kovo-canary')), body.includes(0), body.includes('kovo', 13),
        Buffer.alloc(0).includes('k'), Buffer.from([0, 0x61, 0, 0]).includes('a', 0, 'utf16le'),
      ]
    `)) as unknown[]
    assert.deepEqual([...out], [false, -1, -1, false, false, false, false, false])
  })

  it('matches host Node over offsets, encodings, needle kinds and invalid arguments', () => {
    const hay = `Buffer.from('6100620061006200616261ff', 'hex')`
    const needles = [
      ...[`'ab'`, `'a'`, `''`, `'zz'`, '97', '353', '-1', '1.5'],
      ...[`Buffer.from('ab')`, `new Uint8Array([98, 0, 97])`, 'new Uint8Array(0)', 'null', '{}'],
    ]
    const offsets = ['undefined', 'null', '{}', '0', '1', '3', '4.9', '11', '12', '99', 'Infinity']
    offsets.push('-0.5', '-1', '-4', '-12', '-99', '-Infinity', `'utf16le'`, `'hex'`)
    const encodings = ['undefined', `'latin1'`, `'UCS-2'`, `'hex'`, `'nope'`]
    const exprs: string[] = []
    for (const m of ['indexOf', 'lastIndexOf', 'includes'])
      for (const n of needles)
        for (const o of offsets)
          for (const e of encodings) {
            // Rounding of an odd UTF-16 offset is a Node version detail, not a contract.
            if (e === `'UCS-2'` && ['1', '3', '11', '-1'].includes(o)) continue
            exprs.push(`${hay}.${m}(${n}, ${o}, ${e})`)
          }
    const fills = [...needles, 'true', 'undefined', 'new Uint16Array([258, 772])']
    for (const v of fills)
      for (const o of ['undefined', '0', '2', '6', '9', '-1', 'NaN', `'hex'`, `'latin1'`])
        for (const end of ['undefined', '0', '4', '6', '7', '-1', `'utf16le'`])
          for (const e of ['undefined', `'latin1'`, `'nope'`])
            exprs.push(`Buffer.alloc(6, 9).fill(${v}, ${o}, ${end}, ${e})`)
    for (const v of fills) exprs.push(`Buffer.alloc(5, ${v})`)
    exprs.push(`Buffer.alloc(5, '0aff', 'hex')`)
    sameAsNode(exprs)
  })

  it('fill writes in place on a view and returns the same Buffer', async () => {
    const out = (await run(`
      const whole = Buffer.alloc(6)
      const part = whole.subarray(2, 5)
      return [part.fill('xy') === part, whole.toString('hex')]
    `)) as unknown[]
    assert.deepEqual([...out], [true, '000078797800'])
  })
})

describe('real proof round', () => {
  it('exposes crypto + archive and a ZIP rides user.fetch as an uploaded file', async () => {
    const sent: unknown[] = []
    const fn = async (_persona: string, req: Parameters<CodingProveHostOptions['send']>[1]) => {
      sent.push((req as { multipartParts?: unknown }).multipartParts)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'webcrypto-archive-round',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: fn as CodingProveHostOptions['send'],
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('k'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
        console.log('mac', Buffer.from(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode('m'))).toString('hex'))
        const fd = new FormData()
        fd.append('file', new Blob([archive.zip([{ name: '../escape.txt', data: new Uint8Array([0xff]) }])]), 'a.zip')
        await kovo.user('alice').fetch('/upload', { method: 'POST', body: fd })
      `,
    })
    assert.match(
      consoleTextOf(out),
      new RegExp(`^mac ${createHmac('sha256', 'k').update('m').digest('hex')}`),
    )
    const [part] = sent[0] as { contentBase64: string; filename: string }[]
    assert.equal(part!.filename, 'a.zip')
    assert.deepEqual(zipNames(Buffer.from(part!.contentBase64, 'base64')), ['../escape.txt'])
  })
})
