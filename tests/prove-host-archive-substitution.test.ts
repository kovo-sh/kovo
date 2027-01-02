/**
 * Rung-1 guard (<5s, $0): a mint handle inside a host-built `archive.zip` / `archive.tar` reaches the wire as its
 * plaintext inside a VALID archive, whatever its length, while every archive the host did not build keeps the
 * equal-length rule and fails closed. The live test drives the real proof round -> brokered send -> loopback socket and
 * reads the received bytes; its counter proves the sealed wire body rode the recorded exchange.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseTar } from '../src/server/core/http/archive-tar.ts'
import { flatMapResult, mapResult, type Result } from '../src/server/core/fx/result.ts'
import {
  type BodyNotBuilt,
  buildMultipartParts,
} from '../src/server/verify/coding-prove/prove-http-body.ts'
import {
  archiveEntriesOf,
  buildTarArchive,
  buildZipArchive,
  TAR_LAYOUT,
  ZIP_LAYOUT,
} from '../src/server/verify/coding-prove/prove-sandbox-archive.ts'
import { swapWireBodyText } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'
import { multipartWireOf } from './helpers/multipart-wire.ts'

const HANDLE = '__KOVO_MINT_0123456789abcdef__'
const FORMATS = [
  { what: 'zip', layout: ZIP_LAYOUT, build: buildZipArchive },
  { what: 'tar', layout: TAR_LAYOUT, build: buildTarArchive },
] as const

const mapBytes = (bytes: Buffer, plaintext: string): Result<Buffer, BodyNotBuilt> =>
  mapResult(
    swapWireBodyText({ bodyBase64: bytes.toString('base64') }, t =>
      t.replaceAll(HANDLE, plaintext),
    ),
    body => Buffer.from(body.bodyBase64!, 'base64'),
  )
const zipOf = (raw: unknown): Buffer =>
  valueOf(flatMapResult(archiveEntriesOf(raw, ZIP_LAYOUT), buildZipArchive))

describe('handle substitution inside archives', () => {
  for (const { what, layout, build } of FORMATS) {
    const of = (text: string) =>
      valueOf(
        flatMapResult(
          archiveEntriesOf(
            [
              { name: `d/${text}.txt`, data: `id=${text}` },
              { name: 'raw.bin', data: new Uint8Array([0xff, 0, 0x80]) },
            ],
            layout,
          ),
          build,
        ),
      )
    for (const plaintext of ['v', 'x'.repeat(HANDLE.length), 'long-é-'.repeat(9)]) {
      it(`${what}: a ${Buffer.byteLength(plaintext)}-byte plaintext equals the archive built with it`, () => {
        assert.deepEqual(valueOf(mapBytes(of(HANDLE), plaintext)), of(plaintext))
      })
    }
    it(`${what}: an archive nested in an archive is rebuilt too`, () => {
      const nest = (inner: Buffer) => zipOf([{ name: 'in', data: inner }])
      assert.deepEqual(valueOf(mapBytes(nest(of(HANDLE)), 'v')), nest(of('v')))
    })
    it(`${what}: an untouched archive keeps its exact bytes; one changed byte is no host archive`, () => {
      assert.deepEqual(valueOf(mapBytes(of('plain'), 'v')), of('plain'))
      const foreign = Buffer.concat([of(HANDLE), Buffer.from([0])])
      assert.equal(
        failureOf(mapBytes(foreign, 'v')).reasonCode,
        'binary_substitution_length_mismatch',
      )
    })
    it(`${what}: a substitution past the request body bound is refused`, () => {
      assert.equal(
        failureOf(mapBytes(of(HANDLE), 'x'.repeat(1024 * 1024))).reasonCode,
        'request_body_too_large',
      )
    })
  }
})

describe('one multipart serializer', () => {
  it('keeps an empty filename and an empty file part', () => {
    const { bytes } = multipartWireOf([
      { name: 'title', value: 'doc' },
      { name: 'file', base64: '', filename: '' },
    ])
    const text = bytes.toString('latin1')
    assert.match(text, /name="title"\r\n(?:[^\r\n]+\r\n)*\r\ndoc\r\n/)
    assert.match(
      text,
      /name="file"; filename=""\r\nContent-Type: application\/octet-stream\r\n\r\n\r\n/,
    )
  })
  it('an oversized body is refused, never cut', () => {
    const value = 'x'.repeat(1024 * 1024)
    assert.equal(
      failureOf(buildMultipartParts([{ name: 'a', value }])).reasonCode,
      'request_body_too_large',
    )
  })
})

describe('live proof round', () => {
  it('uploaded archives carry the minted value and parse whole at the target', async t => {
    const got = new Map<string, Buffer>()
    const pending: Promise<unknown>[] = []
    const app = await listenDisposable(t, (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const type = req.headers['content-type'] ?? ''
        res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
        if (!type.startsWith('multipart/form-data')) return
        const form = new Response(Buffer.concat(chunks), { headers: { 'content-type': type } })
        pending.push(
          form.formData().then(async fd => {
            for (const [name, v] of fd)
              got.set(
                name,
                typeof v === 'string' ? Buffer.from(v) : Buffer.from(await v.arrayBuffer()),
              )
          }),
        )
      })
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer a-1' } },
      },
    })
    t.after(() => rt.dispose())
    await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const c = kovo.mint('mutationCanary', { format: 'slug' })
        const h = kovo.mint('mutationCanary')
        const fd = new FormData()
        for (const kind of ['zip', 'tar'])
          fd.append(kind, new Blob([archive[kind]([{ name: 'a.txt', data: 'v=' + h + ';' + c }])]), 'a.' + kind)
        await kovo.user('alice').fetch('/upload', { method: 'POST', body: fd })
        await kovo.user('alice').fetch('/upload', { method: 'POST', multipart: [{ name: 'empty', base64: '', filename: '' }] })
      `,
    })
    await Promise.all(pending)
    assert.equal(got.get('empty')?.length, 0, 'an empty file part is delivered')
    const tar = parseTar(got.get('tar') ?? Buffer.alloc(0))
    assert.equal(tar.ok, true, JSON.stringify(tar))
    // The ZIP the target received is byte for byte the one built from the TAR's (resolved) entry: valid CRCs included.
    const members = tar.ok ? tar.members : []
    assert.equal(members.length, 1)
    assert.deepEqual(got.get('zip'), zipOf(members))
    for (const bytes of got.values()) assert.equal(bytes.includes('__KOVO_MINT_'), false)
    assert.ok((rt.counters()['coding_prove.wire_body.sealed'] ?? 0) > 0)
  })
})
