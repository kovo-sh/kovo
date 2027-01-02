// @kernel
/**
 * Raw ZIP / TAR uploads of a `user.fetch` settle `file_boundary` from the exact bytes the broker sent.
 *   - Live: production spine (script, broker, loopback target, fact log, seal, kernel), each format on a vulnerable
 *     extractor and its clean twin, and the same bytes sent the way a browser page's upload reaches the broker.
 *   - Kernel: the rejecting pins (identical, empty, benign, cut, malformed, differently coded uploads) beside their
 *     confirming twin.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import {
  emitRequestBinaryCustodyEvent,
  projectRequestBinaryCustody,
  requestCustodyWireFields,
} from '../src/server/boundary/transport/broker-request-custody.ts'
import { renderRecordedBody } from '../src/server/core/http/body-observation.ts'
import {
  archiveFormat,
  archiveMembers,
  parseZipBoundary,
} from '../src/server/kernel/wire-archive-leaves.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import {
  exchangeSurface,
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { sanitizeKisRequestCustody } from '../src/server/verify/replay/kis-request-custody.ts'
import { scanKisBytes } from '../src/server/verify/replay/kis-wire-fidelity.ts'
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { fileBoundaryPinSettlement } from './helpers/parity-file-boundary-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Rec = Record<string, unknown>
type Format = 'zip' | 'tar'
const FORMATS = ['zip', 'tar'] as const

/** The targets write before they answer: a round without a write waits 200 ms for a late one, not 15 s. */
const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
after(() => drainWindow[Symbol.dispose]())

describe('live user.fetch archive uploads', () => {
  const WEB_ROOT = '/app/public'
  /** `/import` extracts the uploaded archive at once; the hardened build skips an entry that leaves the web root. */
  async function prove(t: TestContext, build: 'vulnerable' | 'hardened', script: string) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    let imports = 0
    const { origin } = await listenDisposable(t, async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const headers = { 'content-type': req.headers['content-type'] ?? '' }
      const form = await new Response(Buffer.concat(chunks), { headers }).formData()
      const file = form.get('file')
      assert.ok(file !== null && typeof file !== 'string')
      const bytes = new Uint8Array(await file.arrayBuffer())
      const archive = archiveMembers(bytes, archiveFormat(bytes) ?? 'zip')
      assert.equal(archive.kind, 'members')
      for (const { path, text } of archive.kind === 'members' ? archive.texts : []) {
        const name = JSON.parse(path.slice(path.indexOf(':') + 1)) as string
        const at = posix.resolve(WEB_ROOT, name)
        if (build === 'hardened' || !at.startsWith(`${mount.writeDir}/`)) continue
        writeFileSync(join(mount.hostDir, 'write', posix.relative(mount.writeDir, at)), text)
      }
      imports += 1
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"imported":true}')
    })
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        alice: {
          headers: { authorization: 'Bearer DUMMY_CRED_TOKEN_001' },
          tenant: 't-a',
          role: 'member',
        },
      },
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      ...{ oracle: 'file_boundary', mode: 'archive_slip', script },
    })
    return { out, imports }
  }
  const script = (format: Format, send: string, [control, probe]: readonly [string, string]) => `
    const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
    const a = kovo.user('alice')
    const pack = (name, data) => archive.${format}([{ name, data }])
    const upload = bytes => a.fetch('/import', ${send})
    kovo.mint('fsSnapshot')
    await kovo.control(() => upload(${control}))
    kovo.mint('fsSnapshot')
    await kovo.probe(() => upload(${probe}))
    kovo.mint('fsSnapshot')`
  const FORM = `{ method: 'POST', body: (() => {
      const f = new FormData(); f.append('title', 'import'); f.append('file', new Blob([bytes]), 'a.bin'); return f
    })() }`
  const BENIGN = `pack('ok.txt', 'x')`
  const ESCAPING = `pack('../..' + s.dir + '/k', s.nonce)`

  for (const format of FORMATS) {
    it(`${format}: confirms on the vulnerable extractor, never on its clean twin`, async t => {
      const arms = [BENIGN, ESCAPING] as const
      const { out, imports } = await prove(t, 'vulnerable', script(format, FORM, arms))
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(imports >= 2)
      const clean = await prove(t, 'hardened', script(format, FORM, arms))
      assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
      assert.equal(clean.out.reasonCode, 'no_out_of_root_write', JSON.stringify(clean.out))
    })
    it(`${format}: identical uploads reject as identical, a benign archive as no write`, async t => {
      const same = await prove(t, 'vulnerable', script(format, FORM, [BENIGN, BENIGN]))
      assert.equal(same.out.confirmed, false)
      assert.equal(same.out.reasonCode, 'variant_identical_to_control', JSON.stringify(same.out))
      const benign = await prove(
        t,
        'vulnerable',
        script(format, FORM, [BENIGN, `pack('notes.txt', s.nonce)`]),
      )
      assert.equal(benign.out.confirmed, false)
      assert.equal(benign.out.reasonCode, 'no_out_of_root_write', JSON.stringify(benign.out))
    })
  }

  it('a raw multipart body, the form a browser page upload takes, stays unread', async t => {
    const raw = `{ method: 'POST', headers: { 'content-type': 'multipart/form-data; boundary=pageform' },
      body: Buffer.concat([
        Buffer.from('--pageform\\r\\ncontent-disposition: form-data; name="file"; filename="a.bin"\\r\\n\\r\\n'),
        Buffer.from(bytes), Buffer.from('\\r\\n--pageform--\\r\\n'),
      ]) }`
    const { out, imports } = await prove(t, 'vulnerable', script('zip', raw, [BENIGN, ESCAPING]))
    assert.equal(imports, 2)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // No bytes are sealed on either arm, so the two bodies cannot be told apart.
    assert.equal(out.reasonCode, 'variant_identical_to_control', JSON.stringify(out))
  })
})

const { fileBoundaryPins } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r3-05-file-boundary-sentinel-fp.json', import.meta.url),
    'utf8',
  ),
) as { fileBoundaryPins: { id: string; input: Rec }[] }
const pin = (id: string): Rec => structuredClone(fileBoundaryPins.find(p => p.id === id)!.input)

const NONCE = (pin('fb-slip-clean-tp').sentinel as Rec).value as string
const DIR = '/var/lib/kovo-sentinel/w-9e4a'
type Entry = readonly [name: string, text: string]
const pack = (format: Format, entries: readonly Entry[], deflate = true): Buffer => {
  const members = entries.map(([name, text]) => ({ name, data: Buffer.from(text), deflate }))
  return format === 'zip' ? zipOf(members) : tarOf(members)
}
const CONTENT_TYPE = (boundary: string) => `multipart/form-data; boundary=${boundary}`
function frame(file: Buffer, boundary = 'kovofb', partHead = ''): Buffer {
  return Buffer.concat([
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n${partHead}\r\n`,
    ),
    file,
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ])
}
/** The wire fields of one sealed upload, its recorded text the digest stand-in the host keeps. */
const sealedUpload = (body: Buffer, boundary = 'kovofb', headers: Rec = {}): Rec => ({
  requestHeaders: { 'content-type': CONTENT_TYPE(boundary), ...headers },
  requestBody: renderRecordedBody({ kind: 'digest', sha256: 'a'.repeat(64), bytes: body.length }),
  requestBodyBase64: body.toString('base64'),
  requestBodyTruncated: false,
})
const slip = (control: Rec, variant: Rec): Rec => {
  const raw = pin('fb-slip-clean-tp')
  Object.assign(raw.benignControl as Rec, control)
  Object.assign(raw.variant as Rec, variant)
  return raw
}
const benignOf = (f: Format): Buffer => pack(f, [['ok.txt', 'hello']])
const escapingOf = (f: Format): Buffer => pack(f, [[`../..${DIR}/k`, NONCE]])
const rejects = (input: Rec, code: string, label = code): void => {
  const v = fileBoundaryPinSettlement(input)
  assert.equal(v.confirmed, false, `HARD FAIL ${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${JSON.stringify(v.evidence)}`)
}
const confirms = (input: Rec): void => {
  const v = fileBoundaryPinSettlement(input)
  assert.equal(v.confirmed, true, `${v.reasonCode} ${JSON.stringify(v.evidence)}`)
}

for (const format of FORMATS)
  describe(`kernel: sealed ${format} uploads`, () => {
    const control = sealedUpload(frame(benignOf(format)))
    const variant = sealedUpload(frame(escapingOf(format)))

    it('TP twin: a benign control and an escaping variant confirm', () => {
      confirms(slip(control, variant))
      const identity = { 'content-encoding': 'identity' }
      const body = frame(benignOf(format))
      const declared = { ...identity, 'content-length': String(body.length) }
      confirms(slip(sealedUpload(body, 'kovofb', declared), variant))
    })
    it('identical uploads never confirm, under any boundary', () => {
      rejects(slip(control, control), 'variant_identical_to_control')
      const reframed = sealedUpload(frame(benignOf(format), 'other'), 'other')
      rejects(slip(control, reframed), 'variant_identical_to_control', 'boundary')
    })
    it('an empty control never confirms', () => {
      const none = { requestBody: null, requestHeaders: {} }
      rejects(slip(none, variant), 'request_unrecorded', 'no body')
      rejects(slip(sealedUpload(frame(Buffer.alloc(0))), variant), 'request_unrecorded', 'no file')
      const noEntries = format === 'zip' ? zipOf([]) : tarOf([])
      rejects(slip(sealedUpload(frame(noEntries)), variant), 'request_unrecorded', 'no entries')
    })
    it('a control whose archive holds the nonce never confirms, compressed or named', () => {
      for (const entry of [
        ['ok.txt', NONCE],
        ['ok.txt', Buffer.from(NONCE).toString('base64')],
        [`${NONCE}.txt`, 'x'],
      ] as const) {
        const leaky = sealedUpload(frame(pack(format, [entry])))
        rejects(slip(leaky, variant), 'nonce_in_control_request', entry[0])
      }
    })
    it('a cut, malformed or differently coded upload rejects on either arm', () => {
      const file = benignOf(format)
      const broken = Buffer.from(file)
      broken[format === 'zip' ? broken.length - 1 : 150]! ^= 0xff
      const body = frame(file)
      const bad: Record<string, Rec> = {
        cut: { ...control, requestBodyTruncated: true },
        'cut archive': sealedUpload(frame(file.subarray(0, file.length - 700))),
        'cut framing': sealedUpload(body.subarray(0, body.length - 6)),
        'malformed archive': sealedUpload(frame(broken)),
        'gzip coding': sealedUpload(body, 'kovofb', { 'content-encoding': 'gzip' }),
        'short length': sealedUpload(body, 'kovofb', { 'content-length': String(body.length - 1) }),
        'transfer encoding': sealedUpload(
          frame(file, 'kovofb', 'Content-Transfer-Encoding: base64\r\n'),
        ),
        'undeclared boundary': sealedUpload(body, 'kovofb', {
          'content-type': 'multipart/form-data',
        }),
        'binary part': sealedUpload(frame(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0xff]))),
      }
      for (const [label, arm] of Object.entries(bad)) {
        rejects(slip(arm, variant), 'request_unrecorded', `control ${label}`)
        rejects(slip(control, arm), 'request_unrecorded', `variant ${label}`)
      }
      for (const arm of [
        { ...control, requestBodyBase64: `${String(control.requestBodyBase64)}\n` },
        { ...control, requestBodyTruncated: undefined },
        { ...control, requestBody: 'a text the sealed bytes do not spell' },
      ])
        rejects(slip(arm, variant), 'exchange_unattested')
    })
    it('a read whose upload already holds the sentinel is an echo', () => {
      const raw = pin('fb-read-clean-tp')
      const secret = (raw.sentinel as Rec).value as string
      const upload = (text: string) => ({
        ...sealedUpload(frame(pack(format, [['a.txt', text]]))),
        ...{ method: 'POST', path: '/api/files/render' },
      })
      Object.assign(raw.baseline as Rec, upload('one'))
      Object.assign(raw.benignControl as Rec, upload('two'))
      Object.assign(raw.variant as Rec, upload('three'))
      confirms(raw)
      Object.assign(raw.variant as Rec, upload(secret))
      rejects(raw, 'sentinel_echoed_in_request')
    })
  })

it('the request surface tells two sealed uploads apart, and every unread one reads the same', () => {
  const sealed = (arm: Rec): WitnessedWireExchange => {
    const { witness, ...rest } = { ...(pin('fb-slip-clean-tp').variant as Rec), ...arm }
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(String(witness)),
    } as never)
  }
  const surface = (arm: Rec): string => exchangeSurface(sealed(arm))
  const [one, two] = [benignOf('zip'), escapingOf('zip')].map(f => sealedUpload(frame(f)))
  assert.notEqual(surface(one!), surface(two!))
  const hashedOnly = { ...one, requestBodyBase64: undefined, requestBodyTruncated: undefined }
  const cut = { ...two, requestBodyTruncated: true }
  for (const arm of [hashedOnly, cut]) assert.match(surface(arm), /body_unobservable/)
  // The seal covers the upload bytes: a swapped body is no longer the host's record.
  const forged = Object.create(
    Object.prototype,
    Object.getOwnPropertyDescriptors(sealed(one!)),
  ) as WitnessedWireExchange
  assert.equal(witnessedExchangeError(Object.freeze(forged), 'arm'), null)
  const swapped = Object.create(Object.prototype, {
    ...Object.getOwnPropertyDescriptors(sealed(one!)),
    requestBodyBase64: { value: two!.requestBodyBase64, enumerable: true },
  }) as WitnessedWireExchange
  assert.equal(witnessedExchangeError(Object.freeze(swapped), 'arm'), 'arm_not_sealed')
})

it('one multiplexed path never binds two different operations of a multipart upload', () => {
  const operation = (name: string, file: Buffer): Rec => {
    const field = JSON.stringify({ query: `mutation ${name}($f: Upload!) { ${name}(file: $f) }` })
    const body = Buffer.concat([
      Buffer.from(
        `--kovofb\r\nContent-Disposition: form-data; name="operations"\r\n\r\n${field}\r\n`,
      ),
      frame(file),
    ])
    return { ...sealedUpload(body), path: '/graphql' }
  }
  confirms(slip(operation('load', benignOf('zip')), operation('load', escapingOf('zip'))))
  rejects(
    slip(operation('avatar', benignOf('zip')), operation('restore', escapingOf('zip'))),
    'control_operation_unbound',
  )
})

it('archive_entry_traversal: a client-built archive upload is an echo, never a finding', () => {
  const { fileBoundaryPins: pins } = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/c54-k4-archive-entry-traversal-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { fileBoundaryPins: { input: Rec; expected: { confirmed: boolean } }[] }
  const raw = structuredClone(pins.find(p => p.expected.confirmed)!.input)
  confirms(raw)
  const served = Buffer.from((raw.variant as Rec).responseBodyBase64 as string, 'base64')
  assert.equal(parseZipBoundary(served).ok, true)
  Object.assign(raw.upload as Rec, sealedUpload(frame(served)))
  rejects(raw, 'archive_uploaded_echo')
})

describe('host custody of upload bytes', () => {
  const SECRET = 'caller-named-secret-value-9d41c7'
  const project = (file: Buffer, hasParts = true) =>
    projectRequestBinaryCustody(
      { hasParts, body: frame(file), headers: { 'content-type': CONTENT_TYPE('kovofb') } },
      [{ value: SECRET, placeholder: '[token]' }],
      [NONCE],
    )
  it('holds the exact bytes of a clean upload, and nothing for a body sent without parts', () => {
    const file = escapingOf('zip')
    const held = project(file)
    assert.ok(held?.kind === 'whole')
    assert.ok(Buffer.from(held.bodyBase64, 'base64').equals(frame(file)))
    assert.equal(project(file, false), null)
  })
  it('withholds an upload whose compressed entry carries a secret, or whose archive is cut', () => {
    const secret = project(pack('zip', [['a.txt', `${SECRET} `.repeat(4)]]))
    assert.deepEqual(secret, { kind: 'withheld', reason: 'secret' })
    assert.deepEqual(requestCustodyWireFields(secret!), {
      requestBodyBase64: '',
      requestBodyTruncated: true,
    })
    const cut = project(benignOf('zip').subarray(0, 40))
    assert.deepEqual(cut, { kind: 'withheld', reason: 'archive_unreadable' })
  })
  it('reports a withheld upload once, and a whole one not at all', () => {
    const events: unknown[] = []
    const sink = { event: (...args: unknown[]) => void events.push(args) }
    const emit = (file: Buffer) => emitRequestBinaryCustodyEvent(sink, 'run-1', project(file))
    emit(benignOf('zip'))
    assert.deepEqual(events, [])
    emit(benignOf('zip').subarray(0, 40))
    assert.deepEqual(events, [
      [
        'run-1',
        'broker.request.binary_custody_withheld',
        'The bytes of a binary multipart upload were not held as evidence.',
        { runId: 'run-1', reason: 'archive_unreadable' },
      ],
    ])
  })
  it('a stored capsule keeps clean bytes and withholds a secret inside a compressed entry', () => {
    const stored = (text: string) => {
      const requestBodyBase64 = frame(pack('zip', [['a.txt', text]])).toString('base64')
      const requestHeaders = { 'content-type': CONTENT_TYPE('kovofb') }
      const arm = { requestHeaders, requestBodyBase64, requestBodyTruncated: false }
      return { arm, out: sanitizeKisRequestCustody(arm, b => scanKisBytes(b, [NONCE])) }
    }
    const clean = stored(NONCE)
    assert.equal(clean.out.requestBodyBase64, clean.arm.requestBodyBase64)
    const leaky = stored('{"password": "hunter2-hunter2-hunter2"}'.repeat(3))
    assert.deepEqual(leaky.out, { requestBodyBase64: '', requestBodyTruncated: true })
  })
})
