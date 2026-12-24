/**
 * W0-A lossless `WireBodyCustody` (`text | bytes | withheld | absent`) and KIS binary custody sanitization.
 *
 * - Seal FP bypass pin: a COMPLETE non-UTF-8 body whose recorded text is the broker's lossy U+FFFD decode (no
 *   `Content-Length`) must never read as a complete raw-wire body; text the held bytes re-encode exactly still does.
 * - `withheld` (a cut prefix) frames its text as a capture cut; malformed custody is rejected by the seal.
 * - KIS: clean bytes (archives included) stay byte-identical; a secret in the raw bytes OR inside a deflated ZIP / gzip /
 *   tar member withholds the bytes instead of rewriting them (no CRC corruption, no leaked member secret); an
 *   unparseable ZIP withholds too (fail closed); `kis-sanitize.ts` never rewrites fact bytes (withheld instead).
 * - Sidecar: a 2-4 MiB binary (custody base64 + a raw byte value) persists as `kis-cas/v3` under the capsule ceiling
 *   (each byte value as ONE SHA-256 `blob` body: canonical base64) and replays byte-identically; a tampered or
 *   non-canonical blob refuses the whole capsule. Broker / archival / kernel-leaf pins:
 *   `wire-byte-custody-archival-and-leaves.test.ts`.
 */
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'
import { describe, it } from 'node:test'
import {
  sealLiveEvidenceView,
  witnessedBodyCustody,
} from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import {
  custodyTextRead,
  decodeWireBodyCustody,
} from '../src/server/kernel/evidence-view/wire-body-custody.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { sanitizeKisBinaryCustody } from '../src/server/verify/replay/kis-binary-custody.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { createHash } from 'node:crypto'
import { KIS_SNAPSHOT_JSON_CEILING } from '../src/server/run-safety-budgets.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  type KernelInputSnapshotV1,
  type KisStoreLike,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const epoch = { id: 'round-w0a' }
/** Non-UTF-8 octets around an ASCII run: the broker's WHATWG decode turns each ill-formed octet into U+FFFD. */
const RAW = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a, 0x6f, 0x6b, 0xff])
const LOSSY_TEXT = RAW.toString('utf8')

const witnessed = (id: string, seq: number, over: Partial<WitnessedWireExchange>) =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/files/report',
    status: 200,
    principal: 'alice',
    requestHeaders: { accept: '*/*' },
    responseHeaders: { 'content-type': 'application/octet-stream' },
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 1,
    ...over,
  })

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref for ${id}: ${ref.suffix}`)
  return ref
}

const viewOf = (...exchanges: WitnessedWireExchange[]): EvidenceView =>
  sealLiveEvidenceView({ kind: 'witnessed_exchanges', epoch, custody: 'live_custody', exchanges })

describe('WireBodyCustody seal (seal.ts witnessed adapter)', () => {
  it('FP bypass pin: complete bytes + lossy decoded text never read as a complete raw-wire body', () => {
    assert.notEqual(Buffer.byteLength(LOSSY_TEXT), RAW.length)
    const ex = witnessed('bin-lossy', 1, {
      responseBody: LOSSY_TEXT,
      responseBodyBase64: RAW.toString('base64'),
      responseBodyTruncated: false,
    })
    assert.equal(witnessedExchangeError(ex, 'exchange'), null)
    assert.equal(witnessedBodyCustody(ex)?.kind, 'bytes')
    const view = viewOf(ex)
    const ref = refOf(view, 'bin-lossy')
    // R3-05: unobservable (cut, no text), never `pre_parsed_lossy` (which veto readers scan as an empty body).
    assert.deepEqual(view.envelope(ref), { kind: 'truncated', cause: 'capture_flagged' })
    assert.deepEqual(view.rawBodyText(ref, 'response'), {
      kind: 'unobserved',
      suffix: 'envelope_truncated',
    })
  })

  it('text that re-encodes to exactly the held bytes stays the complete wire body', () => {
    const text = '{"ok":true}'
    const view = viewOf(
      witnessed('bin-exact', 1, {
        responseBody: text,
        responseBodyBase64: Buffer.from(text).toString('base64'),
        responseBodyTruncated: false,
      }),
    )
    const ref = refOf(view, 'bin-exact')
    assert.deepEqual(view.envelope(ref), { kind: 'complete', wireBytes: Buffer.byteLength(text) })
  })

  it('withheld custody (cut prefix) frames its text as a capture cut; bytes-only reads cut too', () => {
    const view = viewOf(
      witnessed('cut', 1, {
        responseBody: 'partial',
        responseBodyBase64: Buffer.from('partial').toString('base64'),
        responseBodyTruncated: true,
      }),
      witnessed('withheld', 2, {
        responseBody: null,
        responseBodyBase64: '',
        responseBodyTruncated: true,
      }),
    )
    assert.deepEqual(view.envelope(refOf(view, 'cut')), {
      kind: 'truncated',
      cause: 'capture_flagged',
    })
    assert.deepEqual(view.envelope(refOf(view, 'withheld')), {
      kind: 'truncated',
      cause: 'capture_flagged',
    })
  })

  it('rejects malformed custody (non-canonical base64, missing or non-boolean cut flag)', () => {
    for (const bad of [
      { responseBodyBase64: 'e30', responseBodyTruncated: false },
      { responseBodyBase64: 'e30=' },
      { responseBodyTruncated: false },
      { responseBodyBase64: 'e30=', responseBodyTruncated: 'no' as unknown as boolean },
    ]) {
      const ex = witnessed('bad', 1, { responseBody: '{}', ...bad })
      assert.equal(witnessedExchangeError(ex, 'exchange'), 'exchange_invalid_binary_custody')
      assert.equal(witnessedBodyCustody(ex), null)
    }
  })

  it('decodes every custody kind and serves text only when it is the wire body', () => {
    assert.deepEqual(decodeWireBodyCustody(undefined, undefined, undefined), { kind: 'absent' })
    assert.deepEqual(custodyTextRead({ kind: 'absent' }), { kind: 'absent' })
    assert.deepEqual(custodyTextRead({ kind: 'text', text: 'a' }), {
      kind: 'text',
      text: 'a',
      cut: false,
    })
    assert.deepEqual(
      custodyTextRead({ kind: 'bytes', base64: RAW.toString('base64'), text: null }),
      { kind: 'lossy' },
    )
    assert.deepEqual(custodyTextRead({ kind: 'withheld', text: null }), { kind: 'lossy' })
  })
})

const SECRET_ROW = Buffer.from('{"password":"hunter2hunter2"}\n')
const CLEAN_ROW = Buffer.from('id,name\n1,widget\n'.repeat(8))
const WITHHELD = { responseBodyBase64: '', responseBodyTruncated: true }

describe('KIS binary custody sanitization (kis-binary-custody.ts)', () => {
  it('keeps clean bytes and clean archives byte-identical (CRCs intact)', () => {
    const clean = zipOf([
      { name: 'a.csv', data: CLEAN_ROW, deflate: true },
      { name: 'b.csv', data: CLEAN_ROW, deflate: false },
    ])
    for (const [bytes, cut] of [
      [RAW, false],
      [clean, false],
      [clean, true],
    ] as const) {
      const b64 = bytes.toString('base64')
      assert.deepEqual(sanitizeKisBinaryCustody(b64, cut, []), {
        responseBodyBase64: b64,
        responseBodyTruncated: cut,
      })
    }
  })

  it('withholds a secret hidden inside a deflated archive member (invisible in the raw bytes)', () => {
    const zip = zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: true }])
    assert.equal(zip.includes('hunter2hunter2'), false)
    assert.deepEqual(sanitizeKisBinaryCustody(zip.toString('base64'), false, []), WITHHELD)
  })

  it('withholds a secret in the raw bytes or a stored member instead of rewriting them', () => {
    const stored = zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: false }])
    const raw = Buffer.concat([RAW, SECRET_ROW])
    for (const bytes of [stored, raw])
      assert.deepEqual(sanitizeKisBinaryCustody(bytes.toString('base64'), false, []), WITHHELD)
  })

  it('withholds an unparseable ZIP and a secret inside a gzip / tar.gz member; clean tar.gz stays verbatim', () => {
    const cutZip = zipOf([{ name: 'a.csv', data: CLEAN_ROW, deflate: true }]).subarray(0, 40)
    const tgz = (data: Buffer) => gzipSync(tarOf([{ name: 'export/rows.json', data }]))
    for (const bytes of [cutZip, gzipSync(SECRET_ROW), tgz(SECRET_ROW)]) {
      assert.equal(bytes.includes('hunter2hunter2'), false)
      assert.deepEqual(sanitizeKisBinaryCustody(bytes.toString('base64'), false, []), WITHHELD)
    }
    const clean = tgz(CLEAN_ROW).toString('base64')
    assert.deepEqual(sanitizeKisBinaryCustody(clean, false, []), {
      responseBodyBase64: clean,
      responseBodyTruncated: false,
    })
  })

  it('withholds custody missing its boolean cut flag, and is idempotent on withheld custody', () => {
    assert.deepEqual(sanitizeKisBinaryCustody(RAW.toString('base64'), undefined, []), WITHHELD)
    assert.deepEqual(sanitizeKisBinaryCustody('', true, []), WITHHELD)
  })

  it('a withheld KIS exchange re-seals as cut custody (never a complete body)', () => {
    const ex = witnessed('kis-withheld', 1, { responseBody: null, ...WITHHELD })
    assert.equal(witnessedExchangeError(ex, 'exchange'), null)
    assert.deepEqual(witnessedBodyCustody(ex), { kind: 'withheld', text: null })
  })
})

/** A minimal capsule whose one fact carries `bytes` as host binary custody AND as a raw byte value (`responseJson`). */
function binaryCapsule(bytes: Buffer): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    oracle: 'kis_binary_sidecar_fixture',
    opId: 'op-0',
    outcome: 'rejected',
    reasonCode: 'no_leak',
    failedStage: 'canary',
    facts: [
      {
        exchangeId: 'ex-0',
        seq: 0,
        origin: ORIGIN,
        method: 'GET',
        path: '/files/export',
        status: 200,
        responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
        responseJson: { rawBytes: Uint8Array.from(bytes) },
      },
    ],
    personas: [],
    claims: { probe: 'ex-0' },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'no_leak', rejectedBy: 'canary', reason: 'no leak' },
  } as unknown as KernelInputSnapshotV1
}

function saveToMemory(s: KernelInputSnapshotV1) {
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '' } as KernelInputSnapshotRow
    },
  }
  return { saved: saveKernelInputSnapshot(store, s, { runId: 'run-sidecar' }), inserts }
}

type BinaryFact = { responseBinary: { bodyBase64: string }; responseJson: { rawBytes: Uint8Array } }
/** Deterministic non-UTF-8 bytes cycling every octet value (no secret-shaped run). */
const binaryOf = (n: number): Buffer =>
  Buffer.from(Array.from({ length: n }, (_, i) => (i * 131 + (i >> 8)) & 0xff))
const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

describe('KIS > 2 MiB binary replay sidecar (kis-cas/v3 blob)', () => {
  for (const mib of [2.5, 3.75]) {
    it(`a ${mib} MiB binary persists under the capsule ceiling and replays byte-identically`, () => {
      const bytes = binaryOf(Math.round(mib * 1024 * 1024))
      const { saved, inserts } = saveToMemory(binaryCapsule(bytes))
      assert.equal(saved.saved, true, saved.saved ? '' : saved.reason)
      const [insert] = inserts
      assert.ok(Buffer.byteLength(insert!.snapshotJson) <= KIS_SNAPSHOT_JSON_CEILING)
      assert.ok(insert!.snapshotJson.includes('"$kis":"blob"'))
      // The custody base64 and the byte value share ONE content-addressed body (the canonical base64).
      const b64 = bytes.toString('base64')
      assert.deepEqual(
        insert!.exchanges.filter(e => e.body === b64).map(e => e.sha256),
        [sha256(b64)],
      )
      const read = readKernelInputSnapshot(
        insert!.snapshotJson,
        kisInsertExchangeResolver(insert!.exchanges),
      )
      assert.ok(read.ok, read.ok ? '' : read.reason)
      assert.equal(read.storage, 'v3_content_addressed')
      const fact = read.snapshot.facts[0] as unknown as BinaryFact
      assert.ok(fact.responseJson.rawBytes instanceof Uint8Array)
      assert.ok(Buffer.from(fact.responseJson.rawBytes).equals(bytes))
      assert.equal(fact.responseBinary.bodyBase64, b64)
    })
  }

  it('a tampered or non-canonical blob body refuses the whole capsule', () => {
    const { inserts } = saveToMemory(binaryCapsule(binaryOf(64 * 1024)))
    const [insert] = inserts
    const blob = insert!.exchanges.find(e =>
      insert!.snapshotJson.includes(`"$kis":"blob","sha256":"${e.sha256}"`),
    )
    assert.ok(blob)
    const tampered = (sha: string) => (sha === blob.sha256 ? `${blob.body.slice(0, -4)}AAAA` : null)
    const resolve = kisInsertExchangeResolver(insert!.exchanges)
    // Compare the reason alone: a whole-snapshot deepEqual diff of a large byte value never terminates cheaply.
    const reasonOf = (r: ReturnType<typeof readKernelInputSnapshot>) => (r.ok ? 'ok' : r.reason)
    assert.equal(
      reasonOf(readKernelInputSnapshot(insert!.snapshotJson, sha => tampered(sha) ?? resolve(sha))),
      'digest_mismatch',
    )
    // Digest-valid but non-canonical base64 (`abc` re-encodes as `abc=`) cited by the `blob` record: malformed.
    const cite = (sha: string) => `"$kis":"blob","sha256":"${sha}"`
    const json = insert!.snapshotJson.replace(cite(blob.sha256), cite(sha256('abc')))
    assert.notEqual(json, insert!.snapshotJson)
    assert.equal(
      reasonOf(
        readKernelInputSnapshot(json, sha => (sha === sha256('abc') ? 'abc' : resolve(sha))),
      ),
      'malformed_record',
    )
  })

  it('kis-sanitize withholds (never rewrites) secret-bearing fact custody and byte values', () => {
    const zip = zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: true }])
    const clean = sanitizeKernelInputSnapshot(binaryCapsule(Buffer.concat([RAW, SECRET_ROW])))
      .facts[0] as unknown as BinaryFact
    assert.deepEqual(clean.responseBinary, { bodyBase64: '', truncated: true })
    assert.equal(clean.responseJson.rawBytes.length, 0)
    const member = sanitizeKernelInputSnapshot(binaryCapsule(zip)).facts[0] as unknown as BinaryFact
    assert.deepEqual(member.responseBinary, { bodyBase64: '', truncated: true })
    const kept = sanitizeKernelInputSnapshot(binaryCapsule(RAW)).facts[0] as unknown as BinaryFact
    assert.equal(kept.responseBinary.bodyBase64, RAW.toString('base64'))
    assert.ok(Buffer.from(kept.responseJson.rawBytes).equals(RAW))
  })
})
