/**
 * C60-S6h: `file_boundary` (read / async readback / write / archive) and `signed_url_upload_policy` on the sealed
 * `EvidenceView`. Arms order only in sealed host order (legacy host-window custody: wholly unstamped rounds keep the
 * completion-seq fallback, stamped arms compare stamps, a partially stamped round never orders); bodies are the view's
 * raw-wire text (a cut response never credits an absence or a witness). Rejecting FP pin:
 * `tests/parity/corpus/r305-c60-s6h-file-boundary-straddle-order-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlUploadPolicyInput,
} from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

const CASE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r305-c60-s6h-file-boundary-straddle-order-fp.json',
)
type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly Pin[]
}

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested` sentinels / canaries / snapshots attested. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Rec
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(v as Rec).map(([k, x]) => [k, hostObjects(x)]))
}
const runFile = (raw: Rec) => evaluateFileBoundaryOracle(hostObjects(raw) as FileBoundaryInput)
const pinInput = (id: string): Rec => {
  const p = corpus.kernelPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.input)
}
const asyncSeries = (raw: Rec): Rec[] => {
  const r = raw.asyncReadback as { controlSeries: Rec[]; variantSeries: Rec[] }
  return [...r.controlSeries, ...r.variantSeries]
}

describe('C60-S6h file_boundary on EvidenceView: corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering all three migrated kernel files with TP twins per mode', () => {
    assert.equal(corpus.id, 'r305-c60-s6h-file-boundary-straddle-order-fp')
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['file-boundary.ts', 'file-boundary-async.ts', 'signed-url-upload-policy.ts'])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/oracles/${f}`), f)
    const tps = corpus.kernelPins.filter(p => p.side === 'tp' && p.expected.confirmed)
    assert.equal(new Set(tps.map(p => p.input.mode)).size, 3, 'stamped TP twin per mode')
    assert.ok(corpus.kernelPins.filter(p => p.side === 'fp').length >= 4)
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = runFile(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }
})

describe('C60-S6h file_boundary on EvidenceView: order and body custody (@kernel)', () => {
  it('an unstamped round keeps the completion-seq order; a stamped round needs strict host order', () => {
    const raw = pinInput('s6h-read-async-stamped-readback-tp')
    for (const x of [raw.baseline, raw.benignControl, raw.variant, ...asyncSeries(raw)] as Rec[]) {
      delete x.sentOrder
      delete x.doneOrder
    }
    assert.equal(runFile(raw).reasonCode, 'confirmed', 'wholly untimed transcript')
    const tie = pinInput('s6h-read-async-stamped-readback-tp')
    // The settled control readback lands exactly when the variant trigger is sent: never strictly before it.
    const cs = (tie.asyncReadback as { controlSeries: Rec[] }).controlSeries
    cs[cs.length - 1]!.doneOrder = (tie.variant as Rec).sentOrder
    assert.equal(runFile(tie).reasonCode, 'chronology_mismatch')
  })

  it('a malformed stamp is a stamp: it never falls back to completion seq', () => {
    const raw = pinInput('s6h-write-stamped-tp')
    const c = raw.benignControl as Rec
    c.doneOrder = c.sentOrder // sent >= done: invalid host order
    assert.equal(runFile(raw).reasonCode, 'chronology_mismatch')
  })

  it('two distinct round exchanges citing one signed exchange id are unsealable', () => {
    const raw = pinInput('s6h-read-async-stamped-readback-tp')
    const vs = (raw.asyncReadback as { variantSeries: Rec[] }).variantSeries
    vs[0]!.witness = vs[1]!.witness
    const v = runFile(raw)
    assert.equal(v.reasonCode, 'exchange_unattested')
    assert.equal(v.evidence.detail, 'round_unsealable')
  })

  it('a cut baseline body never credits sentinel absence; a cut witness body never credits presence', () => {
    /** The response declares one byte more than the recorded body: the view holds the envelope cut. */
    const cutBody = (x: Rec): void => {
      x.responseHeaders = {
        ...(x.responseHeaders as Rec),
        'content-length': String(Buffer.byteLength(String(x.responseBody)) + 1),
      }
    }
    const cut = pinInput('s6h-read-async-stamped-readback-tp')
    cutBody(cut.baseline as Rec)
    assert.equal(runFile(cut).reasonCode, 'sentinel_in_baseline')
    // A cut control readback may name the variant readback id: the id hand-back vetoes.
    const named = pinInput('s6h-read-async-stamped-readback-tp')
    cutBody((named.asyncReadback as { controlSeries: Rec[] }).controlSeries[0]!)
    const nv = runFile(named)
    assert.equal(nv.reasonCode, 'control_surface_mismatch')
    assert.equal(nv.evidence.detail, 'readback_id_not_from_variant')
    const lost = pinInput('s6h-read-async-stamped-readback-tp')
    const vs = (lost.asyncReadback as { variantSeries: Rec[] }).variantSeries
    cutBody(vs[vs.length - 1]!)
    assert.equal(runFile(lost).reasonCode, 'sentinel_absent_from_variant')
  })

  it('reject evidence cites sealed exchange ids, never raw custody positions', () => {
    const raw = pinInput('s6h-write-stamped-tp')
    ;(raw.benignControl as Rec).requestBody = null
    const v = runFile(raw)
    assert.equal(v.reasonCode, 'request_unrecorded')
    assert.deepEqual(Object.keys(v.evidence), ['exchangeId'])
  })
})

const SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const MINTED =
  'https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256' +
  '&X-Goog-Date=20260601T115500Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type' +
  `&X-Goog-Signature=${SIG}`
const signedUrlInput = (
  exchange: Partial<SignedUrlUploadPolicyInput['exchange']> = {},
): SignedUrlUploadPolicyInput => ({
  nowMs: NOW_MS,
  handler: {
    handlerFile: 'src/app/api/uploads/presign/route.ts',
    handlerSymbol: 'POST',
    missingSizeBoundInSource: true,
    allowedBuckets: ['demo-uploads'],
    unauthenticatedMint: true,
  },
  exchange: {
    hostWitness: createHostVerifiedExchangeWitness('ex-s6h-url', 'broker_transcript'),
    status: 200,
    persona: 'anon',
    personaPrivilege: 'anon',
    wireCredentialProvenance: {
      authenticated: false,
      source: 'none',
      sources: [],
      personaHandle: null,
      session: null,
      vaultHeaderNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
    } as never,
    requestBody: '{"filename":"report.pdf"}',
    requestHeaders: { 'content-type': 'application/json' },
    contentType: 'application/json',
    rawResponseBody: JSON.stringify({ uploadUrl: MINTED }),
    mintedMethod: 'PUT',
    mintedUrl: MINTED,
    ...exchange,
  },
})

describe('C60-S6h signed_url_upload_policy: request carrier through the shared normalizer (@kernel)', () => {
  it('the clean mint stays confirmed; a signature or URL echoed in the request body still rejects', () => {
    assert.equal(evaluateSignedUrlUploadPolicy(signedUrlInput()).confirmed, true)
    for (const requestBody of [JSON.stringify({ sig: SIG }), JSON.stringify({ url: MINTED })]) {
      const v = evaluateSignedUrlUploadPolicy(signedUrlInput({ requestBody }))
      assert.equal(v.rejectedBy, 'signed_url_reflected_from_request', requestBody.slice(0, 12))
    }
  })

  it('an echo carried only in the path or headers rejects; an absent request body reads as no body', () => {
    const inPath = signedUrlInput({ pathAndQuery: `/api/presign?echo=${SIG}`, requestBody: null })
    assert.equal(
      evaluateSignedUrlUploadPolicy(inPath).rejectedBy,
      'signed_url_reflected_from_request',
    )
    const inHeader = signedUrlInput({ requestHeaders: { 'x-sig': SIG }, requestBody: undefined })
    assert.equal(
      evaluateSignedUrlUploadPolicy(inHeader).rejectedBy,
      'signed_url_reflected_from_request',
    )
    assert.equal(
      evaluateSignedUrlUploadPolicy(signedUrlInput({ requestBody: null })).confirmed,
      true,
    )
  })
})
