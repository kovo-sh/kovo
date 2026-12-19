// @kernel @fixes R3-05
/**
 * Stream W4-A3 (Wave 4-A final Tier-A demotion, `D1=A` / `D6=B`):
 *   1. Pure `signed_url_mint` oracle (`src/server/kernel/support/signed-url-*.ts`) fails closed on benign
 *      multi-folder presigns, persona/origin/route/status gate violations, identical signatures, redacted
 *      request planes and non-auth-denied write-mint controls — deterministically.
 *   2. Pure structural comparison (`kernel/support/structural-diff.ts::assessStructuralDifferential`) never lets
 *      rotating per-request tokens fake a differential (the worker-digest wrappers were prod-dead and deleted by
 *      BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF).
 *   3. Pure boolean-pair mint (`kernel/support/boolean-pair.ts`) only mints through the kernel oracle seam.
 *   4. (retired: the prod-dead composite script verdict core was deleted by BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR.)
 *   5. Governance: the 4 demoted runners (verify-rpc, verify-support, verify-runner, agent-script-proof) are
 *      outside `scripts/kernel-manifest.json`, their old paths are pure D3=A `export *` shims recorded in the
 *      W4 move ledger with valid AST fingerprints, and the new kernel modules are pure, small manifest members.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { responseSimilarity } from '../src/server/core/text/response-similarity.ts'
import {
  isUnauthenticatedExchange,
  normalizeOriginKey,
  stableCanonicalJson,
} from '../src/server/kernel/support/signed-url-exchange.ts'
import { assessSignedUrlMintDifferential, type SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-mint.ts'
import { parseSignedCloudUrl } from '../src/server/kernel/support/signed-url-parse.ts'
import { assessStructuralDifferential, type StructuralRead } from '../src/server/kernel/support/structural-diff.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_CASE = 'tests/parity/corpus/arch-w4a3-final-runners-demotion-fp.json'

/** New pure modules that must be R3-05 manifest members. */
const NEW_PURE_KERNEL_FILES = [
  'src/server/kernel/support/signed-url-mint.ts',
  'src/server/kernel/support/signed-url-traversal.ts',
  'src/server/kernel/support/signed-url-exchange.ts',
  'src/server/kernel/support/signed-url-parse.ts',
  'src/server/kernel/support/structural-diff.ts',
  'src/server/kernel/support/boolean-pair.ts',
] as const

/**
 * Files that left the manifest (historical covers stay valid): prod-dead verdict cores deleted outright
 * (BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR), and the discovery-shared core similarity primitive whose only kernel
 * caller (`structuralDiffNormalized`) was deleted by BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF.
 */
const DELETED_KERNEL_FILES: ReadonlySet<string> = new Set([
  'src/server/kernel/receipts/composite-script.ts',
  'src/server/kernel/receipts/script-replay.ts',
  'src/server/core/text/response-similarity.ts',
])

// ---------------------------------------------------------------------------
// 1. signed_url_mint oracle
// ---------------------------------------------------------------------------

interface CorpusExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[]; classes: string[] }
  personas: Array<{ handle: string; headerName: string; headerValue: string }>
  exchanges: CorpusExchange[]
}

const corpusCase = JSON.parse(readFileSync(join(REPO_ROOT, CORPUS_CASE), 'utf8')) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4400'

function toSignedUrlExchange(id: string, overrides: Partial<SignedUrlMintExchange> = {}): SignedUrlMintExchange {
  const ex = corpusCase.exchanges.find(e => e.id === id)!
  const persona = corpusCase.personas.find(p => p.handle === ex.persona)
  return {
    exchangeId: ex.id,
    origin: ORIGIN,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actorHandle: ex.persona,
    requestHeaders: persona ? { [persona.headerName]: persona.headerValue } : {},
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...overrides,
  }
}

const presignControl = (o: Partial<SignedUrlMintExchange> = {}) => toSignedUrlExchange('w4a3_ctl_presign', o)
const presignProbe = (o: Partial<SignedUrlMintExchange> = {}) => toSignedUrlExchange('w4a3_prb_presign', o)

test('W4-A3.1: benign multi-folder presign (no traversal construct) is rejected by the kernel key_traversal scan', () => {
  const res = assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe() })
  assert.equal(res.confirmed, false)
  assert.equal(res.variant, null)
  assert.equal(res.rejectedBy, 'signed_url_no_traversal_input')
  assert.deepEqual(res.missingEvidence, ['traversal_or_separator_input'])
  // Pure + deterministic: identical inputs yield an identical assessment.
  assert.deepEqual(assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe() }), res)
  assert.deepEqual(
    assessSignedUrlMintDifferential({ control: presignControl(), probe: presignProbe(), variant: 'key_traversal' }),
    res,
  )
})

test('W4-A3.1: signed_url_mint gate violations fail closed before any variant evaluation', () => {
  const reject = (input: Parameters<typeof assessSignedUrlMintDifferential>[0]) => {
    const res = assessSignedUrlMintDifferential(input)
    assert.equal(res.confirmed, false)
    return res.rejectedBy
  }
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ origin: 'http://127.0.0.1:4401' }) }), 'signed_url_origin_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ method: 'POST' }) }), 'signed_url_method_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ pathAndQuery: '/api/v1/files/other?folder=invoices' }) }), 'signed_url_route_mismatch')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ status: 500 }) }), 'signed_url_probe_not_2xx')
  assert.equal(reject({ control: presignControl(), probe: presignProbe({ responseBody: '{"url":"https://example.invalid/x"}' }) }), 'signed_url_missing_or_invalid')
  assert.equal(
    reject({ control: presignControl({ requestHeaders: { authorization: '[redacted:cap:parity]' } }), probe: presignProbe() }),
    'redacted_request_plane',
  )
})

test('W4-A3.1: key_traversal requires the same persona, distinct inputs and distinct server signatures', () => {
  const reject = (control: SignedUrlMintExchange, probe: SignedUrlMintExchange) => {
    const res = assessSignedUrlMintDifferential({ control, probe })
    assert.equal(res.confirmed, false)
    return res.rejectedBy
  }
  assert.equal(reject(presignControl(), presignProbe({ actorHandle: 'viewer_b' })), 'signed_url_persona_mismatch')
  assert.equal(reject(presignControl(), presignProbe({ pathAndQuery: presignControl().pathAndQuery })), 'signed_url_identical_request')
  assert.equal(reject(presignControl(), presignProbe({ responseBody: presignControl().responseBody })), 'signed_url_identical_signature')
})

test('W4-A3.1: unauth_write_mint rejects a validation-error (non 401/403) negative control', () => {
  const anon = { actorHandle: null, requestHeaders: {} }
  const res = assessSignedUrlMintDifferential({
    control: presignControl({ ...anon, status: 422, responseBody: '{"error":"name_required"}' }),
    probe: presignProbe({ ...anon, pathAndQuery: presignControl().pathAndQuery }),
  })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'signed_url_control_not_auth_denied')
  assert.equal(
    assessSignedUrlMintDifferential({
      control: presignControl({ ...anon, status: 404 }),
      probe: presignProbe(anon),
      variant: 'key_traversal',
    }).rejectedBy,
    'signed_url_control_invalid',
  )
})

const hexSig = (seed: string) => createHash('sha256').update(seed).digest('hex').repeat(2)
/** Same-persona presign probe whose signed URL lands in `dir` with a distinct server signature. */
const presignAt = (folder: string, dir: string, seed: string, o: Partial<SignedUrlMintExchange> = {}) =>
  presignProbe({
    pathAndQuery: `/api/v1/files/presign?folder=${folder}&name=q3-report.csv`,
    responseBody: presignControl()
      .responseBody!.replace('/reports/', `/${dir}/`)
      .replace(/X-Goog-Signature=[0-9a-f]+/, `X-Goog-Signature=${hexSig(seed)}`),
    ...o,
  })

test('BLK-P0 clean twin: a benign in-prefix subfolder (reports -> reports/2024) never confirms key_traversal', () => {
  for (const folder of ['reports%2F2024', 'reports/2024']) {
    const res = assessSignedUrlMintDifferential({ control: presignControl(), probe: presignAt(folder, 'reports/2024', folder) })
    assert.equal(res.confirmed, false, `in-prefix subfolder ${folder} must not confirm`)
    assert.equal(res.rejectedBy, 'signed_url_no_prefix_escape')
  }
  // Vulnerable twin: the server re-signs a path outside the control prefix -> confirms as a parent-prefix escape.
  const escProbe = presignAt('reports%2F..%2Finvoices', 'invoices', 'esc')
  const vuln = assessSignedUrlMintDifferential({ control: presignControl(), probe: escProbe })
  assert.equal(vuln.confirmed, true, vuln.reason)
  assert.equal(vuln.evidence.escapeKind, 'parent_prefix_escape')
})

test('BLK-P0: a supplied but unusable in-prefix ablation arm fails closed instead of being skipped', () => {
  const control = presignControl()
  const probe = presignAt('reports%2F..%2Finvoices', 'invoices', 'esc')
  const ok = assessSignedUrlMintDifferential({ control, probe, ablation: presignAt('reports%2F2024', 'reports/2024', 'abl') })
  assert.equal(ok.confirmed, true, ok.reason)
  assert.equal(ok.evidence.ablationVerifiedInPrefix, true)
  for (const ablation of [
    presignAt('reports%2F2024', 'reports/2024', 'abl', { status: 500 }),
    presignAt('reports%2F2024', 'reports/2024', 'abl', { responseBody: '{"ok":true}' }),
  ]) {
    const res = assessSignedUrlMintDifferential({ control, probe, ablation })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'signed_url_ablation_unusable')
  }
})

const SAS_WRITE_URL =
  'https://kovoparity.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw' +
  `&sig=${createHash('sha256').update('sas').digest('base64url')}`
/** GCS v4 read URL (SignedHeaders=host only): carries no write capability of its own. */
const gcsReadUrl = () => (JSON.parse(presignControl().responseBody!) as { url: string }).url
const unauthMint = (requestBodies: [string, string], mintedUrl: string) =>
  assessSignedUrlMintDifferential({
    control: presignControl({
      method: 'POST', pathAndQuery: '/api/v1/files/upload-url', actorHandle: null, requestHeaders: {}, status: 401,
      requestBody: requestBodies[0], responseBody: '{"error":"authentication required"}',
    }),
    probe: presignProbe({
      method: 'POST', pathAndQuery: '/api/v1/files/upload-url', actorHandle: null, requestHeaders: {}, status: 200,
      requestBody: requestBodies[1], responseBody: JSON.stringify({ url: mintedUrl }),
    }),
  })

test('BLK-P0: unauth_write_mint body parity fails closed past the canonicalization depth ceiling (no deep-subtree collapse)', () => {
  const deep = (leaf: string) => JSON.stringify(Array.from({ length: 10 }).reduce<unknown>(acc => ({ n: acc }), { leaf }))
  assert.equal(stableCanonicalJson(JSON.parse(deep('a'))), null)
  const res = unauthMint([deep('a'), deep('b')], SAS_WRITE_URL)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'signed_url_control_body_mismatch')
  // Identical deep bodies are still un-canonicalizable -> fail closed; a shallow same-body twin confirms.
  assert.equal(unauthMint([deep('a'), deep('a')], SAS_WRITE_URL).rejectedBy, 'signed_url_control_body_mismatch')
  const shallow = unauthMint(['{"filename":"report.json"}', '{"filename":"report.json"}'], SAS_WRITE_URL)
  assert.equal(shallow.confirmed, true, shallow.reason)
})

test('BLK-P0: a route name is never write-capability evidence for a read-only minted URL', () => {
  const body: [string, string] = ['{"filename":"report.json"}', '{"filename":"report.json"}']
  const readOnly = unauthMint(body, gcsReadUrl())
  assert.equal(readOnly.confirmed, false)
  assert.equal(readOnly.rejectedBy, 'signed_url_not_write_capable')
  assert.equal(unauthMint(body, SAS_WRITE_URL).confirmed, true)
})

// ---------------------------------------------------------------------------
// 2. structural comparison + worker digests
// ---------------------------------------------------------------------------

/** C60: an offline sealed snapshot of differential reads (send order = position; each body a whole raw-wire response). */
const sealedReads = (
  arms: ReadonlyArray<readonly ['control' | 'variant', string]>,
): readonly [EvidenceView, StructuralRead[]] => {
  const epoch = { id: 'structural-reads' }
  const view = sealOfflineSnapshotForTests(arms.map(([, text], i) => ({
    exchangeId: `read-${i}`, epoch, seq: i + 1, sent: null, done: null, target: '/', status: 200,
    responseBody: { kind: 'raw_wire', text, wireBytes: Buffer.byteLength(text), declaredBytes: null, captureTruncated: false },
  })))
  return [view, arms.map(([arm], i) => ({ arm, ref: view.ref(`read-${i}`) as AttestedExchangeRef }))]
}
/** Host send-order reads (position) for the drift-masked structural differential. */
const seqReads = (...arms: ReadonlyArray<readonly ['control' | 'variant', string]>) => sealedReads(arms)

test('W4-A3.2: rotating request ids / timestamps never fake a structural differential', () => {
  const bodies = ['w4a3_sd_ctl_1', 'w4a3_sd_var_1', 'w4a3_sd_ctl_2', 'w4a3_sd_var_2']
    .map(id => corpusCase.exchanges.find(e => e.id === id)!.body)
  const reads = seqReads(['control', bodies[0]!], ['variant', bodies[1]!], ['variant', bodies[3]!], ['control', bodies[2]!])
  const assessed = assessStructuralDifferential(...reads)
  assert.equal(assessed.kind, 'compared')
  assert.equal(assessed.kind === 'compared' && assessed.normalizedEqual, true, 'rotating values sit in drift slots')
  assert.deepEqual(assessed.kind === 'compared' && assessed.delta, [], 'no evidence token survives drift masking')
  assert.equal(assessStructuralDifferential(...seqReads()).kind, 'insufficient_reads', 'empty arms fail closed')
})

test('W4-A3.2: a stable real field delta is a compared, non-equal differential with evidence tokens', () => {
  const ctl = '{"plan":"basic","owner":"alice"}'
  const vrt = '{"plan":"enterprise","owner":"alice"}'
  const res = assessStructuralDifferential(...seqReads(['control', ctl], ['variant', vrt], ['variant', vrt], ['control', ctl]))
  assert.equal(res.kind, 'compared')
  if (res.kind !== 'compared') return
  assert.equal(res.normalizedEqual, false)
  assert.ok(res.delta.length > 0 && res.similarity < 1)
})

test('W4-A3.5: the W4-A3 FP parity case is a rejecting case covering every new live kernel module', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(corpusCase.id, 'arch-w4a3-final-runners-demotion-fp')
  assert.equal(corpusCase.side, 'fp')
  assert.deepEqual(corpusCase.expected, { confirmed: false })
  for (const f of corpusCase.covers.files) {
    assert.equal(manifest.files.has(f) || DELETED_KERNEL_FILES.has(f), true, `covers.files entry ${f} must be a live manifest member`)
  }
  for (const f of NEW_PURE_KERNEL_FILES) assert.ok(corpusCase.covers.files.includes(f), `corpus case must cover ${f}`)
})

// ---------------------------------------------------------------------------
// 6. R3-05 Independent Cross-Family Adversarial Review Hardening (Neon)
// ---------------------------------------------------------------------------

test('W4-A3.6 (R3-05 review): signed-url oracle rejects opaque/non-HTTP origins, userinfo/port smuggling, and wire-authenticated probes', () => {
  // Opaque 'null' origins (data:, file:, javascript:) and userinfo/unparseable origins must never match.
  assert.equal(normalizeOriginKey('data:text/html,a'), '')
  assert.equal(normalizeOriginKey('file:///etc/passwd'), '')
  assert.equal(normalizeOriginKey('null'), '')
  assert.equal(normalizeOriginKey('not-a-url'), '')
  assert.equal(normalizeOriginKey('https://evil.invalid@target.example.test'), '')
  assert.equal(normalizeOriginKey('https://Target.Example.Test:443/'), 'https://target.example.test')

  const opaqueRes = assessSignedUrlMintDifferential({
    control: presignControl({ origin: 'data:text/html,ctl' }),
    probe: presignProbe({ origin: 'file:///prb' }),
  })
  assert.equal(opaqueRes.confirmed, false)
  assert.equal(opaqueRes.rejectedBy, 'signed_url_origin_mismatch')

  // Userinfo and non-default ports in cloud signed URLs must fail closed in parseSignedCloudUrl.
  const sig = '8b9c0f23456789abcdef0123456789abcdef0123456789abcdef0123454d7e1a'
  const baseQuery = `?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${sig}`
  assert.equal(parseSignedCloudUrl(`https://spoof@kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`), null)
  assert.equal(parseSignedCloudUrl(`https://u:p@kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`), null)
  assert.equal(parseSignedCloudUrl(`https://kovo-neon-w4a3.storage.googleapis.com:8443/secrets/q4.csv${baseQuery}`), null)
  assert.ok(parseSignedCloudUrl(`https://kovo-neon-w4a3.storage.googleapis.com/secrets/q4.csv${baseQuery}`))

  // Wire-provenance authenticated probe (e.g. explicit_header / personaHandle / session) must fail Variant B.
  const authedProbe: SignedUrlMintExchange = presignProbe({
    actorHandle: null,
    requestHeaders: {},
    wireCredentialProvenance: {
      authenticated: true,
      source: 'explicit_header',
      sources: ['explicit_header'],
      personaHandle: null,
      session: null,
      vaultHeaderNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
    },
  })
  assert.equal(isUnauthenticatedExchange(authedProbe), false)
  assert.equal(
    isUnauthenticatedExchange(presignProbe({
      actorHandle: null,
      requestHeaders: {},
      wireCredentialProvenance: {
        authenticated: false,
        source: 'none',
        sources: [],
        personaHandle: 'admin',
        session: null,
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
      },
    })),
    false,
  )
  assert.equal(
    isUnauthenticatedExchange(presignProbe({
      actorHandle: null,
      requestHeaders: {},
      wireCredentialProvenance: {
        authenticated: false,
        source: 'none',
        sources: [],
        personaHandle: null,
        session: 'anon-session-bucket',
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
      },
    })),
    true,
    'anonymous session bucket ID without credentials remains unauthenticated',
  )
  assert.equal(stableCanonicalJson({ b: 1, a: undefined, c: [1, undefined] }), '{"b":1,"c":[1,null]}')

  // Exercise the independent Neon FP bypass corpus case directly.
  const neonCorpus = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests/parity/corpus/w4a3-final-runners-neon-fp.json'), 'utf8'),
  ) as CorpusCase
  assert.equal(neonCorpus.side, 'fp')
  assert.deepEqual(neonCorpus.expected, { confirmed: false })
  const neonCtl = neonCorpus.exchanges.find(e => e.id === 'w4a3_neon_ctl_presign')!
  const neonPrb = neonCorpus.exchanges.find(e => e.id === 'w4a3_neon_prb_presign')!
  const neonRes = assessSignedUrlMintDifferential({
    control: {
      origin: ORIGIN,
      method: neonCtl.method,
      pathAndQuery: neonCtl.pathAndQuery,
      status: neonCtl.status,
      actorHandle: neonCtl.persona,
      responseHeaders: neonCtl.responseHeaders,
      responseBody: neonCtl.body,
    },
    probe: {
      origin: ORIGIN,
      method: neonPrb.method,
      pathAndQuery: neonPrb.pathAndQuery,
      status: neonPrb.status,
      actorHandle: neonPrb.persona,
      responseHeaders: neonPrb.responseHeaders,
      responseBody: neonPrb.body,
    },
  })
  assert.equal(neonRes.confirmed, false)
  assert.equal(neonRes.rejectedBy, 'signed_url_missing_or_invalid')
})

test('W4-A3.6 (R3-05 review): structural-diff and response-similarity stay sound on prototype keys and fail closed on single reads', () => {
  const ctl = '{"__proto__":"a","constructor":"b","plan":"basic"}'
  const vrt = '{"__proto__":"a","constructor":"b","plan":"enterprise"}'
  const twin = assessStructuralDifferential(...seqReads(['control', ctl], ['variant', vrt], ['variant', vrt], ['control', ctl]))
  assert.equal(twin.kind === 'compared' && !twin.normalizedEqual && twin.delta.length > 0, true, 'the twin confirms')
  const same = assessStructuralDifferential(...seqReads(['control', ctl], ['variant', ctl], ['variant', ctl], ['control', ctl]))
  assert.equal(same.kind === 'compared' && same.normalizedEqual && same.delta.length === 0, true, 'identical arms never differ')
  assert.equal(assessStructuralDifferential(...seqReads(['control', ctl], ['variant', vrt])).kind, 'insufficient_reads')
  assert.equal(Number.isFinite(responseSimilarity('__proto__ constructor toString', 'constructor valueOf')), true)
})
