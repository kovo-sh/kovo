/**
 * Cross-surface secret redaction parity (stream 16).
 *
 * One synthetic adversarial secret vector is pushed through EVERY user-facing surface that can carry finding / proof /
 * exchange text out of Kovo:
 *   1. server redactor (`redactForExport`, `redactHeaders`, `redactJsonValueForExport`) + the browser-safe shared module;
 *   2. SARIF 2.1.0 export (`buildSarifLog`);
 *   3. write-time exchange row fields (`redact` path/body, `redactHeaders` header maps);
 *   4. UI proof model (`redactSecretText`, `redactPromptText`, `redactHeaders`, `buildFindingFixPrompt`) and the
 *      cURL clipboard pipeline (`formatExchangeAsCurl` over a server-stored exchange + UI-redacted headers);
 *   5. report summary (`reportHighlights().priority.label`);
 *   6. CLI / MCP (`packages/cli/src/fix-prompt.mjs`: `redactText`, `findingDetail`, `formatFixPrompt`).
 * Each surface must emit ZERO raw secret substrings while benign values stay readable.
 *
 * Write-time contract (0. below): `redact()` — which `recordExchange()` applies to `broker_exchanges` — must KEEP
 * signed-URL query parameters (`X-Amz-Signature`, `X-Goog-Signature`, `X-Amz-Credential`, `sig`, `key`, …) verbatim,
 * because the `signed_url_mint` confirmation oracle reads the minted signature from the stored response body. Those
 * params are scrubbed only on the way OUT (`redactForExport*`, shared module, SARIF, narratives, UI, cURL, CLI).
 *
 * Every fake credential below is assembled at runtime from obviously synthetic `kovoTEST…` parts so repository
 * secret scanners never see a credential-shaped literal.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import type { Finding, ReportBody } from '../src/domain.ts'
import { formatExchangeAsCurl } from '../src/components/curl-parser.ts'
import { buildFindingFixPrompt } from '../src/components/run/views/finding-proof-model.ts'
import {
  redactHeaders as uiRedactHeaders,
  redactPromptText,
  redactSecretText,
} from '../src/components/run/views/finding-redaction.ts'
import { reportHighlights } from '../src/report-summary.ts'
import {
  redactCredentialHeaders, redactCredentialText, SECRET_QUERY_PARAM_RE, SENSITIVE_HTTP_HEADER_RE,
} from '../src/secret-redaction.ts'
import {
  maskSecretSpans, redact, redactForExport, redactHeaders, redactJsonValue, redactJsonValueForExport,
  redactProofReceiptDisplayText, redactSignedUrlQueryParams, scanSecrets,
} from '../src/server/redact.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { cpuTimed } from './helpers/cpu-time.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

interface CliFixPrompt {
  redactText: (value: unknown, opts?: { max?: number }) => string
  redactHeaders: (headers: unknown) => Record<string, string>
  findingDetail: (finding: unknown, runData: unknown, runId: string) => Record<string, unknown>
  formatFixPrompt: (detail: unknown) => string
}
// Dynamic file-URL import: the zero-dependency .mjs CLI package ships no type declarations.
const cli = await import(pathToFileURL(join(ROOT, 'packages/cli/src/fix-prompt.mjs')).href) as CliFixPrompt

// ---------------------------------------------------------------- synthetic adversarial vector

const T = 'kovoTEST'
const S = {
  bearer: `${T}bearer0a1b2c3d4e5f6g7h8`,
  basic: Buffer.from(`${T}user:${T}pass91`).toString('base64'),
  cookie: `${T}cookieSess0a1b2c3d4e5`,
  setCookie: `${T}setCookie0a1b2c3d4e5`,
  apiKeyHeader: `${T}apiKeyHdr0a1b2c3d4e5`,
  amzSigHeader: `${T}amzSigHdr0a1b2c3d4e5`,
  googSigHeader: `${T}googSigHdr0a1b2c3d4e5`,
  amzCred: `${T}AMZCRED0a1b2c3d4e5`,
  amzSigQuery: `${T}amzSigQry0a1b2c3d4e5`,
  googSigQuery: `${T}googSigQry0a1b2c3d4e5`,
  sigQuery: `${T}sigQry0a1b2c3d4e5`,
  keyQuery: `${T}keyQry0a1b2c3d4e5`,
  accessToken: `${T}accessTok0a1b2c3d4e5`,
  stripe: ['sk', 'live', `${T}0a1b2c3d4e5f6g7h8`].join('_'),
  githubPat: ['github', 'pat', `11${T}0a1b2c3d4e5f6g7h8_i9j0k1l2m3n4`].join('_'),
  ghp: ['ghp', `${T}0a1b2c3d4e5f6g7h8i9j0k1`].join('_'),
  aws: `AKIA${'KOVOTEST01234567'}`,
  google: `AIza${`Sy${T}0a1b2c3d4e5f6g7h8i9j0k1l2m3n4`.slice(0, 35)}`,
  jwt: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJrb3ZvLXRlc3QifQ', `${T}jwtSig0a1b2c3`].join('.'),
  pemBody: `MIIE${T}pemBody0a1b2c3d4e5f6g7h8`,
} as const
assert.equal(S.google.length, 39, 'synthetic Google key keeps the real 39-char shape')

const PEM = [`-----BEGIN RSA PRIVATE KEY-----`, S.pemBody, `-----END RSA PRIVATE KEY-----`].join('\n')
const SIGNED_PATH = `/upload/report.zip?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${S.amzCred}&X-Amz-Signature=${S.amzSigQuery}`
  + `&X-Goog-Signature=${S.googSigQuery}&Signature=${S.sigQuery}&key=${S.keyQuery}&access_token=${S.accessToken}&page=2&limit=20`
const HEADERS: Record<string, string> = {
  Authorization: `Bearer ${S.bearer}`,
  'Proxy-Authorization': `Basic ${S.basic}`,
  Cookie: `session=${S.cookie}`,
  'Set-Cookie': `sid=${S.setCookie}; HttpOnly`,
  'X-Api-Key': S.apiKeyHeader,
  'X-Amz-Signature': S.amzSigHeader,
  'X-Goog-Signature': S.googSigHeader,
  'Content-Type': 'application/json',
}
const VECTOR = [
  `POST https://storage.example.test${SIGNED_PATH}`,
  ...Object.entries(HEADERS).map(([k, v]) => `${k}: ${v}`),
  `Stripe ${S.stripe} · PAT ${S.githubPat} · GitHub ${S.ghp} · AWS ${S.aws} · Google ${S.google}`,
  `Leaked JWT ${S.jwt} in the response.`,
  `{"password":"${T}pw0a1b2c3","client_secret":"${T}cs0a1b2c3","note":"ok"}`,
  PEM,
  'Benign: GET /api/v1/items/42?page=2&limit=20&key_count=5&signature_algorithm=RS256 (primary_key, monkey)',
].join('\n')

const RAW_SECRETS: readonly string[] = [...Object.values(S), `${T}pw0a1b2c3`, `${T}cs0a1b2c3`]
const BENIGN: readonly string[] = ['/api/v1/items/42', 'page=2', 'limit=20', 'key_count=5', 'signature_algorithm=RS256', 'primary_key', 'monkey']

/** Signed-URL query values that write-time `redact()` must preserve for the `signed_url_mint` oracle. */
const SIGNED_URL_QUERY_SECRETS: readonly string[] = [S.amzCred, S.amzSigQuery, S.googSigQuery, S.sigQuery, S.keyQuery]

function assertNoSecrets(surface: string, value: unknown, allowed: readonly string[] = []): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  for (const secret of RAW_SECRETS) {
    if (allowed.includes(secret)) continue
    assert.equal(text.includes(secret), false, `${surface} leaked a raw secret (${secret.slice(0, 12)}…)`)
  }
  // The `kovoTEST` marker is embedded in every fake secret: any survivor is a partial leak.
  const residue = allowed.reduce((t, a) => t.replaceAll(a, ''), text)
  assert.equal(/kovoTEST|KOVOTEST/.test(residue), false, `${surface} leaked a partial secret: ${residue.match(/.{0,40}(?:kovoTEST|KOVOTEST).{0,20}/)?.[0]}`)
  return text
}

function assertBenignIntact(surface: string, text: string, benign: readonly string[] = BENIGN): void {
  for (const b of benign) assert.ok(text.includes(b), `${surface} must keep benign value ${b}`)
}

// ---------------------------------------------------------------- surfaces

describe('redaction parity: one adversarial vector, every surface', () => {
  it('0. write-time redact() keeps signed-URL query params for the signed_url_mint oracle; everything else is scrubbed', () => {
    const stored = redact(VECTOR)
    for (const sig of SIGNED_URL_QUERY_SECRETS) assert.ok(stored.includes(sig), `write-time redact must preserve signed-URL param (${sig.slice(0, 12)}…)`)
    assertBenignIntact('redact', assertNoSecrets('redact', stored, SIGNED_URL_QUERY_SECRETS))
    assert.equal(redact(redact(VECTOR)), stored, 'write-time redaction is idempotent')
    // A minted presigned URL inside a stored JSON response body survives byte-for-byte.
    const minted = JSON.stringify({ uploadUrl: `https://bucket.s3.example.test${SIGNED_PATH.replace(/&access_token=[^&]+/, '')}`, expiresIn: 900 })
    assert.equal(redact(minted), minted)
    // The same stored text is fully scrubbed on every way out.
    assertBenignIntact('redactSignedUrlQueryParams(redact)', assertNoSecrets('redactSignedUrlQueryParams(redact)', redactSignedUrlQueryParams(stored)))
    assert.equal(redactForExport(stored), redactForExport(VECTOR), 'export redaction of stored text equals export redaction of the raw text')
    // Opaque capability handles and the anon probe sentinel stay readable on export.
    assert.equal(redactSignedUrlQueryParams('/x?token=cap:cap7&sig=[redacted]&token=kovo-invalid-probe'), '/x?token=cap:cap7&sig=[redacted]&token=kovo-invalid-probe')
    assert.deepEqual(redactJsonValue({ url: SIGNED_PATH }).url.includes(S.amzSigQuery), true, 'write-time JSON redaction preserves signed-URL params')
  })

  it('1. shared browser-safe module + server redactForExport / redactHeaders / redactJsonValueForExport', () => {
    assertBenignIntact('redactCredentialText', assertNoSecrets('redactCredentialText', redactCredentialText(VECTOR)))
    assertBenignIntact('redactForExport', assertNoSecrets('redactForExport', redactForExport(VECTOR)))
    assertNoSecrets('redactCredentialHeaders', redactCredentialHeaders(HEADERS))
    const headers = assertNoSecrets('redactHeaders', redactHeaders(HEADERS))
    assert.ok(headers.includes('application/json'), 'non-sensitive header values survive')
    const json = assertNoSecrets('redactJsonValueForExport', redactJsonValueForExport({ url: `https://storage.example.test${SIGNED_PATH}`, headers: HEADERS, note: VECTOR, items: '/api/v1/items/42' }))
    assertBenignIntact('redactJsonValueForExport', json, ['/api/v1/items/42', 'page=2', 'limit=20'])
    // Idempotent: a second pass is a no-op.
    assert.equal(redactForExport(redactForExport(VECTOR)), redactForExport(VECTOR))
    assert.equal(redactCredentialText(redactCredentialText(VECTOR)), redactCredentialText(VECTOR))
  })

  it('1b. stored proof receipts: display text scrubbed, replay-critical fields untouched', () => {
    const proof = {
      verdict: 'confirmed',
      receipt: {
        receipt: { claimedDelta: `token leak ${S.jwt}`, target: { origin: 'https://api.example.test', pathAndQuery: '/api/v1/items/42' }, exchangeIds: ['ex-1'] },
        verification: { confirmed: true, rule: 'r', reason: VECTOR, observed: `{"access_token":"${S.accessToken}"}`, expected: 'denied' },
        compiledPredicate: { steps: [{ id: 'ex-1', headers: { Authorization: '[persona:user_a:secret]' } }] },
      },
    }
    const out = redactProofReceiptDisplayText(proof)
    assertNoSecrets('redactProofReceiptDisplayText', out)
    assert.deepEqual(out.receipt.compiledPredicate, proof.receipt.compiledPredicate, 'compiled Verify Fix predicate is replayed verbatim')
    assert.deepEqual(out.receipt.receipt.target, proof.receipt.receipt.target)
    assert.equal(redactProofReceiptDisplayText(null), null)
  })

  it('2. SARIF 2.1.0 export (message, endpoint, logical locations, snippets)', () => {
    const finding = {
      id: 'f-1', origin: 'https://api.example.test', title: `Signed URL leak ${S.stripe}`, status: 'confirmed', severity: 'high',
      reason: VECTOR, impact: `Attacker replays Authorization: Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat} and ${S.aws}.`,
      evidenceIds: [], scopeRevision: 1, verificationTier: 'runtime_confirmed', endpoint: SIGNED_PATH,
      codeLocations: [{ repo: 'acme/api', file: 'src/upload.ts', startLine: 3, endLine: 4, snippet: `const key = '${S.google}'\n${PEM}` }],
    }
    const sarif = buildSarifLog({
      runId: 'run-1', reportVersion: 1, goal: 'parity', capabilityTier: 2, scopeRevision: 1, goalRevision: 1,
      approvedOrigins: ['https://api.example.test'], findings: [finding as never],
    })
    const text = assertNoSecrets('buildSarifLog', sarif)
    assert.ok(text.includes('page=2') && text.includes('limit=20'), 'benign query params survive SARIF export')
  })

  it('3. write-time exchange row fields keep signed-URL params and scrub every other credential', () => {
    const row = {
      pathAndQuery: redact(SIGNED_PATH),
      reqHeaders: redactHeaders({ ...HEADERS }),
      respHeaders: redactHeaders({ 'Set-Cookie': `sid=${S.setCookie}`, 'X-Debug': S.jwt }),
      body: redact(VECTOR),
    }
    const rowText = assertNoSecrets('exchange row fields', row, SIGNED_URL_QUERY_SECRETS)
    assert.ok(row.pathAndQuery.startsWith('/upload/report.zip?') && rowText.includes('page=2'), 'route and benign params survive')
    assert.ok(row.pathAndQuery.includes(`X-Amz-Signature=${S.amzSigQuery}`), 'stored path keeps the signature for the oracle')
  })

  it('4. UI proof model: free text, prompt text, header maps, fix prompt, cURL clipboard pipeline', () => {
    assertBenignIntact('redactSecretText', assertNoSecrets('redactSecretText', redactSecretText(VECTOR)))
    assertNoSecrets('redactPromptText', redactPromptText(VECTOR))
    assert.equal(redactPromptText(redactPromptText(VECTOR)), redactPromptText(VECTOR), 'prompt redaction is idempotent')
    assert.equal(redactSecretText('Use Bearer authentication; Basic Authentication is disabled. Token expiry.'), 'Use Bearer authentication; Basic Authentication is disabled. Token expiry.', 'prose survives')
    assertNoSecrets('ui redactHeaders', uiRedactHeaders(HEADERS))
    assert.equal(uiRedactHeaders({ 'X-Amz-Signature': S.amzSigHeader }, true)['X-Amz-Signature'], S.amzSigHeader, 'explicit reveal is honored')

    const curl = [`curl -i -X POST 'https://storage.example.test${SIGNED_PATH}'`, ...Object.entries(HEADERS).map(([k, v]) => `  -H '${k}: ${v}'`), `  --data-raw '${VECTOR.split('\n').find(l => l.startsWith('{"password"'))}'`].join(' \\\n')
    const prompt = buildFindingFixPrompt(
      { id: 'f-1', title: `Signed URL leak ${S.stripe}`, reason: VECTOR, impact: `Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat}`, origin: 'https://storage.example.test', severity: 'high', cwe: 'CWE-284', status: 'confirmed' },
      { curl, claimedImpact: `token ${S.jwt}` },
    )
    assertNoSecrets('buildFindingFixPrompt', prompt)

    // `redactedCurlFor`: server-stored exchange (signed-URL params kept at write) + UI-redacted request headers;
    // `formatExchangeAsCurl` scrubs the signed-URL params on the way to the clipboard.
    const stored = { method: 'POST', origin: 'https://storage.example.test', pathAndQuery: redact(redact(SIGNED_PATH)) }
    assert.ok(stored.pathAndQuery.includes(S.amzSigQuery), 'stored exchange keeps the signature')
    const clip = formatExchangeAsCurl({ method: stored.method, origin: stored.origin, pathAndQuery: stored.pathAndQuery, reqHeaders: uiRedactHeaders(HEADERS), personaHandle: 'user_a' })
    assert.ok(assertNoSecrets('redactedCurlFor pipeline', clip).includes('page=2'))
  })

  it('5. report summary priority label', () => {
    const base: Omit<Finding, 'id' | 'title'> = { origin: 'https://api.example.test', status: 'confirmed', severity: 'critical', reason: 'r', remediation: 'fix', evidenceIds: [], scopeRevision: 1, verificationTier: 'runtime_confirmed' }
    const body = (findings: Finding[]) => ({ goal: 'g', capabilityTier: 2, scopeRevision: 1, goalRevision: 1, scope: [{ id: 'a', origin: base.origin, source: 'seed', thirdParty: false }], findings, coverage: [], gaps: [] }) as unknown as ReportBody
    const one = reportHighlights(body([{ ...base, id: 'f-1', title: `Token ${S.jwt} accepted via ?access_token=${S.accessToken}` }]))
    assert.ok(one.priority)
    assertNoSecrets('reportHighlights.priority.label (single)', one.priority.label)
    const many = reportHighlights(body([
      { ...base, id: 'f-1', title: `Key ${S.stripe} exposed` },
      { ...base, id: 'f-2', title: 'Second critical' },
    ]))
    assertNoSecrets('reportHighlights.priority.label (shared)', many.priority!.label)
    assert.equal(reportHighlights(body([{ ...base, id: 'f-3', title: 'Missing authentication on GET /api/v1/items/42' }])).priority!.label, 'Missing authentication on GET /api/v1/items/42')
  })

  it('6. CLI / MCP fix prompt (zero-dependency fix-prompt.mjs)', () => {
    assertBenignIntact('cli redactText', assertNoSecrets('cli redactText', cli.redactText(VECTOR, { max: 1e6 })))
    assertNoSecrets('cli redactHeaders', cli.redactHeaders(HEADERS))
    // Idempotent: the final whole-document pass must not mangle existing placeholders (`[redacted]]`).
    const once = cli.redactText(VECTOR, { max: 1e6 })
    assert.equal(cli.redactText(once, { max: 1e6 }), once)
    assert.equal(cli.redactText("-H 'Cookie: [persona:user_a:secret]' ?token=[redacted]"), "-H 'Cookie: [persona:user_a:secret]' ?token=[redacted]")
    const finding = {
      id: 'f-1', title: `Signed URL leak ${S.stripe}`, status: 'confirmed', severity: 'high', origin: 'https://storage.example.test',
      reason: VECTOR, impact: `Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat}.`, verification: `Replayed with ${S.jwt}`,
      category: 'upload-storage', exchangeIds: ['ex-1'], replaySpecId: 'rs-1',
      projection: { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null },
      codeLocations: [{ repo: 'acme/api', file: 'src/upload.ts', startLine: 3, endLine: 3, snippet: `const k = '${S.google}'` }],
    }
    const spec = {
      id: 'rs-1', findingId: 'f-1',
      spec: { steps: [{ id: 'probe', role: 'probe', request: { origin: 'https://storage.example.test', method: 'POST', pathAndQuery: `/reset/${S.jwt}?X-Amz-Signature=${S.amzSigQuery}`, headers: HEADERS, jsonBody: { password: `${T}pw0a1b2c3`, note: S.ghp } } }] },
      proofReceipt: {
        receipt: { target: { method: 'POST', origin: 'https://storage.example.test', pathAndQuery: `/t/${S.jwt}` } },
        verification: { confirmed: true, rule: 'r', reason: `observed ${S.aws}`, observed: JSON.stringify({ bucket: S.stripe }) },
        compositeReceipt: { chainId: 'c', hops: [{ hopId: 'h1', target: { method: 'GET', origin: 'https://storage.example.test', pathAndQuery: `/hop/${S.jwt}?sig=${S.sigQuery}` } }] },
        compositeVerification: { confirmed: true, terminalEndpoint: { method: 'GET', origin: 'https://storage.example.test', pathAndQuery: `/end/${S.jwt}` } },
      },
      lastVerificationDiff: { verdict: 'confirmed', assertionSummary: { expected: 'denied', observed: `Cookie: session=${S.cookie}` } },
    }
    const runData = { replaySpecs: [spec], exchangesSummary: [{ id: 'ex-1', method: 'POST', origin: 'https://storage.example.test', pathAndQuery: SIGNED_PATH }] }
    const detail = cli.findingDetail(finding, runData, 'run-1')
    assertNoSecrets('cli findingDetail', detail)
    const md = cli.formatFixPrompt(detail)
    assertNoSecrets('cli formatFixPrompt', md)
    assert.ok(md.includes('# Fix: ') && md.includes('## Reproduce (secrets redacted)'), 'fix prompt structure intact')
  })

  it('7. CLI whole-name matching, header set, and JWT shape stay aligned with the host shared module', () => {
    const secretParams = SECRET_QUERY_PARAM_RE.source.match(/\)\(([a-z_|-]+)\)=/)?.[1]?.split('|') ?? []
    assert.ok(secretParams.length >= 20, 'host secret query-param alternation parsed')
    for (const name of secretParams) {
      const line = `GET /x?page=2&${name}=${T}qp0a1b2c3d4`
      assertNoSecrets(`host ?${name}=`, redactCredentialText(line))
      assertNoSecrets(`cli ?${name}=`, cli.redactText(line))
    }
    // Non-secret fields that merely contain a credential-ish segment are never redacted on either surface.
    const benignNames = [
      'status_code', 'error_code', 'key_count', 'primary_key', 'signature_algorithm', 'session_count', 'auth_method', 'api_key_id',
    ]
    for (const name of benignNames) {
      const pair = `${name}=v1a2`
      for (const [surface, out] of [['host', redactCredentialText(`GET /x?${pair}`)], ['cli', cli.redactText(`GET /x?${pair}`)]] as const) {
        assert.ok(out.includes(pair), `${surface} over-redacted query param ${name}`)
      }
      assert.ok(redactCredentialText(`{"${name}":"v1a2"}`).includes('"v1a2"'), `host over-redacted JSON field ${name}`)
      assert.ok(cli.redactText(`{"${name}":"v1a2"}`).includes('"v1a2"'), `cli over-redacted JSON field ${name}`)
      assert.equal(cli.redactHeaders({ [name]: 'v1a2' })[name], 'v1a2', `cli over-redacted header ${name}`)
    }
    for (const name of ['client_secret', 'new_password', 'refresh_token', 'private_key', 'credentials']) {
      assertNoSecrets(`host JSON ${name}`, redactCredentialText(`{"${name}":"${T}jf0a1b2c3"}`))
      assertNoSecrets(`cli JSON ${name}`, cli.redactText(`{"${name}":"${T}jf0a1b2c3"}`))
    }
    // One header set drives both the header map and free-text header lines.
    const credHeaders = { 'X-Amz-Credential': `${T}hdrA0a1b2c3d4`, 'X-Goog-Credential': `${T}hdrB0a1b2c3d4` }
    assertNoSecrets('host credential headers', redactCredentialHeaders(credHeaders))
    assertNoSecrets('cli credential headers', cli.redactHeaders(credHeaders))
    assertNoSecrets('cli credential header lines', cli.redactText(Object.entries(credHeaders).map(([k, v]) => `${k}: ${v}`).join('\n')))
    // JWT shape: two-segment tokens are redacted and identifier-glued `eyJ` runs are kept, on both surfaces.
    const twoSegment = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJrb3ZvLXRlc3QifQ'].join('.')
    const glued = `ref_${twoSegment}`
    for (const [surface, redactFn] of [['host', redactCredentialText], ['cli', (v: string) => cli.redactText(v)]] as const) {
      assert.equal(redactFn(`jwt ${twoSegment} end`).includes(twoSegment), false, `${surface} kept a two-segment JWT`)
      assert.ok(redactFn(`id ${glued} end`).includes(glued), `${surface} redacted an identifier-glued eyJ run`)
    }
  })
})

describe('write-time redact() header lines follow the canonical SENSITIVE_HTTP_HEADER_RE', () => {
  // Literal names of the canonical alternation (the trailing `x-…(key|secret|salt|token)` family is covered below).
  const literalNames = SENSITIVE_HTTP_HEADER_RE.source
    .replace(/^\^\(\?:/, '')
    .split('|x-(?=')[0]!
    .split('|')
    .filter(name => /^[a-z0-9-]+$/.test(name))

  it('scrubs the whole value of every canonical header name, including set-cookie2', () => {
    for (const pinned of ['authorization', 'set-cookie2', 'www-authenticate', 'x-vault-token']) {
      assert.ok(literalNames.includes(pinned), `${pinned} missing from ${literalNames.join(',')}`)
    }
    for (const name of literalNames) {
      for (const spelled of [name, name.toUpperCase(), name.replace(/(^|-)([a-z])/g, (_m, d: string, c: string) => d + c.toUpperCase())]) {
        const line = `${spelled}: ${T}hdr0a1b2c3 second word`
        const out = redact(`GET / HTTP/1.1\n${line}\nAccept: */*`)
        assertNoSecrets(`redact header ${spelled}`, out)
        assert.equal(out.includes('second word'), false, `redact header ${spelled} leaked trailing words: ${out}`)
        assert.ok(out.includes('Accept: */*'), `redact header ${spelled} over-redacted the next line`)
      }
    }
  })

  it('scrubs multi-word values of the x-…(secret|key|token|salt) family and keeps benign headers readable', () => {
    for (const name of ['X-Internal-Secret', 'X-Webhook-Signing-Key', 'X-Service-Token']) {
      const out = redact(`${name}: ${T}two words`)
      assertNoSecrets(`redact header ${name}`, out)
      assert.equal(out.includes('words'), false, `${name} leaked a trailing word: ${out}`)
    }
    assert.equal(redact('Content-Type: text/plain; charset=utf-8'), 'Content-Type: text/plain; charset=utf-8')
    const mixed = redact(`Content-Type: text/plain Authorization: ${T}abc0a1b2c3 tail`)
    assertNoSecrets('redact mixed header line', mixed)
    assert.ok(mixed.startsWith('Content-Type: text/plain '), mixed)
  })

  it('the CLI masks the same header names in text, by the one rule it has for names', () => {
    const family = ['X-Internal-Secret', 'X-Webhook-Signing-Key', 'X-Service-Token', 'X-Forwarded-Cookie']
    for (const name of [...literalNames, ...family]) {
      const value = `${T}hdr0a1b2c3 second word`
      for (const [line, kept] of [
        [`GET / HTTP/1.1\n${name}: ${value}\nAccept: */*`, 'Accept: */*'],
        [`Content-Type: text/plain ${name}: ${value}`, 'Content-Type: text/plain '],
        [`curl -H '${name}: ${value}' https://example.test/x`, "' https://example.test/x"],
      ] as const) {
        const out = cli.redactText(line)
        assertNoSecrets(`cli text ${name}`, out)
        assert.equal(out.includes('second word'), false, `cli text ${name} leaked trailing words: ${out}`)
        assert.ok(out.includes(kept), `cli text ${name} over-redacted: ${out}`)
        assert.equal(cli.redactText(out), out, `cli text ${name} is idempotent`)
      }
      assertNoSecrets(`server text ${name}`, redact(`${name}: ${value}`))
      assertNoSecrets(`cli header map ${name}`, cli.redactHeaders({ [name]: value }))
    }
    const fields = [`password: ${T}pw0a1`, `web-1  | secret: ${T}pw0a1`, `{token: ${T}pw0a1}`, `password: "${T}pw 0a1"`]
    for (const line of [...fields, `Generated admin password: ${T}pw0a1!x`]) {
      assertNoSecrets(`cli field ${line}`, cli.redactText(line))
      assertNoSecrets(`server field ${line}`, redact(line))
    }
    assert.equal(cli.redactText("curl -H 'Cookie: ' -H 'Accept: */*'"), "curl -H 'Cookie: ' -H 'Accept: */*'")
  })

  it('ordinary lines with a colon stay readable on both sides', () => {
    for (const line of [
      'Content-Type: text/plain; charset=utf-8',
      'Key figures: 3 of 5 routes were tested',
      'Kovo stopped: the lab did not answer',
      'Kovo could not save the key: HTTP 500 from the provider',
      'error getting credentials: exec: "docker-credential-desktop": executable file not found',
      'Kovo could not check that the lab refuses forged credentials: connect ECONNREFUSED 127.0.0.1:5432',
      'Supabase PostgREST did not refuse a made-up sb_secret_ key: HTTP 200 OK',
      'primary_key: 42',
      'http://127.0.0.1:8000/x: 404',
    ]) {
      assert.equal(cli.redactText(line), line)
      assert.equal(redact(line), line)
    }
    assert.equal(cli.redactText('api_key: null'), 'api_key: null')
  })
})

describe('URL passwords, service-account keys, cut-off PEM keys and quoted cookie headers, on every surface', () => {
  const sarif = (text: string): string => {
    const finding = {
      id: 'f-1', origin: 'https://api.example.test', title: 't', status: 'confirmed', severity: 'high', reason: text, impact: 'i',
      remediation: 'r', evidenceIds: [], scopeRevision: 1, verificationTier: 'runtime_confirmed', endpoint: '/x',
    }
    const log = buildSarifLog({
      runId: 'run-1', reportVersion: 1, goal: 'parity', capabilityTier: 2, scopeRevision: 1, goalRevision: 1,
      approvedOrigins: ['https://api.example.test'], findings: [finding as never],
    })
    return JSON.stringify(log)
  }
  const textSurfaces: ReadonlyArray<readonly [string, (text: string) => string]> = [
    ['redact', text => redact(text)],
    ['redactForExport', text => redactForExport(text)],
    ['redactCredentialText', redactCredentialText],
    ['cli redactText', text => cli.redactText(text, { max: 1e7 })],
  ]
  const surfaces: typeof textSurfaces = [
    ...textSurfaces,
    ['redactJsonValue', text => redactJsonValue({ note: text }).note],
    ['redactJsonValueForExport', text => redactJsonValueForExport({ note: text }).note],
    ['redactHeaders', text => redactHeaders({ 'X-Debug': text })['X-Debug']!],
    ['maskSecretSpans', text => maskSecretSpans(text, [], false)!.text],
    ['buildSarifLog', sarif],
  ]
  const begin = (label: string): string => `-----${'BEGIN'} ${label}-----`
  const key = `MIIE${T}`.padEnd(64, 'a1B2c3D4')
  const last = `${T}Zz9`

  it('URL userinfo: the password goes; scheme, user, host, port and path stay', () => {
    const pw = `${T}pw.9!x`
    for (const [lead, tail] of [
      ['postgres://user:', '@host:5432/db'],
      ['mysql://root:', '@host/app'],
      ['redis://:', '@host:6379'],
      ['https://user:', '@host.example.test/x?page=2'],
      ['mongodb+srv://user:', '@host/app'],
      ['postgres:\\/\\/user:', '@host\\/db'],
    ] as const) {
      for (const [surface, scrub] of textSurfaces) {
        const out = scrub(`dial ${lead}${pw}${tail} refused`)
        assert.equal(out, `dial ${lead}[redacted]${tail} refused`, surface)
        assert.equal(scrub(out), out, `${surface} is idempotent`)
      }
      for (const [surface, scrub] of surfaces) assertNoSecrets(surface, scrub(`dial ${lead}${pw}${tail} refused`))
    }
    // An unescaped `@` in the password: the last one before the path ends it.
    for (const [surface, scrub] of textSurfaces) {
      assert.equal(scrub(`postgres://u:${T}@${T}@host/db`), 'postgres://u:[redacted]@host/db', surface)
    }
  })

  it('URLs without a password, placeholders and capability handles are untouched', () => {
    for (const benign of [
      'https://example.test/api?page=2',
      'https://example.test:8443/path?mail=a@b.test',
      'mailto:user@example.test',
      'https://user@example.test/path',
      'http://[::1]:8080/a@b',
      'postgres://user:[redacted]@host/db',
      'postgres://user:[persona:user_a:secret]@host/db',
      'postgres://[redacted:dsn]@host/db',
    ]) {
      for (const [surface, scrub] of textSurfaces) assert.equal(scrub(benign), benign, surface)
    }
    for (const kept of ['https://u:cap:cap7@example.test/', 'https://u:kovo-invalid-probe@example.test/']) {
      assert.equal(redact(kept), kept)
      assert.equal(redactForExport(kept), kept)
    }
  })

  it('service-account provider keys', () => {
    const token = ['sk', 'svcacct', `${T}-0a1b_2c3d`, 'e4f5'].join('-')
    for (const [surface, scrub] of surfaces) {
      const out = assertNoSecrets(surface, scrub(`provider ${token} rejected`))
      assert.equal(out.includes('svcacct'), false, `${surface} kept the key prefix`)
      assert.ok(out.includes('provider ') && out.includes(' rejected'), surface)
    }
  })

  it('a private key cut off before END is redacted through its last body line', () => {
    const cutOff = [
      ...['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'].map(label => `${begin(label)}\n${key}\n${last}`),
      `${begin('RSA PRIVATE KEY')}\r\n${key}\r\n${last}`,
      `${begin('RSA PRIVATE KEY')}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n${key}\n${last}`,
      `${begin('PRIVATE KEY')}\\n${key}\\n${last}`,
      `${begin('PRIVATE KEY')}&#10;${key}&#10;${last}`,
      `${begin('PRIVATE KEY')}" +\n  "${key}" +\n  "${key}`,
      `${begin('PRIVATE KEY')} ${key} ${last}`,
    ]
    for (const block of cutOff) {
      for (const [surface, scrub] of surfaces) assertNoSecrets(surface, scrub(`log: ${block}`))
      for (const [surface, scrub] of textSurfaces) {
        const out = scrub(`log: ${block}`)
        assert.equal(out, 'log: [redacted]', surface)
        // Text after the key body stays readable, and serialized JSON stays parseable.
        assert.ok(scrub(`${block}</textarea><p id="total">42</p>`).endsWith('</textarea><p id="total">42</p>'), surface)
        const json = JSON.stringify({ key: block, id: 42 })
        assert.equal((JSON.parse(scrub(json)) as { id: number }).id, 42, surface)
      }
    }
    // A cut-off key after a complete one.
    const closed = `${begin('PRIVATE KEY')}\n${key}\n${begin('PRIVATE KEY').replace('BEGIN', 'END')}`
    for (const [surface, scrub] of textSurfaces) {
      assert.equal(scrub(`${closed}\n${begin('PRIVATE KEY')}\n${key}`), '[redacted]\n[redacted]', surface)
    }
    // Fingerprints are evidence: only a complete key has a digest that identifies it.
    assert.deepEqual(scanSecrets(cutOff[0]!).filter(m => m.kind === 'private_key'), [])
    assert.equal(scanSecrets(closed).filter(m => m.kind === 'private_key').length, 1)
  })

  it('bare markers and public blocks stay readable', () => {
    for (const benign of [
      `<textarea placeholder="${begin('PRIVATE KEY')}"></textarea><p id="total">42</p>`,
      JSON.stringify({ hint: begin('RSA PRIVATE KEY'), id: 42, owner: 'user_b' }),
      `${begin('CERTIFICATE')}\nMIIC0a1b2c3d`,
      `${begin('PUBLIC KEY')}\nMIIB0a1b2c3d`,
    ]) {
      for (const [surface, scrub] of textSurfaces) assert.equal(scrub(benign), benign, surface)
    }
  })

  it('quoted and inline cookie headers lose every pair', () => {
    const pairs = `a=${T}one; b=${T}two`
    for (const line of [
      `{"line":"Cookie: ${pairs}","status":200}`,
      `{"line":"Set-Cookie: sid=${T}sid; Path=/; HttpOnly","status":200}`,
      `{"line":"Set-Cookie2: sid=${T}sid; b=${T}two","status":200}`,
      `replayed with Cookie: ${pairs}`,
      `curl -H "Cookie: ${pairs}" https://example.test/`,
    ]) {
      for (const [surface, scrub] of surfaces) assertNoSecrets(surface, scrub(line))
      for (const [surface, scrub] of textSurfaces) {
        const out = scrub(line)
        assert.equal(scrub(out), out, `${surface} is idempotent`)
        if (line.startsWith('{')) assert.equal((JSON.parse(out) as { status: number }).status, 200, surface)
      }
    }
    // JSON inside a JSON string: the escaped closing quote survives in stored evidence.
    const nested = JSON.stringify({ line: JSON.stringify({ h: `Cookie: ${pairs}` }), status: 200 })
    for (const [surface, scrub] of surfaces) assertNoSecrets(surface, scrub(nested))
    const stored = JSON.parse(redact(nested)) as { line: string }
    assert.deepEqual(JSON.parse(stored.line), { h: '[redacted]' })
    for (const benign of ['the cookie: disabled by policy', '"Cookie: [persona:user_a:secret]"']) {
      assert.equal(redactCredentialText(benign), benign)
    }
  })

  it('repeated unclosed markers, URL leads and cookie names stay linear', () => {
    const hostile = {
      markers: `${begin('PRIVATE KEY')}\n`.repeat(40_000),
      blocks: `${begin('PRIVATE KEY')}\n${'A'.repeat(39)}"`.repeat(20_000),
      urls: '://a:'.repeat(200_000),
      cookies: 'x cookie: '.repeat(100_000),
    }
    for (const [name, text] of Object.entries(hostile)) {
      for (const [surface, scrub] of [['shared', redactCredentialText], ['server', redact]] as const) {
        const { cpuMs } = cpuTimed(() => scrub(text))
        checkPerfBudget({ file: import.meta.filename, name: `${surface}-${name}`, ms: cpuMs, budgetMs: 1_000 })
      }
    }
    const { cpuMs } = cpuTimed(() => cli.redactText(hostile.markers + hostile.blocks))
    checkPerfBudget({ file: import.meta.filename, name: 'cli-pem', ms: cpuMs, budgetMs: 1_000 })
    const names = `${'x note: '.repeat(100_000)}${' '.repeat(100_000)}${'the key: '.repeat(50_000)}${'key: ['.repeat(50_000)}`
    const lines = cpuTimed(() => cli.redactText(names))
    checkPerfBudget({ file: import.meta.filename, name: 'cli-names', ms: lines.cpuMs, budgetMs: 1_000 })
  })
})
