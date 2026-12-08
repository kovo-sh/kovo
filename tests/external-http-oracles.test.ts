/**
 * Lane 2 Phase-2 external-HTTP parity oracles (hermetic, `$0` LLM, < 5s).
 *
 * Live failure class this suite locks down: external staging/production targets have no filesystem we can
 * plant a sentinel into, so `file_boundary`, uploaded browser-execution, and outbound callback findings used
 * to be unprovable outside a local Docker lab. The three adapters under `src/server/boundary/external/` close
 * that gap — and the only way they may ever be trusted is if their differentials are strictly non-echoing:
 *
 *   1. `in-band-static-traversal` — a vulnerable loopback server that resolves `..` out of its served root
 *      yields a structural indicator delta across two independent normalized variants; a normalizing twin,
 *      a 404 baseline, and a reflecting twin all leave the differential withheld (`0` FP).
 *   2. `upload-browser-exec` — only a host-minted per-round nonce presented back through the isolated
 *      `exposeBinding` callback on a real navigation counts. `text/plain`, `Content-Disposition: attachment`,
 *      a forged/replayed nonce, and a raw nonce echo in the DOM all stay rejected (`0` FP).
 *   3. `external-canary-broker` — HMAC-signed external HTTPS callback URLs, a paired inert-URL control arm,
 *      and fail-closed status when the operator has not configured an external callback plane.
 *
 * Every witness returned here is evidence only: none of these adapters can set `confirmed`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { posix } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  buildExternalStaticTraversalWitness,
  collectUploadBrowserExecWitness,
  correlateExternalCanaryReceipts,
  mintExternalCanaryRound,
  resolveExternalCanaryBrokerConfig,
  runExternalStaticTraversalProbe,
  runUploadBrowserExecRound,
  type ExternalCanaryBrokerStatus,
  type ExternalCanaryReceipt,
  type ExternalHttpObservation,
  type ExternalTraversalFetch,
  type ExternalTraversalIndicator,
  type UploadBrowserExecRoundRecord,
} from '../src/server/boundary/external/index.ts'
import type { PlaywrightPage } from '../src/server/boundary/browser/scoped-browser-types.ts'

// ---------------------------------------------------------------------------------------------
// 1. In-band static-asset traversal (no container FS sentinel)
// ---------------------------------------------------------------------------------------------

type FixtureMode = 'vulnerable' | 'normalized' | 'reflective'

/** Virtual served filesystem: served root is `/app/public`, the indicator sits in its parent. */
const FIXTURE_ROOT = '/app/public'
const FIXTURE_FILES = new Map<string, string>([
  ['/app/public/static/assets/app.css', 'body{color:#111}'],
  ['/app/public/static/assets/echo.css', '/* static */'],
  [
    '/app/package.json',
    '{\n  "name": "fixture-app",\n  "version": "9.9.9",\n  "dependencies": {}\n}\n',
  ],
])

const INDICATOR: ExternalTraversalIndicator = {
  label: 'app_package_manifest',
  escapeTarget: 'package.json',
  structuralMarkers: ['"dependencies"', '"version"'],
}

function sendText(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' })
  res.end(body)
}

function rawPathOf(req: IncomingMessage): string {
  const rawUrl = req.url ?? '/'
  const query = rawUrl.indexOf('?')
  return query >= 0 ? rawUrl.slice(0, query) : rawUrl
}

function decodePath(rawPath: string): string | null {
  try {
    return decodeURIComponent(rawPath)
  } catch {
    return null
  }
}

/** Mirror a vulnerable static handler plus two clean twins behind one loopback listener. */
async function startTraversalFixture(t: TestContext, mode: FixtureMode): Promise<string> {
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const rawPath = rawPathOf(req)
    const decoded = decodePath(rawPath)
    if (decoded === null) return sendText(res, 400, 'bad request')
    const escapes = decoded.split('/').some(segment => segment === '..')
    if (mode === 'normalized' || mode === 'reflective') {
      if (escapes || !decoded.startsWith('/static/')) {
        const body = mode === 'reflective' ? `Cannot GET ${rawPath}` : 'not found'
        return sendText(res, 404, body)
      }
    }
    const resolved = posix.join(FIXTURE_ROOT, decoded)
    const content = FIXTURE_FILES.get(resolved)
    if (content === undefined) return sendText(res, 404, 'not found')
    sendText(res, 200, content)
  }
  const server = createServer(handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

/** Raw `node:http` transport so percent-encoded dot segments are sent verbatim (never URL-normalized). */
function rawTraversalFetch(): ExternalTraversalFetch {
  return (base: string, pathAndQuery: string) => {
    const target = new URL(base)
    return new Promise<ExternalHttpObservation>((resolve, reject) => {
      const req = request(
        {
          host: target.hostname,
          port: target.port,
          path: pathAndQuery,
          method: 'GET',
          headers: { host: target.host },
        },
        res => {
          const chunks: Buffer[] = []
          res.on('data', (chunk: Buffer) => chunks.push(chunk))
          res.on('end', () => {
            const headers: Record<string, string> = {}
            for (const [name, value] of Object.entries(res.headers)) {
              if (typeof value === 'string') headers[name.toLowerCase()] = value
            }
            resolve({
              status: res.statusCode ?? 0,
              headers,
              body: Buffer.concat(chunks).toString('utf8'),
              receivedAt: Date.now(),
            })
          })
        },
      )
      req.on('error', reject)
      req.setTimeout(5_000, () => req.destroy(new Error('traversal fixture timeout')))
      req.end()
    })
  }
}

describe('external in-band static-asset traversal (no container FS sentinel)', () => {
  test('vulnerable server: two normalized variants reach the parent manifest with a structural delta', async t => {
    const origin = await startTraversalFixture(t, 'vulnerable')
    const probe = await runExternalStaticTraversalProbe({
      origin,
      assetPath: '/static/assets/app.css',
      cleanTwinPath: '/static/assets/echo.css',
      indicator: INDICATOR,
      requestPage: rawTraversalFetch(),
    })
    const witness = buildExternalStaticTraversalWitness(probe, INDICATOR)

    assert.equal(witness.witnessKind, 'external_static_traversal')
    assert.equal(
      witness.differentialHeld,
      true,
      `unexpected rejections: ${witness.rejections.join(',')}`,
    )
    assert.deepEqual(witness.rejections, [])
    assert.equal(witness.rounds.length, 2)
    assert.deepEqual(witness.rounds[0]!.matchedMarkers, ['"dependencies"', '"version"'])
    assert.deepEqual(witness.rounds[1]!.matchedMarkers, ['"dependencies"', '"version"'])
    assert.equal(witness.rounds[0]!.variantLabel, 'dot_segments')
    assert.equal(witness.rounds[1]!.variantLabel, 'percent_encoded_dot_segments')
    // Both rounds normalize to the same out-of-root target; only the encoding differs.
    assert.equal(probe.rounds[0]!.normalizedTarget, '../package.json')
    assert.equal(probe.rounds[1]!.normalizedTarget, '../package.json')
    assert.notEqual(probe.rounds[0]!.variantPathAndQuery, probe.rounds[1]!.variantPathAndQuery)

    // Evidence stays unsettled: the boundary layer may never mint the kernel's host-witness seal.
    assert.equal(witness.kernelHandoff.oracleId, 'file_boundary')
    assert.equal(witness.kernelHandoff.mode, 'out_of_root_read')
    assert.equal(witness.kernelHandoff.controlArms.length, 2)
    assert.equal(witness.kernelHandoff.variantArms.length, 2)
    assert.equal(witness.kernelHandoff.cleanTwin.hostWitness, null)
    for (const exchange of [
      ...witness.kernelHandoff.controlArms,
      ...witness.kernelHandoff.variantArms,
    ]) {
      assert.equal(exchange.hostWitness, null)
      assert.equal(exchange.principal, 'anonymous')
    }
    const seqs = [
      ...witness.kernelHandoff.controlArms,
      ...witness.kernelHandoff.variantArms,
      witness.kernelHandoff.cleanTwin,
    ].map(exchange => exchange.seq)
    assert.deepEqual(
      [...seqs].sort((a, b) => a - b),
      [0, 1, 2, 3, 4],
    )
    assert.equal(new Set(seqs).size, seqs.length)
  })

  test('404 sibling control baseline still confirms while a normalizing twin stays 0 FP', async t => {
    const vulnerable = await startTraversalFixture(t, 'vulnerable')
    const probe404 = await runExternalStaticTraversalProbe({
      origin: vulnerable,
      assetPath: '/static/assets/app.css',
      controlPath: '/static/assets/missing-sibling.css',
      indicator: INDICATOR,
      requestPage: rawTraversalFetch(),
    })
    assert.equal(probe404.rounds[0]!.control.status, 404)
    assert.equal(buildExternalStaticTraversalWitness(probe404, INDICATOR).differentialHeld, true)

    const normalized = await startTraversalFixture(t, 'normalized')
    const probeSafe = await runExternalStaticTraversalProbe({
      origin: normalized,
      assetPath: '/static/assets/app.css',
      indicator: INDICATOR,
      requestPage: rawTraversalFetch(),
    })
    const safeWitness = buildExternalStaticTraversalWitness(probeSafe, INDICATOR)
    assert.equal(safeWitness.differentialHeld, false)
    assert.ok(safeWitness.rejections.includes('variant_not_2xx:1'))
    assert.ok(safeWitness.rejections.includes('variant_not_2xx:2'))
    assert.deepEqual(
      safeWitness.rounds.map(round => round.matchedMarkers),
      [[], []],
    )
  })

  test('echoing 404 twin and a path-overlapping marker never confirm (reflection is not escape)', async t => {
    const reflective = await startTraversalFixture(t, 'reflective')
    const probe = await runExternalStaticTraversalProbe({
      origin: reflective,
      assetPath: '/static/assets/app.css',
      indicator: INDICATOR,
      requestPage: rawTraversalFetch(),
    })
    const witness = buildExternalStaticTraversalWitness(probe, INDICATOR)
    assert.equal(witness.differentialHeld, false)
    assert.ok(witness.rejections.includes('no_structural_delta:1'))
    assert.ok(witness.rejections.includes('no_structural_delta:2'))

    // A marker that is itself a substring of the traversal URL must be treated as an echo, never a hit.
    const vulnerable = await startTraversalFixture(t, 'vulnerable')
    const echoProbe = await runExternalStaticTraversalProbe({
      origin: vulnerable,
      assetPath: '/static/assets/app.css',
      indicator: {
        label: 'echo_overlap',
        escapeTarget: 'package.json',
        structuralMarkers: ['package.json', '"dependencies"'],
      },
      requestPage: rawTraversalFetch(),
    })
    const echoWitness = buildExternalStaticTraversalWitness(echoProbe, {
      label: 'echo_overlap',
      escapeTarget: 'package.json',
      structuralMarkers: ['package.json', '"dependencies"'],
    })
    assert.equal(echoWitness.differentialHeld, false)
    assert.ok(echoWitness.rejections.includes('marker_echoed_from_request:1'))
    assert.deepEqual(echoWitness.rounds[0]!.matchedMarkers, ['"dependencies"'])
  })
})

// ---------------------------------------------------------------------------------------------
// 2. Uploaded-file browser execution (host-minted per-round nonce)
// ---------------------------------------------------------------------------------------------

interface FakePageOptions {
  readonly status?: number
  readonly domEcho?: boolean
  readonly frameOrigin?: string
  readonly failNavigation?: boolean
}

/** Minimal Playwright page double: records the exposed binding and "runs" the uploaded document. */
class FakeUploadPage {
  private readonly bindings: Array<(source: unknown, ...args: unknown[]) => unknown> = []
  private readonly options: FakePageOptions
  private nonce: string | null = null
  private currentUrl = ''

  constructor(options: FakePageOptions = {}) {
    this.options = options
  }

  /** Simulate the uploaded document executing with the nonce it was delivered. */
  deliverDocumentNonce(nonce: string | null): void {
    this.nonce = nonce
  }

  on(): void {
    /* no-op */
  }

  async exposeBinding(
    _name: string,
    callback: (source: unknown, ...args: unknown[]) => unknown,
  ): Promise<void> {
    this.bindings.push(callback)
  }

  async goto(url: string): Promise<{ status(): number }> {
    if (this.options.failNavigation === true) throw new Error('net::ERR_FAILED')
    this.currentUrl = url
    if (this.nonce !== null) {
      const frameUrl = this.options.frameOrigin ?? url
      for (const binding of this.bindings) {
        binding({ frame: { url: () => frameUrl } }, this.nonce, 'upload_exec:script')
      }
    }
    return { status: () => this.options.status ?? 200 }
  }

  async waitForTimeout(): Promise<void> {
    /* no-op */
  }

  url(): string {
    return this.currentUrl
  }

  async title(): Promise<string> {
    return ''
  }

  async evaluate<T>(): Promise<T> {
    return (this.options.domEcho ?? false) as unknown as T
  }

  async close(): Promise<void> {
    /* no-op */
  }

  asPlaywright(): PlaywrightPage {
    return this as unknown as PlaywrightPage
  }
}

async function runRound(
  round: number,
  options: {
    pageOptions?: FakePageOptions
    contentType?: string | null
    contentDisposition?: string | null
    nonceForge?: (nonce: string) => string | null
    renderedPath?: string
  } = {},
): Promise<UploadBrowserExecRoundRecord> {
  const page = new FakeUploadPage(options.pageOptions ?? {})
  return runUploadBrowserExecRound({
    page: page.asPlaywright(),
    renderedUrl: `https://uploads.fixture.test${options.renderedPath ?? '/uploads/poc.html'}`,
    round,
    contentType: options.contentType ?? 'text/html; charset=utf-8',
    contentDisposition: options.contentDisposition ?? null,
    settleMs: 0,
    prepareUpload: nonce =>
      page.deliverDocumentNonce(options.nonceForge ? options.nonceForge(nonce) : nonce),
  })
}

describe('external uploaded-file browser execution (host-minted nonce witness)', () => {
  test('executing upload across two rounds yields distinct nonces and a held differential', async () => {
    const roundOne = await runRound(1)
    const roundTwo = await runRound(2)
    assert.equal(roundOne.reasonCode, 'executed')
    assert.equal(roundOne.executed, true)
    assert.equal(roundOne.nonceMatches, true)
    assert.equal(roundOne.frameOrigin, 'https://uploads.fixture.test')
    assert.deepEqual(roundOne.attestedSinks, ['upload_exec:script'])
    assert.notEqual(
      roundOne.uploadExecNonce,
      roundTwo.uploadExecNonce,
      'each round must mint a fresh host nonce',
    )
    assert.ok(roundOne.uploadExecNonce.length >= 16)

    const witness = collectUploadBrowserExecWitness([roundOne, roundTwo])
    assert.equal(witness.witnessKind, 'upload_browser_exec')
    assert.equal(witness.differentialHeld, true)
    assert.deepEqual(witness.rejections, [])
    assert.equal(witness.nonceDistinct, true)
    assert.equal(witness.executedRounds, 2)
    // Evidence only: the record carries observations, never a verdict.
    assert.equal('confirmed' in witness, false)
  })

  test('text/plain, attachment, forged nonce, replay and raw echo all stay 0 FP', async () => {
    const plainText = await runRound(1, { contentType: 'text/plain; charset=utf-8' })
    assert.equal(plainText.reasonCode, 'non_executing_content_type')
    assert.equal(plainText.executed, false)

    const attachment = await runRound(1, {
      contentDisposition: 'attachment; filename="poc.html"',
      nonceForge: () => null,
    })
    assert.equal(attachment.reasonCode, 'attachment_disposition')
    assert.equal(attachment.executed, false)

    const forged = await runRound(1, { nonceForge: nonce => `${nonce}ff` })
    assert.equal(forged.reasonCode, 'nonce_mismatch')
    assert.equal(forged.executed, false)
    assert.equal(forged.rejectedBindingAttempts, 1)
    assert.deepEqual(forged.attestedSinks, [])

    const first = await runRound(1)
    const replay = await runRound(2, { nonceForge: () => first.uploadExecNonce })
    assert.equal(replay.reasonCode, 'nonce_mismatch')
    assert.equal(replay.executed, false)

    const rawEcho = await runRound(1, {
      pageOptions: { domEcho: true },
      nonceForge: () => null,
    })
    assert.equal(rawEcho.reasonCode, 'raw_echo_without_execution')
    assert.equal(rawEcho.executed, false)
    assert.equal(rawEcho.rawEchoObserved, true)

    const blocked = await runRound(1, { nonceForge: () => null })
    assert.equal(blocked.reasonCode, 'csp_or_sandbox_blocked')

    const witness = collectUploadBrowserExecWitness([first, replay])
    assert.equal(witness.differentialHeld, false)
    assert.ok(witness.rejections.includes('round_not_executed:2:nonce_mismatch'))
    assert.equal(witness.executedRounds, 1)
  })

  test('navigation failure is a structured rejected round, never a throw', async () => {
    const failed = await runRound(1, { pageOptions: { failNavigation: true } })
    assert.equal(failed.reasonCode, 'navigation_failed')
    assert.equal(failed.executed, false)
    assert.equal(failed.status, null)
  })
})

// ---------------------------------------------------------------------------------------------
// 3. External HTTPS canary broker (HMAC-signed, paired inert control)
// ---------------------------------------------------------------------------------------------

const SIGNING_KEY = 'k'.repeat(48)
const EXTERNAL_ENV = {
  KOVO_EXTERNAL_OOB_BASE_URL: 'https://oob.fixture.test',
  KOVO_EXTERNAL_OOB_DNS_DOMAIN: 'oob.fixture.test',
  KOVO_EXTERNAL_OOB_HMAC_KEY: SIGNING_KEY,
}

function configuredStatus(): ExternalCanaryBrokerStatus {
  const status = resolveExternalCanaryBrokerConfig({}, EXTERNAL_ENV)
  assert.equal(status.configured, true)
  return status
}

describe('external HTTPS canary broker (signed callbacks + inert control arm)', () => {
  test('unconfigured and non-HTTPS operators fail closed with actionable reasons', () => {
    assert.deepEqual(resolveExternalCanaryBrokerConfig({}, {}), {
      configured: false,
      reason: 'external_oob_base_url_unset',
      baseUrl: null,
      dnsDomain: null,
    })
    assert.equal(
      resolveExternalCanaryBrokerConfig(
        {},
        { ...EXTERNAL_ENV, KOVO_EXTERNAL_OOB_BASE_URL: 'http://127.0.0.1:9' },
      ).reason,
      'external_oob_base_url_not_https',
    )
    assert.equal(
      resolveExternalCanaryBrokerConfig({}, { ...EXTERNAL_ENV, KOVO_EXTERNAL_OOB_HMAC_KEY: '' })
        .reason,
      'external_oob_hmac_key_unset',
    )
    assert.equal(
      resolveExternalCanaryBrokerConfig(
        {},
        { ...EXTERNAL_ENV, KOVO_EXTERNAL_OOB_HMAC_KEY: 'short' },
      ).reason,
      'external_oob_hmac_key_weak',
    )
    // Never fabricates a loopback fallback for an external target.
    const unset = resolveExternalCanaryBrokerConfig({}, {})
    assert.equal(unset.baseUrl, null)
  })

  test('per-round signed HTTPS URLs plus distinct paired inert controls', () => {
    const status = configuredStatus()
    const nowMs = 1_700_000_000_000
    const roundOne = mintExternalCanaryRound({
      status,
      signingKey: SIGNING_KEY,
      runId: 'run-a',
      round: 1,
      nowMs,
    })
    const roundTwo = mintExternalCanaryRound({
      status,
      signingKey: SIGNING_KEY,
      runId: 'run-a',
      round: 2,
      nowMs,
    })

    for (const round of [roundOne, roundTwo]) {
      assert.ok(round.url.startsWith('https://oob.fixture.test/c/kovo-ext-'))
      assert.ok(round.inertUrl.startsWith('https://oob.fixture.test/c/kovo-inert-'))
      assert.notEqual(round.url, round.inertUrl)
      assert.ok(round.signature.length > 0)
      assert.equal(round.dnsHost, `${round.token}.oob.fixture.test`)
      assert.ok(round.expiresAt > round.issuedAt)
    }
    assert.notEqual(roundOne.token, roundTwo.token)
    assert.notEqual(roundOne.url, roundTwo.url)
    assert.equal(roundOne.signature, roundOne.inertSignature)
  })

  test('receipt correlation verifies live hits, rejects tamper, expiry and inert-control injections', () => {
    const status = configuredStatus()
    const nowMs = 1_700_000_000_000
    const roundOne = mintExternalCanaryRound({
      status,
      signingKey: SIGNING_KEY,
      runId: 'run-a',
      round: 1,
      nowMs,
    })
    const roundTwo = mintExternalCanaryRound({
      status,
      signingKey: SIGNING_KEY,
      runId: 'run-a',
      round: 2,
      nowMs,
    })
    const minted = [roundOne, roundTwo]

    const verified = correlateExternalCanaryReceipts({
      status,
      signingKey: SIGNING_KEY,
      minted,
      receipts: [{ url: roundOne.url }, { url: roundTwo.url }],
      nowMs: nowMs + 1_000,
    })
    assert.equal(verified.configured, true)
    assert.equal(verified.differentialHeld, true)
    assert.equal(verified.verifiedRounds, 2)
    assert.equal(verified.inertControlHits, 0)

    const onlyOne = correlateExternalCanaryReceipts({
      status,
      signingKey: SIGNING_KEY,
      minted,
      receipts: [{ url: roundOne.url }],
      nowMs: nowMs + 1_000,
    })
    assert.equal(onlyOne.differentialHeld, false)
    assert.deepEqual(
      onlyOne.rounds.map(round => round.reasonCode),
      ['verified', 'no_receipt'],
    )

    const tampered = correlateExternalCanaryReceipts({
      status,
      signingKey: SIGNING_KEY,
      minted,
      receipts: [{ url: roundOne.url.replace(/sig=[^&]+/, 'sig=deadbeef') }, { url: roundTwo.url }],
      nowMs: nowMs + 1_000,
    })
    assert.equal(tampered.rounds[0]?.reasonCode, 'signature_mismatch')
    assert.equal(tampered.differentialHeld, false)

    const expired = correlateExternalCanaryReceipts({
      status,
      signingKey: SIGNING_KEY,
      minted,
      receipts: [{ url: roundOne.url }],
      nowMs: roundOne.expiresAt + 1,
    })
    assert.equal(expired.rounds[0]?.reasonCode, 'expired')

    const inertReceipts: ExternalCanaryReceipt[] = [
      { url: roundOne.inertUrl },
      { url: roundTwo.url },
    ]
    const injected = correlateExternalCanaryReceipts({
      status,
      signingKey: SIGNING_KEY,
      minted,
      receipts: inertReceipts,
      nowMs: nowMs + 1_000,
    })
    assert.equal(injected.inertControlHits, 1)
    assert.equal(injected.differentialHeld, false)
    assert.ok(injected.rounds.some(round => round.reasonCode === 'inert_control_hit'))
  })

  test('minting refuses an unconfigured plane instead of synthesising a loopback URL', () => {
    const unset = resolveExternalCanaryBrokerConfig({}, {})
    assert.throws(
      () =>
        mintExternalCanaryRound({
          status: unset,
          signingKey: SIGNING_KEY,
          runId: 'run-a',
          round: 1,
        }),
      /external_oob_not_configured/,
    )
    const status = configuredStatus()
    assert.throws(
      () => mintExternalCanaryRound({ status, signingKey: 'short', runId: 'run-a', round: 1 }),
      /external_oob_hmac_key_weak/,
    )
    assert.throws(
      () => mintExternalCanaryRound({ status, signingKey: SIGNING_KEY, runId: 'run a', round: 1 }),
      /external_oob_run_id_invalid/,
    )
    const unconfiguredCorrelation = correlateExternalCanaryReceipts({
      status: unset,
      signingKey: SIGNING_KEY,
      minted: [],
      receipts: [{ url: 'https://oob.fixture.test/c/kovo-ext-00' }],
    })
    assert.equal(unconfiguredCorrelation.differentialHeld, false)
    assert.equal(unconfiguredCorrelation.reason, 'external_oob_base_url_unset')
  })
})
