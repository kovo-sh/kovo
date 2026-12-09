/**
 * Lane 2 Phase-2 external-HTTP parity oracles (hermetic, `$0` LLM, < 5s).
 *
 * Live failure class this suite locks down: external staging/production targets have no filesystem we can
 * plant a sentinel into, so `file_boundary`, uploaded browser-execution, and outbound callback findings used
 * to be unprovable outside a local Docker lab. The three adapters under `src/server/boundary/external/` close
 * that gap — and the only way they may ever be trusted is if their differentials are strictly non-echoing
 * (file-boundary traversal is composed by the script itself over raw `kovo.http`; no host recipe):
 *
 *   2. `upload-browser-exec` — only a host-minted per-round nonce presented back through the isolated
 *      `exposeBinding` callback on a real navigation counts. `text/plain`, `Content-Disposition: attachment`,
 *      a forged/replayed nonce, and a raw nonce echo in the DOM all stay rejected (`0` FP).
 *   3. `external-canary-broker` — HMAC-signed external HTTPS callback URLs, a paired inert-URL control arm,
 *      and fail-closed status when the operator has not configured an external callback plane.
 *
 * Every witness returned here is evidence only: none of these adapters can set `confirmed`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  collectUploadBrowserExecWitness,
  correlateExternalCanaryReceipts,
  mintExternalCanaryRound,
  resolveExternalCanaryBrokerConfig,
  runUploadBrowserExecRound,
  type ExternalCanaryBrokerStatus,
  type ExternalCanaryReceipt,
  type UploadBrowserExecRoundRecord,
} from '../src/server/boundary/external/index.ts'
import type { PlaywrightPage } from '../src/server/boundary/browser/scoped-browser-types.ts'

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
