/**
 * Rung-1 (<5s, $0) custody regressions for prove-host settlement claim-guessing / script-trusted inputs:
 *   - `signed_url_upload_policy` judges expiry / future-dating on the HOST clock: a forged `args.nowMs` can neither
 *     revive an expired signed URL nor admit a future-dated one, and is ignored on a fresh URL;
 *   - `auth_state_machine` never guesses the flawed parameter from a request diff: an omitted `flawedParameter`
 *     rejects `missing_flawed_parameter` even on the vulnerable twin;
 *   - single-hop terminal settlement lists untagged candidates spanning several targets instead of guessing one,
 *     while an untagged round naming one target still settles.
 * Signed-URL / state-machine rounds run through the real `createSeamScanRuntime` -> prove host -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `YYYYMMDDTHHMMSSZ` SigV4 timestamp of `ms`. */
const amzDateOf = (ms: number): string => new Date(ms).toISOString().replace(/[-:]|\.\d{3}/g, '')

/** An unbounded (no signed content-length) S3 SigV4 PUT URL signed at `signedAtMs`, valid for 15 minutes. */
function presignedUrl(signedAtMs: number): string {
  const amzDate = amzDateOf(signedAtMs)
  return (
    'https://uploads-bucket.s3.us-east-1.amazonaws.com/user-uploads/report.bin' +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=AKIAREALUPLOADKEY999%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${amzDate}` +
    '&X-Amz-Expires=900' +
    '&X-Amz-Signature=9f2c8b4e1a7d6035c8e2f4a9b1d7e3c5a6f8b2d4e9c1a3f5b7d9e2c4a6f8b0d1' +
    '&X-Amz-SignedHeaders=host%3Bcontent-type'
  )
}

describe('signed_url_upload_policy: host clock custody (forged args.nowMs is never read)', () => {
  it('a forged past nowMs cannot confirm an expired URL, a forged future one cannot admit a future-dated URL', async () => {
    const HOUR = 3_600_000
    const t0 = Date.now()
    const urls: Readonly<Record<string, string>> = {
      '/fresh': presignedUrl(t0 - 60_000),
      '/expired': presignedUrl(t0 - 2 * HOUR),
      '/future': presignedUrl(t0 + 2 * HOUR),
    }
    const token = 'Bearer upload-member-token-9876543210'
    const origin = await startLoopback((req, _body, res) => {
      if (req.headers.authorization !== token) return sendJson(res, 401, { error: 'unauthorized' })
      const url = urls[new URL(req.url ?? '/', 'http://localhost').pathname]
      return url ? sendJson(res, 200, { uploadUrl: url }) : sendJson(res, 404, {})
    })
    const repo = createSignedUrlHandlerRepo('uploads-bucket')
    disposers.push(repo.dispose)
    const rt = await createSeamScanRuntime({
      target: origin,
      repoDir: repo.repoDir,
      personas: { member: { tenant: 't1', role: 'member', headers: { authorization: token } } },
    })
    disposers.push(() => rt.dispose())
    const handler = SIGNED_URL_HANDLER_REF
    const prove = (path: string, nowMs: number) =>
      rt.kernel.runProofScript({
        oracle: 'signed_url_upload_policy',
        script: `await kovo.diff({ probe: () => kovo.user('member').fetch('${path}', { method: 'POST', json: { filename: 'report.bin' } }) })`,
        args: { handler, mintedMethod: 'PUT', nowMs },
      })

    // Forged clock pinned inside the expired URL's 15-minute validity window.
    const expired = await prove('/expired', t0 - 2 * HOUR + 60_000)
    assert.equal(expired.confirmed, false, JSON.stringify(expired))
    assert.equal(expired.reasonCode, 'signed_url_expired')
    assert.equal(expired.receiptId, undefined)

    // Forged clock pinned at the future URL's own signing time.
    const future = await prove('/future', t0 + 2 * HOUR)
    assert.equal(future.confirmed, false, JSON.stringify(future))
    assert.equal(future.reasonCode, 'signed_url_future_dated')

    // Positive control: an absurd forged clock is ignored, so the genuinely fresh unbounded URL still confirms.
    const fresh = await prove('/fresh', 1)
    assert.equal(fresh.confirmed, true, JSON.stringify(fresh))
  })
})

describe('auth_state_machine: the flawed parameter is the script claim, never a host guess', () => {
  it('rejects missing_flawed_parameter on the vulnerable twin when args.flawedParameter is omitted', async () => {
    const elevated = new Set<string>()
    const origin = await startLoopback((req, body, res) => {
      const path = new URL(req.url ?? '/', 'http://localhost').pathname
      const auth = String(req.headers.authorization ?? '')
      if (path === '/admin/vault') {
        return elevated.has(auth) ? sendJson(res, 200, { vault: 'ledger' }) : sendJson(res, 403, {})
      }
      if (path === '/account/upgrade') {
        if ((JSON.parse(body || '{}') as { grantAdmin?: boolean }).grantAdmin !== true) {
          return sendJson(res, 403, { error: 'elevation_denied' })
        }
        elevated.add(auth)
        return sendJson(res, 200, { updated: true })
      }
      if (path === '/account/reset') {
        elevated.delete(auth)
        return sendJson(res, 200, { reset: true })
      }
      return sendJson(res, 404, {})
    })
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: {
          tenant: 't1',
          role: 'member',
          headers: { authorization: 'Bearer member-strong-session-token-99' },
        },
      },
    })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: `
        afterEach(() => kovo.user('member').fetch('/account/reset', { method: 'POST', json: {} }))
        kovo.bind({ baseline: await kovo.user('member').fetch('/admin/vault') })
        kovo.bind({ control: await kovo.user('member').fetch('/account/upgrade', { method: 'POST', json: { plan: 'starter' } }) })
        await kovo.diff({ probe: () => kovo.user('member').fetch('/account/upgrade', {
          method: 'POST',
          json: { plan: 'starter', grantAdmin: true },
        }) })
        kovo.bind({ afterRead: await kovo.user('member').fetch('/admin/vault') })
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_flawed_parameter')
    assert.equal(out.receiptId, undefined)
  })
})

describe('single-hop terminal target: list untagged candidates instead of guessing', () => {
  const ex = (
    exchangeId: string,
    method: string,
    pathAndQuery: string,
    status: number,
    roleTag?: string,
  ): TerminalEvidenceExchange => ({
    exchangeId,
    origin: 'http://127.0.0.1:9',
    method,
    pathAndQuery,
    status,
    actorPersona: 'alice',
    actorRole: 'member',
    roleTag,
  })
  const settle = (exchanges: readonly TerminalEvidenceExchange[]) => {
    const calls: TerminalOraclePointerRef[] = []
    const real = createKernel()
    const kernel = {
      ...real,
      evaluateTerminalOracle: (_fl: HostFactLog, ref: TerminalOraclePointerRef) => {
        calls.push(ref)
        return { confirmed: false, kind: ref.kind, familyOrRule: 'spy', reason: 'spy_rejected' }
      },
    } as typeof real
    const ids = new Set(exchanges.map(e => e.exchangeId))
    const factLog = { getExchange: (id: string) => (ids.has(id) ? { exchangeId: id } : undefined) }
    const res = settleTerminalOracle(
      {
        kernel,
        evidence: { kind: 'recorded', factLog: factLog as never, recordedIds: ids },
        runId: 'r',
        kernelVulnClassOf: () => 'path_traversal',
      },
      { oracle: 'file_boundary' },
      exchanges,
      undefined,
    )
    return { res, calls }
  }

  it('untagged exchanges naming two targets fail closed with the candidate routes (no kernel call)', () => {
    const { res, calls } = settle([
      ex('u1', 'GET', '/api/files/download?name=..%2fsecret', 200),
      ex('u2', 'POST', '/api/files', 201),
      ex('c1', 'GET', '/api/files/download?name=..%2fsecret', 403, 'control'),
    ])
    assert.equal(calls.length, 0)
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'ambiguous_probe_exchange')
    assert.equal(res.reasonCode, 'ambiguous_probe_exchange')
    assert.match(res.hint ?? '', /GET \/api\/files\/download, POST \/api\/files/)
    assert.doesNotMatch(res.hint ?? '', /secret/, 'hint never echoes query values')
  })

  it('untagged repeats of ONE target still settle against it; an explicit probe tag always wins', () => {
    const same = settle([
      ex('u1', 'GET', '/api/files/download?name=..%2fsecret', 200),
      ex('u2', 'GET', '/api/files/download?name=..%2fsecret', 200),
    ])
    assert.equal(same.calls.length, 1)
    const tagged = settle([
      ex('u1', 'POST', '/api/files', 201),
      ex('p1', 'GET', '/api/files/download?name=..%2fsecret', 200, 'probe'),
      ex('u2', 'GET', '/api/health', 200),
    ])
    const ref = tagged.calls[0]
    assert.ok(ref?.kind === 'single_hop')
    const target = (ref.receipt as { target: { method: string; pathAndQuery: string } }).target
    assert.deepEqual(
      [target.method, target.pathAndQuery],
      ['GET', '/api/files/download?name=..%2fsecret'],
    )
  })
})
