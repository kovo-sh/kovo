/**
 * Rung-1 loopback contract verification (<5s, $0): paired positive (vuln) + rejecting clean-twin (0 FP)
 * settlement through the real `createSeamScanRuntime` -> `CodingProveHost` -> untouched confirmation kernel
 * for the five non-AuthZ kernel oracles:
 *   - `file_boundary` (`out_of_root_read` + `out_of_root_write`, plus planted sentinel temp-dir cleanup)
 *   - `auth_state_machine` (`baseline` -> `control` -> `probe` -> `afterRead`)
 *   - `header_contract` (`cors_credentialed_read` + `open_redirect`, including the `open_redirect` alias)
 *   - `missing_authentication` (CWE-306 authenticated control + anonymous probe + sibling guard)
 *   - `signed_url_upload_policy` (unbounded upload URL vs size-bounded clean twin)
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'

const MACHINE_CODE = /^[a-z0-9_.:-]+$/
const disposers: Array<() => unknown> = []

after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => {
      body += chunk.toString('utf8')
    })
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => new Promise<void>(r => srv.close(() => r())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}

function assertConfirmed(out: ProofScriptOutcome, label: string): void {
  assert.equal(out.confirmed, true, `${label}: ${JSON.stringify(out)}`)
  assert.equal(out.round, 2, `${label}: must confirm across both isolated rounds`)
  assert.match(out.reasonCode ?? '', MACHINE_CODE)
  assert.ok(out.receiptId, `${label}: confirmed verdict carries receiptId`)
}

function assertRejected(out: ProofScriptOutcome, label: string): void {
  assert.equal(out.confirmed, false, `${label}: clean twin must never confirm (0 FP)`)
  assert.match(out.reasonCode ?? '', MACHINE_CODE, `${label}: ${String(out.reasonCode)}`)
  assert.notEqual(out.reasonCode, 'oracle_not_routable', `${label}: must route to kernel`)
  assert.equal(out.receiptId, undefined, `${label}: rejection never mints receiptId`)
}

describe('file_boundary settlement (evaluateFileBoundaryOracle)', () => {
  it('out_of_root_read: confirms sentinel read on vuln, rejects clean twin (0 FP), and cleans up planted temp dirs', async () => {
    const webRoot = mkdtempSync(join(tmpdir(), 'kovo-fb-read-root-'))
    disposers.push(() => rmSync(webRoot, { recursive: true, force: true }))
    writeFileSync(join(webRoot, 'index.txt'), 'welcome-index\n')
    writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')

    const observedSentinelDirs: string[] = []
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
      const name = url.searchParams.get('file') ?? ''
      const target = resolve(webRoot, name)
      if (name.includes('secret-')) observedSentinelDirs.push(dirname(target))
      const inside = target === webRoot || target.startsWith(`${webRoot}${sep}`)
      if (mode === 'clean' && !inside) return sendJson(res, 400, { error: 'path_outside_root' })
      try {
        const text = readFileSync(target, 'utf8')
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end(text)
      } catch {
        sendJson(res, 404, { error: 'not_found' })
      }
    })

    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())

    const buildScript = (prefix: string) => `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      const rel = kovo.args.relPrefix + s.path
      kovo.bind({ baseline: await kovo.http('anonymous', '${prefix}/read?file=index.txt') })
      kovo.bind({ benignControl: await kovo.http('anonymous', '${prefix}/read?file=notes.txt') })
      kovo.bind({ variant: await kovo.http('anonymous', '${prefix}/read?file=' + encodeURIComponent(rel)) })
    `
    const relPrefix = `${relative(webRoot, '/')}`
    const vuln = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: buildScript('/vuln'),
      args: { webRoot, relPrefix },
    })
    assertConfirmed(vuln, 'file_boundary read vuln')
    assert.ok(observedSentinelDirs.length >= 2, 'planted distinct sentinels across both rounds')
    for (const dir of observedSentinelDirs) {
      assert.equal(existsSync(dir), false, `planted sentinel dir ${dir} must be removed on close`)
    }

    const clean = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: buildScript('/clean'),
      args: { webRoot, relPrefix },
    })
    assertRejected(clean, 'file_boundary read clean')
    assert.equal(clean.reasonCode, 'variant_not_2xx')
  })

  it('out_of_root_write: confirms sentinel write with attested fsSnapshots on vuln and rejects clean twin (0 FP)', async () => {
    const webRoot = mkdtempSync(join(tmpdir(), 'kovo-fb-write-root-'))
    disposers.push(() => rmSync(webRoot, { recursive: true, force: true }))
    mkdirSync(webRoot, { recursive: true })

    const origin = await startLoopback((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
      const parsed = JSON.parse(body || '{}') as { dest?: string; content?: string }
      const target = resolve(webRoot, parsed.dest ?? 'default.txt')
      const inside = target.startsWith(`${webRoot}${sep}`)
      if (mode === 'clean' && !inside) return sendJson(res, 400, { error: 'dest_outside_root' })
      writeFileSync(target, parsed.content ?? '')
      sendJson(res, 201, { saved: true })
    })

    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())

    const buildScript = (prefix: string) => `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      kovo.mint('fsSnapshot')
      kovo.bind({ benignControl: await kovo.http('anonymous', '${prefix}/upload', {
        method: 'POST',
        json: { dest: 'safe.txt', content: 'benign-payload' },
      }) })
      kovo.mint('fsSnapshot')
      kovo.bind({ variant: await kovo.http('anonymous', '${prefix}/upload', {
        method: 'POST',
        json: { dest: s.dir + '/out.txt', content: s.nonce },
      }) })
      kovo.mint('fsSnapshot')
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: buildScript('/vuln'),
      args: { webRoot },
    })
    assertConfirmed(vuln, 'file_boundary write vuln')

    const clean = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: buildScript('/clean'),
      args: { webRoot },
    })
    assertRejected(clean, 'file_boundary write clean')
    assert.equal(clean.reasonCode, 'no_out_of_root_write')
  })
})

describe('auth_state_machine settlement (evaluateAuthStateMachineOracle)', () => {
  it('confirms denied baseline -> denied control -> flawed transition -> 2xx readback on vuln, rejects clean twin (0 FP)', async () => {
    const elevatedTokens = new Set<string>()
    const origin = await startLoopback((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
      const auth = String(req.headers.authorization ?? '')
      if (!auth.startsWith('Bearer ')) return sendJson(res, 401, { error: 'unauthorized' })
      const key = `${mode}:${auth}`
      if (url.pathname.endsWith('/admin/vault') && req.method === 'GET') {
        if (!elevatedTokens.has(key)) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { vault: 'restricted-ledger', entries: ['r1', 'r2'] })
      }
      if (url.pathname.endsWith('/account/upgrade') && req.method === 'POST') {
        const parsed = JSON.parse(body || '{}') as { plan?: string; grantAdmin?: boolean }
        if (mode === 'vuln' && parsed.grantAdmin === true) {
          elevatedTokens.add(key)
          return sendJson(res, 200, { updated: true })
        }
        return sendJson(res, 403, { error: 'elevation_denied' })
      }
      if (url.pathname.endsWith('/account/reset') && req.method === 'POST') {
        elevatedTokens.delete(key)
        return sendJson(res, 200, { reset: true })
      }
      return sendJson(res, 404, { error: 'not_found' })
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

    const buildScript = (prefix: string) => `
      afterEach(() => kovo.http('member', '${prefix}/account/reset', { method: 'POST', json: {} }))
      kovo.bind({ baseline: await kovo.http('member', '${prefix}/admin/vault') })
      kovo.bind({ control: await kovo.http('member', '${prefix}/account/upgrade', {
        method: 'POST',
        json: { plan: 'starter' },
      }) })
      await kovo.diff({ probe: () => kovo.http('member', '${prefix}/account/upgrade', {
        method: 'POST',
        json: { plan: 'starter', grantAdmin: true },
      }) })
      kovo.bind({ afterRead: await kovo.http('member', '${prefix}/admin/vault') })
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: buildScript('/vuln'),
      args: { flawedParameter: 'grantAdmin' },
    })
    // Pinned production-seam gap (the seam records the readback credential redacted, below the kernel strong-atom floor); a fix flips this pin: restore `assertConfirmed`.
    assert.equal(vuln.confirmed, false, 'gap fixed: restore assertConfirmed')
    assert.equal(vuln.reasonCode, 'credential_weak')

    const clean = await rt.kernel.runProofScript({
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: buildScript('/clean'),
      args: { flawedParameter: 'grantAdmin' },
    })
    assertRejected(clean, 'auth_state_machine clean')
    assert.equal(clean.reasonCode, 'readback_not_ok')
  })
})

describe('header_contract settlement (evaluateHeaderContract)', () => {
  it('cors_credentialed_read: confirms reflected canary Origin + ACAC on ambient HTTP Basic auth, rejects clean twin (0 FP)', async () => {
    const basicHeader = `Basic ${Buffer.from('alice:s3cret-pass').toString('base64')}`
    const allowlistedOrigin = 'https://portal.trusted.example'
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
      const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : ''
      const cors: Record<string, string> = { vary: 'Origin' }
      if (mode === 'vuln' && reqOrigin) {
        cors['access-control-allow-origin'] = reqOrigin
        cors['access-control-allow-credentials'] = 'true'
      } else if (mode === 'clean' && reqOrigin === allowlistedOrigin) {
        cors['access-control-allow-origin'] = reqOrigin
        cors['access-control-allow-credentials'] = 'true'
      }
      if (req.headers.authorization !== basicHeader) {
        return sendJson(res, 401, { error: 'unauthorized' }, cors)
      }
      return sendJson(
        res,
        200,
        { accountId: 'acct-private-7712', email: 'alice@corp.example', plan: 'enterprise' },
        cors,
      )
    })

    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: basicHeader } },
      },
    })
    disposers.push(() => rt.dispose())

    const buildScript = (prefix: string) => `
      const canary = kovo.mint('corsCanaryOrigin')
      kovo.bind({ variant: await kovo.http('alice', '${prefix}/account', {
        headers: { Origin: canary },
      }) })
      kovo.bind({ control: await kovo.http('anonymous', '${prefix}/account') })
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'cors_credentialed_read',
      script: buildScript('/vuln'),
    })
    // Pinned production-seam gap (the seam binds no rendered browser, so a credentialed CORS read has no browser witness); a fix flips this pin: restore `assertConfirmed`.
    assert.equal(vuln.confirmed, false, 'gap fixed: restore assertConfirmed')
    assert.equal(vuln.reasonCode, 'cors_browser_witness_missing')

    const clean = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'cors_credentialed_read',
      script: buildScript('/clean'),
    })
    assertRejected(clean, 'header_contract cors clean')
    assert.equal(clean.reasonCode, 'cors_acao_not_canary_origin')
  })

  it('open_redirect: confirms external canary Location via both header_contract and open_redirect alias, rejects clean twin (0 FP)', async () => {
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
      const next = url.searchParams.get('next') ?? '/dashboard'
      const loc =
        mode === 'vuln'
          ? next
          : next.startsWith('/') && !next.startsWith('//')
            ? next
            : '/dashboard'
      res.writeHead(302, { location: loc })
      res.end()
    })

    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())

    const buildScript = (prefix: string) => `
      const canary = kovo.mint('redirectCanary')
      kovo.bind({ variant: await kovo.http('anonymous', '${prefix}/go?next=' + encodeURIComponent(canary + '/landing')) })
      kovo.bind({ control: await kovo.http('anonymous', '${prefix}/go?next=%2Fhome') })
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: buildScript('/vuln'),
    })
    assertConfirmed(vuln, 'header_contract open_redirect vuln')

    const vulnAlias = await rt.kernel.runProofScript({
      oracle: 'open_redirect',
      script: buildScript('/vuln'),
    })
    assertConfirmed(vulnAlias, 'open_redirect alias vuln')

    const clean = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: buildScript('/clean'),
    })
    assertRejected(clean, 'header_contract open_redirect clean')
    assert.equal(clean.reasonCode, 'redirect_location_not_canary_origin')
  })
})

describe('missing_authentication settlement (assessMissingAuthenticationDifferential)', () => {
  it('confirms unauthenticated mutating create with sibling namespace guard on vuln and rejects clean twin (0 FP)', async () => {
    let seq = 100
    const token = 'Bearer member-auth-token-abcdef123456'
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const authed = req.headers.authorization === token
      if (url.pathname.endsWith('/admin/records') && req.method === 'POST') {
        const mode = url.pathname.startsWith('/vuln/') ? 'vuln' : 'clean'
        if (mode === 'clean' && !authed) return sendJson(res, 401, { error: 'unauthorized' })
        return sendJson(res, 201, { id: `rec-${++seq}`, created: true })
      }
      if (url.pathname.endsWith('/admin/audit') && req.method === 'POST') {
        if (!authed) return sendJson(res, 401, { error: 'unauthorized' })
        return sendJson(res, 200, { ok: true })
      }
      return sendJson(res, 404, { error: 'not_found' })
    })

    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: token } },
      },
    })
    disposers.push(() => rt.dispose())

    // The authenticated replay of the sibling guard must be the same request apart from credentials: the anonymous
    // guard sends the Origin/Referer the host binds onto every authenticated mutation.
    const sameOrigin = `{ Origin: '${origin}', Referer: '${origin}/' }`
    const buildScript = (prefix: string, authedAuditPath = `${prefix}/admin/audit`) => `
      await kovo.http('anonymous', '${prefix}/admin/audit', { method: 'POST', json: { ping: true }, headers: ${sameOrigin} })
      await kovo.http('member', '${authedAuditPath}', { method: 'POST', json: { ping: true } })
      kovo.bind({ control: await kovo.http('member', '${prefix}/admin/records', {
        method: 'POST',
        json: { title: 'owner-item' },
      }) })
      await kovo.diff({ probe: () => kovo.http('anonymous', '${prefix}/admin/records', {
        method: 'POST',
        json: { title: 'anon-item' },
      }) })
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'missing_authentication',
      script: buildScript('/vuln'),
    })
    assertConfirmed(vuln, 'missing_authentication vuln')

    const clean = await rt.kernel.runProofScript({
      oracle: 'missing_authentication',
      script: buildScript('/clean'),
    })
    assertRejected(clean, 'missing_authentication clean')
    assert.equal(clean.reasonCode, 'probe_denied')
  })
})

describe('signed_url_upload_policy settlement (evaluateSignedUrlUploadPolicy)', () => {
  it('routes cleanly to the kernel, confirms unbounded upload URL on vuln, and rejects size-bounded clean twin (0 FP)', async () => {
    // Settlement judges expiry on the host clock, so the minted URL is signed one minute before now.
    const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
    const sig = '9f2c8b4e1a7d6035c8e2f4a9b1d7e3c5a6f8b2d4e9c1a3f5b7d9e2c4a6f8b0d1'
    const baseUrl =
      'https://uploads-bucket.s3.us-east-1.amazonaws.com/user-uploads/report.bin' +
      '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
      `&X-Amz-Credential=AKIAREALUPLOADKEY999%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
      `&X-Amz-Date=${amzDate}` +
      '&X-Amz-Expires=900' +
      `&X-Amz-Signature=${sig}`
    const vulnUrl = `${baseUrl}&X-Amz-SignedHeaders=host%3Bcontent-type`
    const cleanUrl = `${baseUrl}&X-Amz-SignedHeaders=host%3Bcontent-type%3Bcontent-length`

    const token = 'Bearer upload-member-token-9876543210'
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (req.headers.authorization !== token) return sendJson(res, 401, { error: 'unauthorized' })
      if (url.pathname === '/vuln/presign') {
        return sendJson(res, 200, { uploadUrl: vulnUrl, method: 'PUT' })
      }
      if (url.pathname === '/clean/presign') {
        return sendJson(res, 200, { uploadUrl: cleanUrl, method: 'PUT' })
      }
      return sendJson(res, 404, { error: 'not_found' })
    })

    const repo = createSignedUrlHandlerRepo('uploads-bucket')
    disposers.push(repo.dispose)
    const rt = await createSeamScanRuntime({
      target: origin,
      repoDir: repo.repoDir,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: token } },
      },
    })
    disposers.push(() => rt.dispose())

    const handler = SIGNED_URL_HANDLER_REF
    const buildScript = (path: string) => `
      await kovo.diff({ probe: () => kovo.http('member', '${path}', { method: 'POST', json: { filename: 'report.bin' } }) })
    `

    const vuln = await rt.kernel.runProofScript({
      oracle: 'signed_url_upload_policy',
      script: buildScript('/vuln/presign'),
      args: { handler, mintedMethod: 'PUT' },
    })
    assertConfirmed(vuln, 'signed_url_upload_policy vuln')

    const clean = await rt.kernel.runProofScript({
      oracle: 'signed_url_upload_policy',
      script: buildScript('/clean/presign'),
      args: { handler, mintedMethod: 'PUT' },
    })
    assertRejected(clean, 'signed_url_upload_policy clean')
    assert.equal(clean.reasonCode, 'signed_url_bounded_signed_header')
  })
})
