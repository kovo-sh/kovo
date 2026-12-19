/**
 * Contract for the c57 M2 `LabExternalServicesHost` (OIDC IdP, SMTP inbox, HTTP / webhook / OpenAI sink).
 *
 * Real AF_UNIX + loopback listeners, real wire clients; the in-process control API is the only way to program the
 * mocks, and the target-facing listeners expose no control-plane route.
 */
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { request } from 'node:http'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { SeedRecipeDriftError } from '../src/server/runtime/lab/ext-mock-http.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type {
  LabExternalEndpoint,
  LabExternalHostRuntime,
} from '../src/server/runtime/lab/lab-external-host.ts'

const ISSUER = 'http://idp.lab.test:8080/realm'
const REDIRECT = 'http://app.lab.test/callback'

interface WireReply {
  status: number
  headers: Record<string, string | string[] | undefined>
  body: string
}

function call(
  endpoint: LabExternalEndpoint,
  method: string,
  path: string,
  init: { headers?: Record<string, string>; body?: string } = {},
): Promise<WireReply> {
  return new Promise((resolve, reject) => {
    const length: Record<string, string> =
      init.body === undefined ? {} : { 'content-length': String(Buffer.byteLength(init.body)) }
    const req = request(
      { socketPath: endpoint.socketPath, method, path, headers: { ...length, ...init.headers } },
      res => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        )
      },
    )
    req.on('error', reject)
    req.end(init.body)
  })
}

async function loopbackFetch(endpoint: LabExternalEndpoint, path: string): Promise<Response> {
  assert.ok(endpoint.loopback !== null)
  return fetch(`http://${endpoint.loopback.host}:${endpoint.loopback.port}${path}`, {
    redirect: 'manual',
  })
}

function smtpClient(socketPath: string): {
  reply: () => Promise<string>
  send: (line: string) => void
  end: () => void
} {
  const socket = connect(socketPath)
  let buffer = ''
  let wake: (() => void) | null = null
  socket.on('data', (chunk: Buffer) => {
    buffer += chunk.toString('latin1')
    wake?.()
  })
  socket.on('close', () => wake?.())
  return {
    async reply() {
      for (;;) {
        const final = /^\d{3} .*\r\n/m.exec(buffer)
        if (final !== null) {
          const end = final.index + final[0].length
          const out = buffer.substring(0, end)
          buffer = buffer.substring(end)
          return out
        }
        if (socket.destroyed) return ''
        await new Promise<void>(resolve => {
          wake = resolve
        })
      }
    },
    send: line => socket.write(line),
    end: () => socket.end(),
  }
}

async function deliver(socketPath: string, rcpt: string, message: string): Promise<string> {
  const smtp = smtpClient(socketPath)
  await smtp.reply()
  for (const line of [
    'EHLO app.lab.test',
    'MAIL FROM:<noreply@app.lab.test>',
    `RCPT TO:<${rcpt}>`,
    'DATA',
  ]) {
    smtp.send(`${line}\r\n`)
    await smtp.reply()
  }
  smtp.send(`${message.replace(/\r?\n/g, '\r\n')}\r\n.\r\n`)
  const queued = await smtp.reply()
  smtp.send('QUIT\r\n')
  await smtp.reply()
  smtp.end()
  return queued
}

function decodeJwt(token: string): {
  header: { kid: string; alg: string }
  payload: Record<string, unknown>
  signed: Buffer
  signature: Buffer
} {
  const [head, body, sig] = token.split('.') as [string, string, string]
  return {
    header: JSON.parse(Buffer.from(head, 'base64url').toString('utf8')) as {
      kid: string
      alg: string
    },
    payload: JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Record<string, unknown>,
    signed: Buffer.from(`${head}.${body}`),
    signature: Buffer.from(sig, 'base64url'),
  }
}

async function withHost(
  budgetBytes: number,
  run: (ctx: {
    host: LabExternalServicesHost
    runtime: LabExternalHostRuntime
    dir: string
  }) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'c57-ext-'))
  let now = 1_800_000_000_000
  const runtime: LabExternalHostRuntime = {
    statePath: join(dir, 'ext-host-state.json'),
    socketDir: dir,
    loopback: 'enabled',
    nowMs: () => (now += 1000),
  }
  const host = await LabExternalServicesHost.create(
    { issuer: ISSUER, tokenLifetimeSec: 600, captureBudgetBytes: budgetBytes },
    runtime,
  )
  try {
    await run({ host, runtime, dir })
  } finally {
    await host.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('LabExternalServicesHost contract', () => {
  test('OIDC discovery -> authorize -> token -> JWKS-verified JWT -> userinfo, claim flip, persist + reload', async () => {
    await withHost(64 * 1024, async ({ host, runtime }) => {
      host.oidc.upsertClient({ clientId: 'web', clientSecret: 's3cret', redirectUris: [REDIRECT] })
      host.oidc.upsertSubject('user-1', {
        email: 'u1@lab.test',
        email_verified: false,
        groups: ['g1'],
        roles: ['r1'],
      })
      host.oidc.setAutoConsentSubject('user-1')
      const ep = await host.start()

      const discovery = JSON.parse(
        (await call(ep.oidc, 'GET', '/realm/.well-known/openid-configuration')).body,
      ) as Record<string, string>
      assert.equal(discovery['issuer'], ISSUER)
      assert.equal(discovery['token_endpoint'], `${ISSUER}/token`)
      assert.equal(discovery['jwks_uri'], `${ISSUER}/jwks.json`)
      const loopbackDiscovery = (await (
        await loopbackFetch(ep.oidc, '/realm/.well-known/openid-configuration')
      ).json()) as Record<string, string>
      assert.equal(loopbackDiscovery['issuer'], ISSUER, 'byte-identical iss on every transport')

      const verifier = 'v'.repeat(64)
      const challenge = createHash('sha256').update(verifier).digest('base64url')
      const authorize = await loopbackFetch(
        ep.oidc,
        `/realm/authorize?response_type=code&client_id=web&redirect_uri=${encodeURIComponent(REDIRECT)}&scope=openid%20email&state=st8&nonce=n0&code_challenge=${challenge}&code_challenge_method=S256`,
      )
      assert.equal(authorize.status, 302)
      const location = new URL(authorize.headers.get('location') ?? '')
      assert.equal(`${location.origin}${location.pathname}`, REDIRECT)
      assert.equal(location.searchParams.get('state'), 'st8')
      const code = location.searchParams.get('code') ?? ''

      const basic = `Basic ${Buffer.from('web:s3cret').toString('base64')}`
      const form = { 'content-type': 'application/x-www-form-urlencoded', authorization: basic }
      const tokenBody = `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&code_verifier=${verifier}`
      const token = await call(ep.oidc, 'POST', '/realm/token', { headers: form, body: tokenBody })
      assert.equal(token.status, 200, token.body)
      const tokens = JSON.parse(token.body) as {
        access_token: string
        id_token: string
        refresh_token: string
      }
      const replay = await call(ep.oidc, 'POST', '/realm/token', { headers: form, body: tokenBody })
      assert.equal(JSON.parse(replay.body).error, 'invalid_grant', 'codes are single-use')

      const jwks = JSON.parse((await call(ep.oidc, 'GET', '/realm/jwks.json')).body) as {
        keys: Array<JsonWebKey & { kid: string }>
      }
      const idToken = decodeJwt(tokens.id_token)
      const jwk = jwks.keys.find(k => k.kid === idToken.header.kid)
      assert.ok(jwk !== undefined)
      assert.equal(idToken.header.alg, 'RS256')
      assert.ok(
        verify(
          'sha256',
          idToken.signed,
          createPublicKey({ key: jwk, format: 'jwk' }),
          idToken.signature,
        ),
      )
      assert.equal(idToken.payload['iss'], ISSUER)
      assert.equal(idToken.payload['aud'], 'web')
      assert.equal(idToken.payload['nonce'], 'n0')
      assert.equal(idToken.payload['email_verified'], false)
      assert.deepEqual(idToken.payload['groups'], ['g1'])

      const bearer = { authorization: `Bearer ${tokens.access_token}` }
      assert.equal(
        JSON.parse((await call(ep.oidc, 'GET', '/realm/userinfo', { headers: bearer })).body)
          .email_verified,
        false,
      )
      host.oidc.upsertSubject('user-1', {
        email: 'u1@lab.test',
        email_verified: true,
        groups: ['g1'],
        roles: ['r1'],
      })
      const flipped = JSON.parse(
        (await call(ep.oidc, 'GET', '/realm/userinfo', { headers: bearer })).body,
      ) as Record<string, unknown>
      assert.equal(flipped['email_verified'], true)
      assert.equal(flipped['sub'], 'user-1')
      assert.equal(
        (
          await call(ep.oidc, 'GET', '/realm/userinfo', {
            headers: { authorization: 'Bearer x.y.z' },
          })
        ).status,
        401,
      )

      await host.close()
      assert.equal(statSync(runtime.statePath).mode & 0o777, 0o600)
      await assert.rejects(
        LabExternalServicesHost.create(
          { issuer: ISSUER, tokenLifetimeSec: 600, captureBudgetBytes: 1024 },
          runtime,
        ),
        /already exists/,
      )

      const reloaded = await LabExternalServicesHost.load(runtime)
      try {
        assert.deepEqual(
          reloaded.oidc.publicJwk,
          host.oidc.publicJwk,
          'persisted signing JWK survives reload',
        )
        const ep2 = await reloaded.start()
        assert.equal((await call(ep2.oidc, 'GET', '/realm/jwks.json')).body, JSON.stringify(jwks))
        const after = JSON.parse(
          (await call(ep2.oidc, 'GET', '/realm/userinfo', { headers: bearer })).body,
        ) as Record<string, unknown>
        assert.equal(
          after['email_verified'],
          true,
          'claims survive reload; pre-reload access token still verifies',
        )
        const refresh = await call(ep2.oidc, 'POST', '/realm/token', {
          headers: form,
          body: `grant_type=refresh_token&refresh_token=${tokens.refresh_token}`,
        })
        assert.equal(refresh.status, 200, refresh.body)
        assert.equal(
          decodeJwt((JSON.parse(refresh.body) as { id_token: string }).id_token).payload[
            'email_verified'
          ],
          true,
        )
      } finally {
        await reloaded.close()
      }
      chmodSync(runtime.statePath, 0o644)
      await assert.rejects(LabExternalServicesHost.load(runtime), /mode 0600/)
      chmodSync(runtime.statePath, 0o600)
    })
  })

  test('SMTP delivery -> link extraction -> oversized 552 -> eviction raises SEED_RECIPE_DRIFT', async () => {
    await withHost(4096, async ({ host }) => {
      const ep = await host.start()
      const message = [
        'From: App <noreply@app.lab.test>',
        'To: alice@lab.test',
        'Subject: =?UTF-8?B?VmVyaWZ5IHlvdXIgZW1haWw=?=',
        'MIME-Version: 1.0',
        'Content-Type: multipart/alternative; boundary="b1"',
        '',
        '--b1',
        'Content-Type: text/plain; charset=utf-8',
        'Content-Transfer-Encoding: quoted-printable',
        '',
        'Confirm: https://app.lab.test/verify?token=3Dabc&uid=',
        '=3D42.',
        '--b1',
        'Content-Type: text/html',
        '',
        '<a href="https://app.lab.test/verify?token=abc&amp;next=%2Fhome">go</a>',
        '..leading dot line',
        '--b1--',
      ].join('\n')
      assert.match(
        await deliver(ep.smtp.socketPath, 'Alice@lab.test', message),
        /^250 .*queued as 1/,
      )
      const [mail] = host.smtp.list({ to: 'alice@lab.test', subjectIncludes: 'Verify' })
      assert.ok(mail !== undefined)
      assert.equal(mail.subject, 'Verify your email')
      assert.ok(mail.raw.includes('\r\n.leading dot line'), 'dot-unstuffed')
      assert.deepEqual(host.smtp.extractLinks(mail.seq), [
        'https://app.lab.test/verify?token=abc&uid=42',
        'https://app.lab.test/verify?token=abc&next=%2Fhome',
      ])

      const smtp = smtpClient(ep.smtp.socketPath)
      await smtp.reply()
      smtp.send('EHLO big\r\n')
      assert.match(await smtp.reply(), /250-SIZE 4096/)
      smtp.send('MAIL FROM:<a@lab.test> SIZE=999999\r\n')
      assert.match(await smtp.reply(), /^552 /)
      smtp.send('MAIL FROM:<a@lab.test>\r\nRCPT TO:<big@lab.test>\r\nDATA\r\n')
      await smtp.reply()
      await smtp.reply()
      await smtp.reply()
      smtp.send(`${'x'.repeat(100)}\r\n`.repeat(60) + '.\r\n')
      assert.match(await smtp.reply(), /^552 5\.3\.4/)
      smtp.send('NOOP\r\n')
      assert.match(await smtp.reply(), /^250 /, 'session survives a rejected oversized message')
      smtp.send('QUIT\r\n')
      await smtp.reply()
      smtp.end()
      assert.equal(host.smtp.telemetry().protocolErrors.message_too_large, 2)
      assert.deepEqual(host.smtp.list({ to: 'big@lab.test' }), [])

      const filler = `Subject: filler\n\n${'y'.repeat(70)}\n`.repeat(18)
      for (const rcpt of ['r2@lab.test', 'r3@lab.test', 'r4@lab.test'])
        assert.match(await deliver(ep.smtp.socketPath, rcpt, filler), /^250 /)
      assert.ok(host.smtp.telemetry().evictedEntries >= 1)
      assert.equal(host.smtp.list({ to: 'r4@lab.test' }).length, 1)
      const drift = (err: unknown): boolean =>
        err instanceof SeedRecipeDriftError &&
        err.code === 'SEED_RECIPE_DRIFT' &&
        err.stage === 'ext_capture_evicted'
      assert.throws(() => host.smtp.get(1), drift)
      assert.throws(() => host.smtp.extractLinks(1), drift)
      assert.throws(() => host.smtp.list({ to: 'alice@lab.test' }), drift)
      assert.throws(() => host.smtp.list({ subjectIncludes: 'Verify' }), drift)
      assert.deepEqual(
        host.smtp.list({ to: 'never@lab.test' }),
        [],
        'never-delivered recipient is a genuine empty',
      )
      assert.throws(() => host.smtp.get(99), RangeError)
    })
  })

  test('HTTP /sink capture, deterministic chat completions, programmed routes, zero control-plane routes', async () => {
    await withHost(8192, async ({ host }) => {
      const ep = await host.start()
      const hook = await call(ep.http, 'POST', '/sink/hooks/order?x=1', {
        headers: { 'content-type': 'application/json', 'x-sig': 'abc' },
        body: '{"id":7}',
      })
      assert.equal(hook.status, 200)
      const [captured] = host.http.exchanges('/sink/hooks/order')
      assert.ok(captured !== undefined)
      assert.equal(captured.method, 'POST')
      assert.equal(captured.path, '/sink/hooks/order?x=1')
      assert.ok(captured.headers.some(([k, v]) => k.toLowerCase() === 'x-sig' && v === 'abc'))
      assert.equal(Buffer.from(captured.bodyBase64, 'base64').toString('utf8'), '{"id":7}')

      host.http.setChatCompletionContent('{"label":"benign"}')
      const chatBody = JSON.stringify({
        model: 'gpt-lab',
        messages: [{ role: 'user', content: 'hi' }],
      })
      const chat = await call(ep.http, 'POST', '/v1/chat/completions', {
        headers: { 'content-type': 'application/json' },
        body: chatBody,
      })
      const completion = JSON.parse(chat.body) as {
        object: string
        model: string
        id: string
        choices: Array<{ message: { content: string } }>
      }
      assert.equal(completion.object, 'chat.completion')
      assert.equal(completion.model, 'gpt-lab')
      assert.equal(completion.choices[0]?.message.content, '{"label":"benign"}')
      const again = JSON.parse(
        (await call(ep.http, 'POST', '/v1/chat/completions', { body: chatBody })).body,
      ) as { id: string }
      assert.equal(again.id, completion.id, 'deterministic for identical requests')
      const stream = await call(ep.http, 'POST', '/v1/chat/completions', {
        body: JSON.stringify({ model: 'm', stream: true }),
      })
      assert.match(stream.body, /data: \[DONE\]\n\n$/)
      assert.equal(
        (await call(ep.http, 'POST', '/v1/chat/completions', { body: '{bad' })).status,
        400,
      )

      host.http.programRoute({
        method: 'GET',
        path: '/v1/models',
        status: 200,
        headers: [['content-type', 'application/json']],
        body: '{"data":[]}',
      })
      assert.equal((await call(ep.http, 'GET', '/v1/models')).body, '{"data":[]}')
      assert.equal(
        (await call(ep.http, 'POST', '/sink/big', { body: 'z'.repeat(9000) })).status,
        413,
      )
      assert.equal(host.http.telemetry().rejectedOversize, 1)

      const controlProbes = [
        '/control',
        '/admin',
        '/subjects',
        '/clients',
        '/routes',
        '/state',
        '/_kovo/state',
        '/realm/subjects',
        '/realm/clients',
        '/messages',
        '/inbox',
      ]
      for (const endpoint of [ep.oidc, ep.http]) {
        for (const path of controlProbes) {
          for (const method of ['GET', 'POST', 'PUT', 'DELETE']) {
            const res = await call(endpoint, method, path, {
              body: '{"sub":"attacker","claims":{"roles":["r9"]}}',
            })
            assert.ok(
              res.status === 404,
              `${method} ${path} must not exist on a target-facing listener (got ${res.status})`,
            )
          }
        }
      }
      assert.equal(host.oidc.snapshot().subjects.length, 0)
      assert.equal(host.http.snapshot().routes.length, 1)
    })
  })

  test('lab external host modules share no state with auth vault custody (import edges)', () => {
    const config = loadResolverConfig(process.cwd())
    const files = [
      'ext-mock-http.ts',
      'ext-mock-oidc.ts',
      'ext-mock-smtp.ts',
      'ext-oidc-issuance-ledger.ts',
      'lab-external-host.ts',
    ].map(f => `src/server/runtime/lab/${f}`)
    const allowed = new Set([...files, 'src/server/run-safety-budgets.ts'])
    for (const file of files) {
      for (const edge of extractResolvedImports(file, config)) {
        const ok =
          edge.isNodeBuiltin ||
          edge.specifier === 'zod' ||
          (edge.resolved !== null && allowed.has(edge.resolved))
        assert.ok(ok, `${file} imports ${edge.specifier}`)
      }
    }
  })
})
