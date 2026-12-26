/**
 * Mock OIDC IdP one-time consent tickets and the append-only issuance ledger: a host-minted ticket redeems exactly
 * once and only for its `persona -> sub` binding, a replayed / unknown ticket is refused (never falls back to the
 * auto-consent subject), raw registered `login_hint`s stay working but are stamped `legacy_hint`, and every code,
 * token, and userinfo response lands in a secret-free ledger that persists across snapshot / restore.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { oidcSeedView } from '../src/server/runtime/lab/seed-oidc-view.ts'

const ISSUER = 'http://mock-idp:8080/realm'
const REDIRECT = 'http://app.lab/callback'
const nowMs = (): number => 1_800_000_000_000

const sha = (value: string): string => createHash('sha256').update(value).digest('hex')

function provider(grantBudgetBytes = 256 * 1024): MockOidcProvider {
  const idp = MockOidcProvider.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, grantBudgetBytes },
    nowMs,
  )
  idp.upsertClient({ clientId: 'web', clientSecret: 's3cret', redirectUris: [REDIRECT] })
  idp.upsertClient({ clientId: 'spa', clientSecret: null, redirectUris: [REDIRECT] })
  idp.upsertSubject('alice-sub', { email: 'alice@lab.test', email_verified: true })
  idp.upsertSubject('bob-sub', { email: 'bob@lab.test' })
  return idp
}

function authorize(idp: MockOidcProvider, extra: Record<string, string>, clientId = 'web'): URL {
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: REDIRECT,
    response_type: 'code',
    scope: 'openid email',
    ...extra,
  })
  const reply = idp.handle({
    method: 'GET',
    path: `/realm/authorize?${query}`,
    headers: [],
    body: Buffer.alloc(0),
  })
  assert.equal(reply.status, 302)
  const location = reply.headers.find(([k]) => k === 'location')?.[1]
  assert.ok(location !== undefined)
  return new URL(location)
}

function exchange(idp: MockOidcProvider, code: string): Record<string, string> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT,
    client_id: 'web',
    client_secret: 's3cret',
  })
  const reply = idp.handle({
    method: 'POST',
    path: '/realm/token',
    headers: [],
    body: Buffer.from(body.toString()),
  })
  assert.equal(reply.status, 200, reply.body)
  return JSON.parse(reply.body) as Record<string, string>
}

function jwtPayload(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >
}

describe('mock OIDC one-time consent tickets', () => {
  test('a ticket redeems once for its bound subject; replay is refused', () => {
    const idp = provider()
    const ticket = idp.issueConsentTicket('alice', 'alice-sub')
    assert.ok(!JSON.stringify(idp.snapshot()).includes(ticket), 'only the ticket digest is stored')
    const first = authorize(idp, { login_hint: ticket })
    const code = first.searchParams.get('code')
    assert.ok(code !== null)
    assert.equal(jwtPayload(exchange(idp, code)['id_token'] ?? '')['sub'], 'alice-sub')

    const replay = authorize(idp, { login_hint: ticket })
    assert.equal(replay.searchParams.get('error'), 'access_denied')
    assert.equal(replay.searchParams.get('code'), null)
    const forged = authorize(idp, { login_hint: `${ticket.slice(0, -2)}xx` })
    assert.equal(forged.searchParams.get('error'), 'access_denied')
  })

  test('a failed authorize does not burn the ticket; re-issue revokes the previous one', () => {
    const idp = provider()
    const ticket = idp.issueConsentTicket('alice', 'alice-sub')
    const noPkce = authorize(idp, { login_hint: ticket }, 'spa')
    assert.equal(noPkce.searchParams.get('error'), 'invalid_request')
    const reissued = idp.issueConsentTicket('alice', 'alice-sub')
    assert.equal(authorize(idp, { login_hint: ticket }).searchParams.get('error'), 'access_denied')
    assert.ok(authorize(idp, { login_hint: reissued }).searchParams.get('code') !== null)
  })

  test('cross-persona binding is refused and a ticket for a removed subject never redeems', () => {
    const idp = provider()
    idp.issueConsentTicket('alice', 'alice-sub')
    assert.throws(() => idp.issueConsentTicket('bob', 'alice-sub'), /bound to another persona/)
    assert.throws(() => idp.issueConsentTicket('alice', 'bob-sub'), /bound to another subject/)
    assert.throws(() => idp.issueConsentTicket('carol', 'nobody'), /not registered/)
    const bobTicket = idp.issueConsentTicket('bob', 'bob-sub')
    idp.removeSubject('bob-sub')
    idp.upsertSubject('bob-sub', { email: 'bob@lab.test' })
    assert.equal(
      authorize(idp, { login_hint: bobTicket }).searchParams.get('error'),
      'access_denied',
    )
  })

  test('raw registered login_hint still works but is stamped legacy_hint; no hint is login_required', () => {
    const idp = provider()
    assert.ok(authorize(idp, { login_hint: 'bob-sub' }).searchParams.get('code') !== null)
    const unhinted = authorize(idp, {})
    assert.equal(unhinted.searchParams.get('error'), 'login_required')
    assert.equal(unhinted.searchParams.get('code'), null)
    const codes = idp.snapshotIssuanceLedger().records.filter(r => r.kind === 'code')
    assert.deepEqual(
      codes.map(r => [r.sub, r.consent, r.consentPersona]),
      [['bob-sub', 'legacy_hint', null]],
    )
  })
})

describe('mock OIDC issuance ledger', () => {
  test('code -> tokens -> userinfo -> refresh are recorded with digests and consent provenance', () => {
    const idp = provider()
    const ticket = idp.issueConsentTicket('alice', 'alice-sub')
    const code = authorize(idp, { login_hint: ticket }).searchParams.get('code') ?? ''
    const tokens = exchange(idp, code)
    const accessToken = tokens['access_token'] ?? ''
    const idToken = tokens['id_token'] ?? ''
    const userinfo = idp.handle({
      method: 'GET',
      path: '/realm/userinfo',
      headers: [['authorization', `Bearer ${accessToken}`]],
      body: Buffer.alloc(0),
    })
    assert.equal(userinfo.status, 200)
    const refreshed = idp.handle({
      method: 'POST',
      path: '/realm/token',
      headers: [],
      body: Buffer.from(
        new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tokens['refresh_token'] ?? '',
          client_id: 'web',
          client_secret: 's3cret',
        }).toString(),
      ),
    })
    assert.equal(refreshed.status, 200)

    const ledger = idp.snapshotIssuanceLedger()
    assert.equal(ledger.evicted, 0)
    assert.deepEqual(
      ledger.records.map(r => [
        r.seq,
        r.kind,
        r.consent,
        r.consentPersona,
        r.hasPkce,
        r.redirectUri,
      ]),
      [
        [0, 'code', 'consent_ticket', 'alice', false, REDIRECT],
        [1, 'access_token', 'consent_ticket', 'alice', false, REDIRECT],
        [2, 'id_token', 'consent_ticket', 'alice', false, REDIRECT],
        [3, 'userinfo', 'consent_ticket', 'alice', null, null],
        [4, 'access_token', 'consent_ticket', 'alice', null, null],
        [5, 'id_token', 'consent_ticket', 'alice', null, null],
      ],
    )
    for (const record of ledger.records) {
      assert.equal(record.issuer, ISSUER)
      assert.equal(record.sub, 'alice-sub')
      assert.equal(record.clientId, 'web')
      // Each record reflects its own artifact: access tokens carry no `email_verified` claim.
      assert.equal(record.emailVerified, record.kind === 'access_token' ? 'absent' : true)
    }
    const [codeRec, accessRec, idRec, userinfoRec] = ledger.records
    assert.equal(codeRec?.artifactSha256, sha(code))
    assert.equal(codeRec?.signatureSha256, null)
    assert.equal(accessRec?.artifactSha256, sha(accessToken))
    assert.equal(idRec?.artifactSha256, sha(idToken))
    assert.equal(idRec?.signatureSha256, sha(idToken.split('.')[2] ?? ''))
    assert.equal(userinfoRec?.artifactSha256, sha(userinfo.body))
    assert.deepEqual(codeRec?.claims, [
      ['email', sha(JSON.stringify('alice@lab.test'))],
      ['email_verified', sha('true')],
    ])
    const serialized = JSON.stringify(ledger)
    for (const secret of [
      code,
      accessToken,
      idToken,
      ticket,
      'alice@lab.test',
      tokens['refresh_token'] ?? '',
    ])
      assert.ok(!serialized.includes(secret), 'ledger carries digests only')

    ledger.records.length = 0
    assert.equal(idp.snapshotIssuanceLedger().records.length, 6, 'snapshots are copies')
    const restored = MockOidcProvider.restore(idp.snapshot(), nowMs)
    assert.deepEqual(restored.snapshotIssuanceLedger(), idp.snapshotIssuanceLedger())
  })

  test('email_verified absence is recorded, and an evicted mint leaves userinfo unattributed', () => {
    const idp = provider(4 * 1024)
    const code = authorize(idp, { login_hint: 'bob-sub' }).searchParams.get('code') ?? ''
    const accessToken = exchange(idp, code)['access_token'] ?? ''
    assert.equal(idp.snapshotIssuanceLedger().records[0]?.emailVerified, 'absent')
    for (let i = 0; i < 12; i += 1) authorize(idp, { login_hint: 'bob-sub' })
    idp.handle({
      method: 'GET',
      path: '/realm/userinfo',
      headers: [['authorization', `Bearer ${accessToken}`]],
      body: Buffer.alloc(0),
    })
    const ledger = idp.snapshotIssuanceLedger()
    assert.ok(ledger.evicted > 0, 'eviction is counted')
    assert.equal(ledger.nextSeq, ledger.records.length + ledger.evicted)
    assert.ok(Buffer.byteLength(JSON.stringify(ledger.records)) <= 4 * 1024)
    const last = ledger.records.at(-1)
    assert.equal(last?.kind, 'userinfo')
    assert.equal(last?.consent, 'unattributed')
  })

  test('seed oidc view: per-persona ticket redeems; the ledger snapshot persists through ext-host-state reload', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-oidc-ct-'))
    try {
      const host = await LabExternalServicesHost.create(
        { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 },
        { statePath: join(dir, 'ext.json'), socketDir: dir, loopback: 'disabled', nowMs },
      )
      host.oidc.upsertClient({ clientId: 'web', clientSecret: 's3cret', redirectUris: [REDIRECT] })
      const emails = new Map([['alice', 'alice@lab.test']])
      const view = oidcSeedView(host, { personas: [{ handle: 'alice' }, { handle: 'bob' }] }, h =>
        emails.get(h),
      )
      assert.deepEqual(Object.keys(view.subjects), ['alice'])
      const ticket = view.subjects['alice']?.consentTicket ?? ''
      authorize(host.oidc, { login_hint: ticket })
      const snapshot = host.oidc.snapshotIssuanceLedger()
      assert.deepEqual(
        snapshot.records.map(r => [r.kind, r.sub, r.consent, r.consentPersona]),
        [['code', 'alice', 'consent_ticket', 'alice']],
      )
      const again = oidcSeedView(host, { personas: [{ handle: 'alice' }] }, h => emails.get(h))
      assert.equal(again.issuances.records.length, 1)
      assert.notEqual(again.subjects['alice']?.consentTicket, ticket)
      await host.persist()
      const reloaded = await LabExternalServicesHost.load({
        statePath: join(dir, 'ext.json'),
        socketDir: dir,
        loopback: 'disabled',
        nowMs,
      })
      assert.deepEqual(reloaded.oidc.snapshotIssuanceLedger(), snapshot)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

test('oidcSeedView: a persona handle named after an Object.prototype member keeps its own subject view', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oidc-handle-'))
  try {
    const host = await LabExternalServicesHost.create(
      { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 },
      { statePath: join(dir, 'ext.json'), socketDir: dir, loopback: 'disabled', nowMs },
    )
    const { subjects } = oidcSeedView(
      host,
      { personas: [{ handle: '__proto__' }, { handle: 'alice' }] },
      () => 'persona@lab.test',
    )
    assert.deepEqual(
      Object.entries(subjects).map(([handle, view]) => [handle, view.sub]),
      [
        ['__proto__', '__proto__'],
        ['alice', 'alice'],
      ],
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
