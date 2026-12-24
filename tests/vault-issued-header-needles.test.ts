/**
 * Redaction needles of the headers a browser sign-in was issued (real loopback app, real vault files):
 *   - a qualified session header is a primary needle whatever its length or padding, also beside a junk cookie, and stays
 *     one after every later sign-in replaced its value; the tenant selector beside it is never one;
 *   - a value only an older session file recorded is a needle by its shape alone, never at the primary tier; an older
 *     header session is no session any more, an older cookie or bearer one still is.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  readLegacyIssuedHeaderNeedles,
  readVerifiedSessionFile,
} from '../src/server/boundary/custody/vault-credential-files.ts'
import { looksLikeCookieHeaderString } from '../src/server/boundary/custody/vault-secret-needles.ts'
import {
  type MintedPersonaSession,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import { issuedHeaderLab } from './helpers/issued-header-lab.ts'

const ORG = 'org-7f3a'

/** An app that answers sign-ins with `tokens` in turn; its API reads only `x-app-sid`. */
const app = (t: TestContext, tokens: readonly string[]) =>
  issuedHeaderLab(t, {
    issue: n => ({ 'x-app-sid': tokens[n - 1]!, 'x-org-id': ORG }),
    answer: headers => ({ status: tokens.includes(String(headers['x-app-sid'])) ? 200 : 401 }),
    cookies: [{ name: 'locale', value: 'en' }],
  })

const cookieSession = (extra: Partial<MintedPersonaSession> = {}): MintedPersonaSession => ({
  headerType: 'cookie',
  value: 'locale=en',
  adapterUsed: 'browser_session',
  ...extra,
})
const writeRaw = (path: string, payload: unknown) => {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  writeFileSync(path, JSON.stringify(payload), { mode: 0o600 })
}

test('short and base64 session tokens beside a junk cookie stay needles across sign-ins', async t => {
  const tokens = ['s_19', 'Q2xhZGFiblY4cQ==', 's_21', 's_22']
  const lab = await app(t, tokens)
  const path = lab.persona().sessionPath!
  // The first login is a pair; every later one a single sign-in.
  for (const current of [1, 2]) {
    await lab.signIn()
    assert.deepEqual(lab.header(), { Cookie: 'locale=en', 'x-app-sid': tokens[current]! })
    const { session } = readVerifiedSessionFile(path)!
    assert.deepEqual(session.headerCustody?.minted, { [lab.origin]: ['x-app-sid'] })
    assert.deepEqual([...session.headerCustody!.retired].sort(), tokens.slice(0, current).sort())
    const needles = lab.needles()
    for (const seen of tokens.slice(0, current + 1)) assert.ok(needles.includes(seen), seen)
    assert.ok(!needles.includes(ORG), 'the selector beside a qualified token is no secret')
  }
  const file = readFileSync(path, 'utf8')
  const isolated = await lab.signIn('ada', { persist: false })
  assert.equal(isolated.session?.bundle?.attachments?.[0]?.headers?.['x-app-sid'], tokens[3])
  assert.equal(readFileSync(path, 'utf8'), file)
  // A refresh that qualifies nothing keeps every earlier token.
  writePersonaSessionFile(path, cookieSession())
  for (const token of tokens.slice(0, 3)) assert.ok(lab.needles().includes(token), token)
})

test('G4-C3 an older header session is no session any more, and its values stay heuristic needles', async t => {
  const lab = await app(t, ['Sx7Lm2Rz9Wb4YcQv', 'Tk1qVx7Lm2Rz9Wb4'])
  const path = lab.persona().sessionPath!
  const old = { 'x-app-sid': 'Q2xhZGFiblY4cQ==', 'x-org-id': 'acme' }
  writeRaw(path, {
    ...{
      headerType: 'header',
      headerName: 'x-org-id',
      value: 'acme',
      adapterUsed: 'browser_session',
    },
    issuedHeaders: { [lab.origin]: old },
  })
  assert.equal(readVerifiedSessionFile(path), null)
  assert.deepEqual(readLegacyIssuedHeaderNeedles(path).sort(), Object.values(old).sort())
  assert.ok(lab.needles().includes('Q2xhZGFiblY4cQ=='))
  assert.ok(!lab.needles().includes('acme'), 'never the primary tier, which takes four characters')

  await lab.signIn()
  assert.equal(lab.signIns(), 2, 'the old session is nothing to compare with')
  const { session } = readVerifiedSessionFile(path)!
  assert.deepEqual(session.headerCustody?.retired, ['Sx7Lm2Rz9Wb4YcQv'])
  assert.ok(!readFileSync(path, 'utf8').includes('issuedHeaders'))
  assert.ok(lab.needles().includes('Q2xhZGFiblY4cQ=='))
  assert.ok(!lab.needles().includes('acme'))
})

test('an older cookie or bearer session keeps working, with its issued values as heuristic needles', async t => {
  const token = 'Q2xhZGFiblY4cQ=='
  const bearer = 'Zk4vQ9sLw2Xn7Rb1'
  for (const held of [
    cookieSession(),
    { ...cookieSession(), headerType: 'bearer' as const, value: bearer },
  ]) {
    const lab = await app(t, [])
    const path = lab.persona().sessionPath!
    writeRaw(path, {
      ...held,
      issuedHeaders: { [lab.origin]: { 'x-a': token, 'x-org-id': 'acme' } },
    })
    const { session } = readVerifiedSessionFile(path)!
    assert.equal(session.value, held.value)
    assert.ok(!('issuedHeaders' in session))
    assert.equal(session.headerCustody, undefined, 'never retired as a credential')
    assert.deepEqual(
      lab.header(),
      held.headerType === 'bearer'
        ? { Authorization: `Bearer ${bearer}` }
        : { Cookie: 'locale=en' },
    )
    assert.ok(lab.needles().includes(token))
    assert.ok(!lab.needles().includes('acme'))
    writePersonaSessionFile(path, cookieSession())
    assert.ok(lab.needles().includes(token), 'also after the next session')
  }
})

test('recorded values without a session are heuristic needles', async t => {
  const lab = await app(t, [])
  const path = lab.persona().sessionPath!
  const issued = { 'x-session': 'Q2xhZGFiblY4cQ==', 'x-org-id': 'acme' }
  writeRaw(path, { issuedHeaders: { [lab.origin]: issued } })
  assert.equal(readVerifiedSessionFile(path), null)
  assert.deepEqual(readLegacyIssuedHeaderNeedles(path), Object.values(issued))
  assert.ok(lab.needles().includes('Q2xhZGFiblY4cQ=='))
  assert.ok(!lab.needles().includes('acme'))
})

test('a companion of a held session is no secret', async t => {
  const lab = await app(t, [])
  const project = 'proj-9f8e7d6c5b4a3210'
  writePersonaSessionFile(
    lab.persona().sessionPath!,
    cookieSession({
      scrubTokens: [project],
      bundle: { v: 2, attachments: [{ origin: lab.origin, headers: { 'x-app-sid': 's_19' } }] },
      headerCustody: {
        minted: { [lab.origin]: ['X-App-Sid'] },
        companions: { [lab.origin]: { 'x-project-id': project } },
        retired: [],
      },
    }),
  )
  assert.ok(lab.needles().includes('s_19'))
  assert.ok(!lab.needles().includes(project))
})

test('a session file with malformed header custody fails closed', async t => {
  const lab = await app(t, [])
  const path = lab.persona().sessionPath!
  const custody = { minted: {}, companions: {}, retired: [], extra: 1 }
  writeRaw(path, { ...cookieSession(), headerCustody: custody })
  assert.throws(() => readVerifiedSessionFile(path), /Invalid persona session header custody/)
})

test('trailing base64 padding is not a cookie pair', () => {
  for (const token of ['Q2xhZGFiblY4cQ==', 'c2Vzc2lvbi10b2tlbjE='])
    assert.equal(looksLikeCookieHeaderString(token), false, token)
  for (const cookie of ['sid=abc', 'sid=YWJjZA==', 'sid=abc; theme=', 'a=; b='])
    assert.equal(looksLikeCookieHeaderString(cookie), true, cookie)
})
