/**
 * Redaction needles of the headers a browser sign-in was issued (real loopback app, real vault files):
 *   - a qualified session header is a primary needle whatever its length or padding, also beside a junk cookie, and stays
 *     one after every later sign-in replaced its value; so is every other value the sign-in issued;
 *   - a session file of the version that compared accounts (`issuedHeaders`) is no session any more, whatever its
 *     `headerType`; every value it recorded stays a primary needle, also after the next sign-in replaced the file.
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
  commitPersonaSessionSnapshot,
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
    const retired = [ORG, ...tokens.slice(0, current)]
    assert.deepEqual([...session.headerCustody!.retired].sort(), retired.sort())
    const needles = lab.needles()
    for (const seen of tokens.slice(0, current + 1)) assert.ok(needles.includes(seen), seen)
    assert.ok(needles.includes(ORG), 'left out of the session, but issued')
  }
  const file = readFileSync(path, 'utf8')
  const isolated = await lab.signIn('ada', { persist: false })
  assert.equal(isolated.session?.bundle?.attachments?.[0]?.headers?.['x-app-sid'], tokens[3])
  assert.equal(readFileSync(path, 'utf8'), file)
  // A refresh that qualifies nothing keeps every earlier token.
  commitPersonaSessionSnapshot(path, cookieSession())
  for (const token of tokens.slice(0, 3)) assert.ok(lab.needles().includes(token), token)
})

test('G4-C3 every session file with `issuedHeaders` is drained, and its values stay primary needles', async t => {
  const [first, second] = ['Sx7Lm2Rz9Wb4YcQv', 'Tk1qVx7Lm2Rz9Wb4']
  const retired = 's_18'
  for (const held of [
    { headerType: 'header', headerName: 'x-org-id', value: 'acme' },
    { headerType: 'cookie', value: 'locale=en' },
    { headerType: 'cookie', value: 'imported-session-state' },
    { headerType: 'bearer', value: 'Zk4vQ9sLw2Xn7Rb1' },
    {},
  ]) {
    const lab = await app(t, [first, second])
    const path = lab.persona().sessionPath!
    const old = { 'x-app-sid': '7f3a91', 'x-pin': 's_17', 'x-org-id': 'acme' }
    writeRaw(path, {
      ...{ ...held, adapterUsed: 'browser_session', scrubTokens: ['Q2xhZGFiblY4cQ=='] },
      issuedHeaders: { [lab.origin]: old },
      // The older version had qualified one of them: the others are needles all the same.
      headerCustody: {
        ...{ minted: { [lab.origin]: ['x-app-sid'] }, companions: {}, retired: [retired] },
      },
    })
    const kept = [...Object.values(old), retired, 'Q2xhZGFiblY4cQ==']
    if (held.headerType === 'bearer') kept.push(held.value)
    const label = JSON.stringify(held)
    assert.equal(readVerifiedSessionFile(path), null, label)
    assert.equal(lab.persona().session, null, label)
    assert.deepEqual(readLegacyIssuedHeaderNeedles(path).sort(), [...kept].sort(), label)
    for (const value of kept) assert.ok(lab.needles().includes(value), `${label}: ${value}`)
    assert.ok(!lab.needles().includes('imported-session-state'), 'no secret')

    await lab.signIn()
    assert.equal(lab.signIns(), 2, 'the old session is nothing to compare with')
    assert.deepEqual(lab.header(), { Cookie: 'locale=en', 'x-app-sid': second })
    const { session } = readVerifiedSessionFile(path)!
    for (const value of [...kept, first])
      assert.ok(session.headerCustody!.retired.includes(value), `${label}: ${value}`)
    assert.ok(!readFileSync(path, 'utf8').includes('issuedHeaders'))
    // A later session that qualifies nothing keeps them as well.
    commitPersonaSessionSnapshot(path, cookieSession())
    for (const value of [...kept, first, second])
      assert.ok(lab.needles().includes(value), `${label}: ${value}`)
  }
})

test('a cookie or bearer session without `issuedHeaders` keeps working', async t => {
  const bearer = 'Zk4vQ9sLw2Xn7Rb1'
  for (const [held, header] of [
    [cookieSession(), { Cookie: 'locale=en' }],
    [
      { ...cookieSession(), headerType: 'bearer' as const, value: bearer },
      { Authorization: `Bearer ${bearer}` },
    ],
  ] as const) {
    const lab = await app(t, [])
    const path = lab.persona().sessionPath!
    writeRaw(path, held)
    assert.equal(readVerifiedSessionFile(path)?.session.value, held.value)
    assert.deepEqual(readLegacyIssuedHeaderNeedles(path), [])
    assert.deepEqual(lab.header(), header)
  }
})

test('a companion is never taken out of the needles, and a replaced one stays among them', async t => {
  const lab = await app(t, [])
  const path = lab.persona().sessionPath!
  const project = 'proj-9f8e7d6c5b4a3210'
  const session = (companion: string) =>
    cookieSession({
      scrubTokens: [project],
      bundle: { v: 2, attachments: [{ origin: lab.origin, headers: { 'x-app-sid': 's_19' } }] },
      headerCustody: {
        minted: { [lab.origin]: ['X-App-Sid'] },
        companions: { [lab.origin]: { 'x-project-id': companion } },
        retired: [],
      },
    })
  const written = commitPersonaSessionSnapshot(path, session(project))
  assert.ok(written.scrubTokens?.includes(project))
  assert.deepEqual(written.headerCustody?.retired, [])
  for (const value of ['s_19', project]) assert.ok(lab.needles().includes(value), value)
  commitPersonaSessionSnapshot(path, session('p_20'))
  commitPersonaSessionSnapshot(path, session('p_21'))
  for (const value of ['p_20', 'p_21']) assert.ok(lab.needles().includes(value), value)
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
