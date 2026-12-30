/**
 * The tokens of the lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`), beyond the recorded questions:
 * what is refused although it looks right, who counts as the administrator, and the certificates the keys are published as.
 * Tokens are made with `node:crypto`, not with the service's own code. Loopback only.
 */
import assert from 'node:assert/strict'
import { createPrivateKey, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { certificateOf } from '../packages/cli/assets/lab-firebase/certificate.mjs'
import { jwtOf, newKey, partsOf, PROJECT, startRig } from './helpers/lab-firebase-rig.mjs'

const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
/** The same bytes written differently: the last character's unused bits are changed. @param {string} text */
const respelled = text => {
  const other = `${text.slice(0, -1)}${BASE64URL[BASE64URL.indexOf(text.at(-1)) + 1]}`
  assert.deepEqual(Buffer.from(other, 'base64url'), Buffer.from(text, 'base64url'))
  return other
}
const errorOf = answer => answer.body.error.message ?? answer.body.error

test('a key is published as a certificate that Node reads, the same one each time', () => {
  const key = newKey()
  const pem = certificateOf(key, 'securetoken.system.gserviceaccount.com')
  assert.equal(certificateOf(key, 'securetoken.system.gserviceaccount.com'), pem)
  const certificate = new X509Certificate(pem)
  assert.equal(certificate.subject, 'CN=securetoken.system.gserviceaccount.com')
  assert.ok(certificate.verify(certificate.publicKey))
  assert.ok(certificate.checkPrivateKey(key))
  assert.ok(
    new Date(certificate.validFrom) < new Date() && new Date(certificate.validTo) > new Date(),
  )
})

test('an ID token is refused in another spelling, from another lab, and with a wrong claim under the right key', async t => {
  const lab = await startRig(t)
  const { idToken } = await lab.person()
  assert.equal((await lab.lookup(idToken)).status, 200)
  const key = createPrivateKey(
    JSON.parse(readFileSync(join(lab.dir, 'keys.json'), 'utf8')).idTokenKey,
  )
  const { header, claims } = partsOf(idToken)
  const signed = (headerChange, claimChange) =>
    lab.lookup(jwtOf({ ...header, ...headerChange }, { ...claims, ...claimChange }, key))
  assert.equal((await signed({}, {})).status, 200)
  for (const change of [
    { aud: 'another-project' },
    { iss: 'https://securetoken.google.com/another-project' },
    { exp: undefined },
  ])
    assert.equal(errorOf(await signed({}, change)), 'INVALID_ID_TOKEN', JSON.stringify(change))
  for (const change of [{ kid: undefined }, { alg: 'HS256' }, { crit: ['b64'] }])
    assert.equal(errorOf(await signed(change, {})), 'INVALID_ID_TOKEN', JSON.stringify(change))
  assert.equal(errorOf(await lab.lookup(respelled(idToken))), 'INVALID_ID_TOKEN')
  assert.equal(errorOf(await lab.lookup(`${idToken}=`)), 'INVALID_ID_TOKEN')
  const other = await startRig(t)
  assert.equal(errorOf(await other.lookup(idToken)), 'INVALID_ID_TOKEN')
})

test('a renewal token is refused when any part of it changes, and in another lab', async t => {
  const lab = await startRig(t)
  const { refreshToken } = await lab.person()
  for (const at of [0, 15, 16, 37, 38, refreshToken.length - 2]) {
    const changed = `${refreshToken.slice(0, at)}${refreshToken[at] === 'A' ? 'B' : 'A'}${refreshToken.slice(at + 1)}`
    assert.equal(errorOf(await lab.renew(changed)), 'INVALID_REFRESH_TOKEN', `character ${at}`)
  }
  assert.equal(errorOf(await lab.renew(`${refreshToken}=`)), 'INVALID_REFRESH_TOKEN')
  const other = await startRig(t)
  assert.equal(errorOf(await other.renew(refreshToken)), 'INVALID_REFRESH_TOKEN')
})

test('a renewal token is no access token of the administrator, and the other way round', async t => {
  const lab = await startRig(t)
  const { refreshToken } = await lab.person()
  const access = (await lab.accessToken()).body.access_token
  assert.equal(
    (await lab.admin('accounts:lookup', {}, { authorization: `Bearer ${refreshToken}` })).status,
    401,
  )
  assert.equal(errorOf(await lab.renew(access)), 'INVALID_REFRESH_TOKEN')
})

test("only an assertion of the lab's own service account gives an access token, and that runs out", async t => {
  const lab = await startRig(t)
  const at = lab.seconds()
  const refused = [
    ['another key', {}, newKey()],
    ['another account', { iss: `other@${PROJECT}.iam.gserviceaccount.com` }],
    ['on behalf of somebody', { sub: 'ada@app-a.test' }],
    ['another audience', { aud: 'https://example.com/token' }],
    ['run out', { iat: at - 7200, exp: at - 3600 }],
    ['valid for two hours', { exp: at + 7200 }],
    ['no end', { exp: undefined }],
    [
      'no scope that covers accounts',
      { scope: 'https://www.googleapis.com/auth/devstorage.read_only' },
    ],
  ]
  for (const [name, claims, key] of refused)
    assert.equal((await lab.accessToken(claims, key)).status, 400, name)
  // The error has the form OAuth libraries read.
  assert.equal(
    (await lab.accessToken({ aud: 'https://example.com/token' })).body.error,
    'invalid_grant',
  )

  const { access_token: token, expires_in: seconds } = (await lab.accessToken()).body
  const as = { authorization: `Bearer ${token}` }
  assert.equal((await lab.admin('accounts:lookup', {}, as)).status, 200)
  const elsewhere = await lab.ask(
    'identitytoolkit.googleapis.com',
    '/v1/projects/another-project/accounts:lookup',
    { headers: as, body: '{}' },
  )
  assert.equal(elsewhere.status, 403)
  lab.pass(seconds)
  assert.equal((await lab.admin('accounts:lookup', {}, as)).status, 401)
})

test('the administrator cannot set validSince back, so an ended session stays ended', async t => {
  const lab = await startRig(t)
  const { localId, refreshToken } = await lab.person()
  lab.pass(4)
  await lab.admin('accounts:update', { localId, validSince: String(lab.seconds()) })
  await lab.admin('accounts:update', { localId, validSince: '1' })
  assert.equal(errorOf(await lab.renew(refreshToken)), 'TOKEN_EXPIRED')
})

test('a new account under the id of a deleted one does not bring its sessions back', async t => {
  const lab = await startRig(t)
  const signIn = async () =>
    (
      await lab.call('signInWithCustomToken', {
        token: lab.customToken('u-1'),
        returnSecureToken: true,
      })
    ).body
  const before = await signIn()
  lab.pass(4)
  await lab.admin('accounts:delete', { localId: 'u-1' })
  assert.equal((await signIn()).isNewUser, true)
  assert.equal(errorOf(await lab.renew(before.refreshToken)), 'TOKEN_EXPIRED')
  assert.equal(errorOf(await lab.lookup(before.idToken)), 'TOKEN_EXPIRED')
})

test('claims of a custom token stay with its session only', async t => {
  const lab = await startRig(t)
  const signIn = async changes =>
    (
      await lab.call('signInWithCustomToken', {
        token: lab.customToken('u-1', changes),
        returnSecureToken: true,
      })
    ).body
  const withRole = await signIn({ claims: { role: 'admin' } })
  const plain = await signIn({})
  const renewedRole = async ({ refreshToken }) =>
    partsOf((await lab.renew(refreshToken)).body.id_token).claims.role
  assert.equal(await renewedRole(withRole), 'admin')
  assert.equal(await renewedRole(plain), undefined)
})

test('two sign-ups at once with the same address make one account', async t => {
  const lab = await startRig(t)
  const signUp = () => lab.call('signUp', { email: 'twice@app-a.test', password: 'right-password' })
  const statuses = (await Promise.all([signUp(), signUp(), signUp()])).map(({ status }) => status)
  assert.deepEqual(statuses.sort(), [200, 400, 400])
})

test('a session cookie is no custom token and carries the claims of the ID token', async t => {
  const lab = await startRig(t)
  const { localId, refreshToken } = await lab.person()
  await lab.admin('accounts:update', { localId, customAttributes: '{"role":"admin"}' })
  const idToken = (await lab.renew(refreshToken)).body.id_token
  const { sessionCookie } = (
    await lab.admin('createSessionCookie', { idToken, validDuration: 300 })
  ).body
  const { claims } = partsOf(sessionCookie)
  assert.deepEqual([claims.role, claims.exp - claims.iat], ['admin', 300])
  assert.equal(
    errorOf(await lab.call('signInWithCustomToken', { token: sessionCookie })),
    'INVALID_CUSTOM_TOKEN',
  )
  // Signed with the right service account key, but as an ID token would be: still no way in.
  const forged = jwtOf(
    { kid: partsOf(idToken).header.kid },
    partsOf(idToken).claims,
    lab.accountKey,
  )
  assert.equal(
    errorOf(await lab.call('signInWithCustomToken', { token: forged })),
    'INVALID_CUSTOM_TOKEN',
  )
})
