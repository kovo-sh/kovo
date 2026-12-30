/**
 * The tokens of the lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`), beyond the recorded questions:
 * what is refused although it looks right, who counts as the administrator, and the certificates the keys are published as.
 * Tokens are made with `node:crypto`, not with the service's own code. Loopback only.
 */
import assert from 'node:assert/strict'
import { createPrivateKey, createPublicKey, verify, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { TOKEN_ADDRESSES } from '../packages/cli/assets/lab-firebase/administrator.mjs'
import { certificateOf } from '../packages/cli/assets/lab-firebase/certificate.mjs'
import {
  jwtOf,
  newKey,
  OTHER_KEY,
  partsOf,
  PROJECT,
  startRig,
} from './helpers/lab-firebase-rig.mjs'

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
    ['another account', { iss: `other@${PROJECT}.iam.gserviceaccount.com` }],
    ['on behalf of somebody', { sub: 'ada@app-a.test' }],
    ['more than one audience', { aud: TOKEN_ADDRESSES }],
    ['no audience', { aud: undefined }],
    ['no end', { exp: undefined }],
    [
      'no scope that covers accounts',
      { scope: 'https://www.googleapis.com/auth/devstorage.read_only' },
    ],
  ]
  for (const [name, claims, key] of refused)
    assert.equal((await lab.accessToken(claims, key)).status, 400, name)

  // Each address of Google's takes an assertion made for any of them, and none signed with another key.
  assert.equal(TOKEN_ADDRESSES.length, 3)
  for (const address of TOKEN_ADDRESSES)
    for (const aud of TOKEN_ADDRESSES) {
      const { access_token: as } = (await lab.accessToken({ aud }, undefined, address)).body
      const authorization = `Bearer ${as}`
      assert.equal((await lab.admin('accounts:lookup', {}, { authorization })).status, 200, address)
      const forged = await lab.accessToken({ aud }, OTHER_KEY, address)
      assert.equal(errorOf(forged), 'invalid_grant')
    }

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

test('the token keys are the same as certificates and as a key set, and the issuer of the project leads to the set', async t => {
  const lab = await startRig(t)
  const get = address => {
    const { host, pathname } = new URL(address)
    return lab.ask(host, pathname, { method: 'GET' })
  }
  const issuer = `https://securetoken.google.com/${PROJECT}`
  const about = (await get(`${issuer}/.well-known/openid-configuration`)).body
  assert.equal(about.issuer, issuer)
  assert.deepEqual(about.id_token_signing_alg_values_supported, ['RS256'])
  const { keys } = (await get(about.jwks_uri)).body
  assert.equal(keys.length, 1)
  assert.deepEqual(Object.keys(keys[0]).sort(), ['alg', 'e', 'kid', 'kty', 'n', 'use'])
  const { idToken } = await lab.person()
  const { header, claims } = partsOf(idToken)
  assert.deepEqual([header.kid, claims.iss], [keys[0].kid, about.issuer])
  const [head, body, signature] = idToken.split('.')
  const key = createPublicKey({ key: keys[0], format: 'jwk' })
  assert.ok(
    verify('sha256', Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url')),
  )
  const metadata = 'https://www.googleapis.com/robot/v1/metadata/x509/'
  const certificates = await get(`${metadata}securetoken@system.gserviceaccount.com`)
  assert.ok(new X509Certificate(certificates.body[header.kid]).publicKey.equals(key))
})

test('the administrator makes, lists and changes accounts; what the lab does not keep is refused', async t => {
  const lab = await startRig(t)
  const { create, list } = lab
  const eve = { localId: 'eve', email: 'Eve@app-a.test', password: 'made-this', displayName: 'Eve' }
  assert.deepEqual((await create({ ...eve, emailVerified: true })).body, {
    kind: 'identitytoolkit#SignupNewUserResponse',
    localId: 'eve',
    email: 'eve@app-a.test',
  })
  const { idToken } = (await lab.signIn(eve.email, eve.password)).body
  const { claims } = partsOf(idToken)
  assert.deepEqual([claims.sub, claims.email_verified, claims.name], ['eve', true, 'Eve'])
  assert.equal(
    (
      await create({
        localId: 'off',
        email: 'off@app-a.test',
        password: 'made-this',
        disabled: true,
      })
    ).status,
    200,
  )
  assert.equal(errorOf(await lab.signIn('off@app-a.test', 'made-this')), 'USER_DISABLED')
  assert.match(errorOf(await create({ phoneNumber: '+15555550100' })), /^UNEXPECTED_PARAMETER/)
  assert.match(errorOf(await list({ tenantId: 'x' })), /^UNEXPECTED_PARAMETER/)

  const update = body => lab.admin('accounts:update', { localId: 'eve', ...body })
  const photoUrl = 'https://app-a.test/a.png'
  const changed = (await update({ displayName: 'Eva', photoUrl, emailVerified: false })).body
  assert.deepEqual([changed.displayName, changed.emailVerified], ['Eva', false])
  assert.deepEqual([changed.photoUrl, changed.providerUserInfo[0].photoUrl], [photoUrl, photoUrl])
  // The list shows an account as a lookup does.
  const { users } = (await list({})).body
  assert.deepEqual(
    users.map(({ localId }) => localId),
    ['eve', 'off'],
  )
  assert.deepEqual(users[0], (await lab.lookup(idToken)).body.users[0])
  const without = (await update({ deleteAttribute: ['DISPLAY_NAME', 'PHOTO_URL'] })).body
  assert.deepEqual([without.displayName, without.photoUrl], [undefined, undefined])
  assert.match(errorOf(await update({ deleteAttribute: ['PASSWORD'] })), /^UNEXPECTED_PARAMETER/)
  assert.match(errorOf(await update({ password: '' })), /^WEAK_PASSWORD/)

  // What is refused changes nothing: no credential, the emulator's word, a user's own token.
  for (const token of [null, 'owner', idToken]) {
    const headers = token === null ? {} : { authorization: `Bearer ${token}` }
    const change = { localId: 'eve', email: 'taken@app-a.test' }
    assert.equal((await lab.admin('accounts:update', change, headers)).status, 401)
  }
  assert.equal((await lab.signIn(eve.email, eve.password)).status, 200)
})

test('an account whose address the administrator changed signs in with the new one, not with the old, and stays signed in', async t => {
  const lab = await startRig(t)
  const { localId, email, password, refreshToken } = await lab.person()
  const update = body => lab.admin('accounts:update', { localId, ...body })
  assert.equal((await update({ email: 'New@App-A.test', password: 'short' })).status, 200)
  assert.equal(errorOf(await lab.signIn(email, 'short')), 'INVALID_LOGIN_CREDENTIALS')
  assert.equal(errorOf(await lab.signIn('new@app-a.test', password)), 'INVALID_LOGIN_CREDENTIALS')
  assert.equal((await lab.signIn('new@app-a.test', 'short')).status, 200)
  // Its own address is not one that is taken.
  assert.equal((await update({ email: 'NEW@app-a.test' })).status, 200)
  // Neither an emptied name nor a picture gets a claim.
  await update({ displayName: '', photoUrl: 'https://app-a.test/a.png' })
  const renewed = partsOf((await lab.renew(refreshToken)).body.id_token).claims
  assert.deepEqual([renewed.sub, renewed.email], [localId, 'new@app-a.test'])
  assert.ok(!('name' in renewed) && !('picture' in renewed))
})

test('the service account signs what its own access token asks for, as newer libraries do for a custom token', async t => {
  const lab = await startRig(t)
  const tokenFor = async scope =>
    (await lab.accessToken(scope === undefined ? {} : { scope })).body.access_token
  const signBlob = (token, content, account = lab.account.client_email) =>
    lab.ask('iamcredentials.googleapis.com', `/v1/projects/-/serviceAccounts/${account}:signBlob`, {
      headers: token === null ? {} : { authorization: `Bearer ${token}` },
      body: JSON.stringify({ payload: Buffer.from(content).toString('base64') }),
    })
  const token = await tokenFor()
  const unsigned = lab.customToken('ada').split('.').slice(0, 2).join('.')
  const { keyId, signedBlob } = (await signBlob(token, unsigned)).body
  assert.equal(keyId, lab.account.private_key_id)
  const custom = `${unsigned}.${Buffer.from(signedBlob, 'base64').toString('base64url')}`
  assert.equal((await lab.call('signInWithCustomToken', { token: custom })).status, 200)

  const narrow = await tokenFor('https://www.googleapis.com/auth/identitytoolkit')
  const { idToken } = await lab.person()
  for (const [as, account, status] of [
    [null, undefined, 401],
    ['owner', undefined, 401],
    [idToken, undefined, 401],
    [narrow, undefined, 403],
    [token, `other@${PROJECT}.iam.gserviceaccount.com`, 404],
    [narrow, `other@${PROJECT}.iam.gserviceaccount.com`, 403],
  ])
    assert.equal((await signBlob(as, unsigned, account)).status, status)
  assert.equal((await signBlob(token, '')).status, 400)
})
