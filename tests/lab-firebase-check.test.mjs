/**
 * The check a lab's Firebase sign-in service has to pass at every boot (`packages/cli/assets/lab-firebase/check.mjs`): it passes
 * on the service as it is, and fails as soon as one bad credential is taken, or one answer is not clear. Loopback only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkService } from '../packages/cli/assets/lab-firebase/check.mjs'
import { CHECK_ACCOUNT } from '../packages/cli/assets/lab-firebase/users.mjs'
import { startRig } from './helpers/lab-firebase-rig.mjs'

/** The service's own way to ask, without the lab's gate. `tamper(question, reply)` may change what comes back. */
const asking = (lab, tamper) => async question => {
  const { host, method, path, headers, body } = question
  const { status, body: json } = await lab.ask(host, path, { method, headers, body })
  return tamper(question, { status, body: json })
}
const check = (lab, tamper = (_question, reply) => reply) =>
  checkService({ settings: lab.settings, ask: asking(lab, tamper), now: () => lab.clock.at })
const emails = lab =>
  JSON.parse(readFileSync(join(lab.dir, 'users.json'), 'utf8')).users.map(user => user.email)

const ADA = { email: 'ada@app-a.test', password: 'lab-ada' }

for (const [what, signInMethods] of [
  ['by password', ['password', 'emailLink']],
  ['only by mailed links', ['emailLink']],
])
  test(`a service whose accounts sign in ${what} passes, and keeps no account of the check`, async t => {
    const lab = await startRig(t, { signInMethods, accounts: [ADA] })
    for (let round = 0; round < 2; round++) {
      const report = await check(lab)
      assert.equal(report.kind, 'asked', JSON.stringify(report))
      assert.deepEqual(
        report.checks.filter(({ result }) => result !== 'refused'),
        [],
      )
      const tried = report.checks.map(c => c.tried).join('\n')
      for (const what of [
        /changed after/,
        /alg none/,
        /another key/,
        /with another key at oauth2\.googleapis\.com/,
        /with another key at accounts\.google\.com/,
        /with another key at www\.googleapis\.com/,
        /signature as the lab's service account with a made-up access token/,
        /expired/,
        /made-up renewal/,
        /Bearer owner/,
        /renewal after the administrator signed/,
        /web key that is not/,
      ])
        assert.match(tried, what)
      assert.deepEqual(emails(lab), [ADA.email])
    }
    assert.doesNotMatch(lab.log.join('\n'), new RegExp(lab.apiKey))
  })

test('an account that a stopped check left is removed before the next one', async t => {
  const lab = await startRig(t)
  await lab.call('signUp', {
    email: CHECK_ACCOUNT.email,
    password: 'left-behind',
    returnSecureToken: true,
  })
  assert.deepEqual(emails(lab), [CHECK_ACCOUNT.email])
  assert.equal((await check(lab)).kind, 'asked')
  assert.deepEqual(emails(lab), [])
})

test('the check passes after the app removed its first account, then every one, and a restart brings none back', async t => {
  const BEN = { email: 'ben@app-a.test', password: 'lab-ben' }
  const lab = await startRig(t, { accounts: [ADA, BEN] })
  for (const [gone, left] of [
    [ADA, [BEN.email]],
    [BEN, []],
  ]) {
    const { users } = (await lab.admin('accounts:lookup', { email: [gone.email] })).body
    const { status } = await lab.admin('accounts:delete', { localId: users[0].localId })
    assert.equal(status, 200)
    for (const start of [() => {}, () => lab.restart()]) {
      await start()
      const report = await check(lab)
      assert.equal(report.kind, 'asked', JSON.stringify(report))
      assert.ok(report.checks.every(({ result }) => result === 'refused'))
      assert.deepEqual(emails(lab), left)
    }
  }
})

test('each bad credential that is taken, and each unclear refusal, is reported as such', async t => {
  const lab = await startRig(t)
  const { checks } = await check(lab)
  for (const [n, { tried }] of checks.entries()) {
    for (const [reply, result] of [
      [{ status: 200, body: {} }, 'accepted'],
      [{ status: 400, body: { error: { message: 'SOMETHING_ELSE' } } }, 'unproven'],
      [{ status: 0, body: null }, 'unproven'],
    ]) {
      let refusals = 0
      const report = await check(lab, (_question, real) =>
        real.status >= 400 && refusals++ === n ? reply : real,
      )
      assert.equal(report.kind, 'asked', tried)
      const odd = report.checks.filter(c => c.result !== 'refused')
      assert.deepEqual(
        odd.map(c => [c.tried, c.result, c.answered]),
        [[tried, result, reply.status !== 0]],
      )
    }
  }
  assert.deepEqual(emails(lab), [])
})

test('a service that lets nobody in does not pass for one that refuses', async t => {
  const lab = await startRig(t)
  const broken = { status: 503, body: null }
  const report = await check(lab, ({ path }, real) => (path.includes('signUp') ? broken : real))
  assert.deepEqual(report, {
    kind: 'not_working',
    tried: 'a new account signing up',
    said: 'answered 503',
    answered: false,
  })
  const kept = await check(lab, ({ path }, real) => (path.includes(':delete') ? broken : real))
  assert.equal(kept.kind, 'account_left')
})

test('a first answer that got lost is reported like any other, and a clear no as one', async t => {
  const lab = await startRig(t)
  const lost = { status: 0, body: null }
  const no = { status: 400, body: { error: 'invalid_grant' } }
  const first = [
    ['/token', "the lab's own service account"],
    [':lookup', "the administrator's look at an account"],
  ]
  for (const [path, tried] of first)
    for (const [reply, said, answered] of [
      [lost, 'gave no answer', false],
      [no, 'answered 400 invalid_grant', true],
    ]) {
      const report = await check(lab, (question, real) =>
        question.path.endsWith(path) ? reply : real,
      )
      assert.deepEqual(report, { kind: 'not_working', tried, said, answered })
    }
  assert.equal((await check(lab)).kind, 'asked')
  assert.deepEqual(emails(lab), [])
})

test('token keys that do not fit the tokens stop the check', async t => {
  const lab = await startRig(t)
  const other = await startRig(t)
  const path = '/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  const { body } = await other.ask('www.googleapis.com', path, { method: 'GET' })
  const [certificate] = Object.values(body)
  const report = await check(lab, (question, real) =>
    question.path === path
      ? { status: 200, body: { [Object.keys(real.body)[0]]: certificate } }
      : real,
  )
  assert.equal(report.kind, 'not_working')
  assert.match(report.said, /do not fit/)
})
