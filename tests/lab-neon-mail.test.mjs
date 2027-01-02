/**
 * The mail of the lab's Neon Auth (`packages/cli/assets/lab-neon/mail.mjs`): what reaches the lab's catcher, and what happens without
 * one. `lab-neon-auth.test.mjs` has what Better Auth does with the codes and links.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createMail } from '../packages/cli/assets/lab-neon/mail.mjs'
import { CHECK_ACCOUNTS } from '../packages/cli/assets/lab-neon/settings.mjs'
import { startMailServer } from './helpers/lab-firebase-rig.mjs'

const email = 'ada@app-a.test'
const LINK = 'https://app-a.test/api/auth/reset-password/a-token?callbackURL=%2Freset'

test('each code and link has a line to itself, no other word could be the code, and Kovo mails nothing to its own check', async t => {
  const catcher = await startMailServer(t)
  const failures = []
  const mail = createMail({ smtp: catcher.settings, onFailure: error => failures.push(error) })
  for (const own of CHECK_ACCOUNTS) {
    await mail.sendCode({ email: own, otp: '111111', type: 'email-verification' })
    await mail.sendPasswordLink({ email: own, link: LINK })
  }
  // The three kinds of Neon's document (docs/auth/guides/customize-emails).
  const types = ['sign-in', 'email-verification', 'forget-password']
  for (const type of types) await mail.sendCode({ email, otp: '012345', type })
  await mail.sendPasswordLink({ email, link: LINK })
  assert.deepEqual(failures, [])

  const [link, ...codes] = catcher.mails.splice(0).reverse()
  assert.deepEqual([link.to, codes.length], [email, types.length])
  assert.ok(link.text.split('\r\n').includes(LINK))
  assert.equal(new Set(codes.map(({ text }) => text)).size, types.length)
  for (const { to, text } of codes) {
    assert.equal(to, email)
    assert.ok(text.split('\r\n').includes('012345'))
    assert.deepEqual(text.match(/\S*\d\S*/g), ['012345'])
  }
})

test('a mail that cannot be sent changes nothing for the app: the failure goes to the log alone', async () => {
  const failures = []
  // Nobody can listen on port 0.
  const smtp = { host: '127.0.0.1', port: 0 }
  const mail = createMail({ smtp, onFailure: error => failures.push(error) })
  await mail.sendCode({ email, otp: '012345', type: 'sign-in' })
  await mail.sendPasswordLink({ email, link: LINK })
  assert.equal(failures.length, 2)
})
