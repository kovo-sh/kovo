/**
 * A mail-link sign-in whose mail is multipart/alternative: the text part writes the one sign-in link in brackets
 * (`Sign in [http://...]`, or Markdown `[Sign in](http://...)`), the HTML part holds it as an anchor. Both parts offer
 * the same single link, so Kovo opens it. Clean twin: a mail with two different app links and no hint is refused.
 * Real catcher (`MockSmtpInbox.extractLinks`, as `runtime/lab/lab-mail.ts` reads it) and the production reader.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ok } from '../src/server/core/fx/result.ts'
import { awaitMailedSecret, type SignInMail } from '../src/server/boundary/auth/sign-in-mail.ts'
import type { SignInTimers } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import type { LabMail } from '../src/server/core/ports/lab-mail.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const ORIGIN = 'http://app:3000'
const LINK = `${ORIGIN}/verify?token=T7f3a9`
const TO = 'alice@lab.test'

function captured(text: string, html: string): LabMail {
  const nowMs = () => 1_800_000_000_000
  const budget = 256 * 1024
  const sensors = new LabPhysicalSensorJournal(budget, nowMs, processHostOrderClock())
  const inbox = MockSmtpInbox.create(budget, nowMs, sensors)
  const session = inbox.openSession('mock-smtp', { kind: 'loopback_tcp', peerIp: '127.0.0.1' })
  const data =
    'Subject: Sign in\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary="b1"\r\n\r\n' +
    `--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${text}\r\n` +
    `--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${html}\r\n--b1--`
  session.feed(
    Buffer.from(
      `EHLO app\r\nMAIL FROM:<app@app.test>\r\nRCPT TO:<${TO}>\r\nDATA\r\n${data}\r\n.\r\n`,
    ),
  )
  const [mail] = inbox.list({ to: TO })
  assert.ok(mail !== undefined, 'the mail was captured')
  return {
    id: mail.seq,
    to: [TO],
    links: inbox.extractLinks(mail.seq),
    lines: inbox.textLines(mail.seq),
  }
}

const timers: SignInTimers = {
  schedule: (_ms, fire) => {
    const timer = setImmediate(fire)
    return { dispose: () => clearImmediate(timer) }
  },
}

async function read(mail: LabMail, hint: string | null) {
  const signIn: SignInMail = {
    kind: 'lab_mail',
    secret: 'link',
    hint,
    mailbox: { newestId: async () => mail.id, after: async () => [mail] },
  }
  return awaitMailedSecret({
    mail: signIn,
    email: TO,
    account: 'ada',
    notRequested: () => null,
    sinceId: 0,
    isLabOrigin: origin => origin === ORIGIN,
    timeoutMs: 0,
    timers,
    assertLive: () => {},
  })
}

for (const [form, text] of [
  ['bracketed', `Sign in [${LINK}]`],
  ['markdown', `[Sign in](${LINK})`],
] as const)
  test(`TP twin: one sign-in link written ${form} in the text part opens (with and without a hint)`, async () => {
    const mail = captured(text, `<p><a href="${LINK}">Sign in</a></p>`)
    assert.deepEqual(await read(mail, null), ok({ kind: 'link', url: LINK }))
    assert.deepEqual(await read(mail, '/verify'), ok({ kind: 'link', url: LINK }))
  })

test('clean twin: two different app links and no hint are refused', async () => {
  const settings = `${ORIGIN}/settings`
  const mail = captured(
    `Sign in [${LINK}]\nSettings [${settings}]`,
    `<a href="${LINK}">Sign in</a> <a href="${settings}">Settings</a>`,
  )
  await assert.rejects(read(mail, null), /several links to the app/)
})
