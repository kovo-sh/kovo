/**
 * Test accounts that sign in with what the app mails them, a link to open or a code to type, and have no password: the
 * production sign-in driver on a loopback app, with a stub of the lab's mail catcher. The write gate's part is tested
 * alone here, and in Chromium in `tests/ui/mail-sign-in-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { oneTimeSecrets, type SignInMail } from '../src/server/boundary/auth/sign-in-mail.ts'
import type { SignInTimers } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import { readSignInRequest } from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { labMailboxPort } from '../src/server/core/ports/lab-mail.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import '../src/server/runtime/lab/lab-mail.ts'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { formPageBrowser } from './helpers/form-page-browser.ts'
import { labIdpCli } from './helpers/lab-idp-lab.ts'
import { mailSignInApp } from './helpers/mail-sign-in-app.ts'
import { personaAddLab } from './helpers/persona-add-lab.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-persona-mail-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

/** Every wait is over at once: the loopback app has always answered by then. */
const timers: SignInTimers = {
  schedule: (_ms, fire) => {
    const timer = setImmediate(fire)
    return { dispose: () => clearImmediate(timer) }
  },
}
const signIn = (origin: string, mail: SignInMail) =>
  signInAt(origin, { mail, timers, timeoutMs: 1_000, launchBrowser: formPageBrowser })

async function session(origin: string, mail: SignInMail): Promise<string> {
  const result = await signIn(origin, mail)
  assert.ok(!(result instanceof Error), String(result))
  return result.value
}
async function refusal(origin: string, mail: SignInMail): Promise<string> {
  const result = await signIn(origin, mail)
  assert.ok(result instanceof Error, 'the account signed in')
  return result.message
}

describe('an account signs in with the mail the app sends it', () => {
  for (const secret of ['link', 'code'] as const)
    test(`by ${secret}, and again with a fresh mail`, async t => {
      const app = await mailSignInApp(t, secret)
      const first = await session(app.origin, app.mail())
      const second = await session(app.origin, app.mail())
      for (const value of [first, second]) assert.match(value, /sid=mail_session_/)
      assert.notEqual(first, second)
      assert.equal(app.issued.length, 2)
      assert.deepEqual(app.used, app.issued, 'each sign-in used its own mail, once')
    })

  test('a message of another kind that comes right after does not hide it', async t => {
    const welcome = { to: [ACCOUNT.email], links: [], lines: ['Welcome to App A'] }
    const app = await mailSignInApp(t, 'link', normal => [normal, welcome])
    await session(app.origin, app.mail())
    assert.deepEqual(app.used, app.issued)
  })
})

describe('Kovo refuses', () => {
  for (const secret of ['link', 'code'] as const) {
    test(`a stale ${secret}: the message came before Kovo asked`, async t => {
      const app = await mailSignInApp(t, secret, () => [])
      app.deliverEarlier(ACCOUNT.email)
      assert.match(await refusal(app.origin, app.mail()), /sent no message to ada after/)
      assert.deepEqual(app.used, [])
    })

    test(`a ${secret} mailed to another address`, async t => {
      const elsewhere = ['bob@lab.test']
      const app = await mailSignInApp(t, secret, normal => [{ ...normal, to: elsewhere }])
      const message = await refusal(app.origin, app.mail())
      assert.match(message, /sent no message to ada after.*1 to another address/)
      assert.deepEqual(app.used, [])
    })
  }

  test('a link that leaves the lab, also when the lab file names it', async t => {
    const away = 'https://app-a.example/verify?token=abc'
    const app = await mailSignInApp(t, 'link', normal => [{ ...normal, links: [away] }])
    for (const hint of [null, '/verify']) {
      const message = await refusal(app.origin, app.mail(hint))
      assert.match(message, /links only to https:\/\/app-a\.example, which is no lab origin/)
    }
    assert.deepEqual(app.used, [])
  })

  test('to choose between several links until the lab file names one', async t => {
    const app = await mailSignInApp(t, 'link', (normal, origin) => [
      { ...normal, links: [`${origin}/`, `${origin}/settings`, ...normal.links] },
    ])
    const message = await refusal(app.origin, app.mail())
    assert.match(message, /several links to the app \(.*\/settings, .*\/verify\).*`hint`/)
    assert.doesNotMatch(message, /token=/)
    await session(app.origin, app.mail('/verify'))
    assert.deepEqual(app.used, [app.issued[1]])
  })

  test('to choose between several codes until the lab file names one', async t => {
    const app = await mailSignInApp(t, 'code', normal => [
      { ...normal, lines: [`Code: ${normal.lines.at(-1)}, order 77120.`, '© 2026 App A'] },
    ])
    assert.match(await refusal(app.origin, app.mail()), /3 words that could be the code/)
    await session(app.origin, app.mail('Code:'))
    assert.deepEqual(app.used, [app.issued[1]])
  })

  test('to call it signed in when the app takes the link and asks again', async t => {
    const dead = (origin: string) => [`${origin}/verify?token=never-issued`]
    const app = await mailSignInApp(t, 'link', (normal, origin) => [
      { ...normal, links: dead(origin) },
    ])
    assert.match(await refusal(app.origin, app.mail()), /the app did not sign the account in/)
  })
})

test('what no stand-in of the lab is sent: the mailed link with its token, and every code as a whole value', () => {
  const token = 'Zk4nQ8xV2bT7mP1c'
  const url = `https://app-a.example/verify?token=${token}&next=/home`
  assert.deepEqual(oneTimeSecrets({ codes: [], areFor: 'app' }, { kind: 'link', url }), [
    url,
    token,
  ])
  const typed = { codes: ['7Q2X'], areFor: 'app' } as const
  const code = { wholeValue: '7Q2X', isFor: 'app' }
  // Before it is typed, too.
  assert.deepEqual(oneTimeSecrets({ ...typed, codes: [] }, { kind: 'code', code: '7Q2X' }), [code])
  assert.deepEqual(oneTimeSecrets(typed, null), [code])
})

describe('the write gate and a mailed link', () => {
  const APP = 'https://app-a.example'
  const LINK = `${APP}/verify?token=abc`
  const OPEN: SignInStepIntent = { kind: 'mailed_link', url: LINK }
  let hops = 0
  const ask = (
    url: string,
    method = 'GET',
    target: 'page_navigation' | 'subresource' = 'page_navigation',
  ) =>
    readSignInRequest({
      ...{ id: `hop-${++hops}`, method, url: new URL(url), destination: 'exact', target },
      ...{ headers: asRawCallerHeaders({}), body: { kind: 'none' } },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
  const answered = { kind: 'answered', status: 303, redirect: null } as const
  const asRead = { ...answered, delivery: { kind: 'not_inspected' } } as const

  test('opening it ends the sign-in step, and its page writes nothing', async () => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    await gate.withSubmit(OPEN, 5, async ({ over, press }) => {
      press()
      const opened = await ask(LINK)
      assert.equal((await gate.onBeforeRequest(opened)).kind, 'continue')
      assert.equal(over.aborted, false)
      gate.onBeforeResponse(opened, asRead)
      assert.equal(over.aborted, true, 'its answer is the sign-in')
      const write = await gate.onBeforeRequest(await ask(`${APP}/graphql`, 'POST', 'subresource'))
      assert.equal(write.kind, 'refuse')
    })
  })

  test('nothing else commits, and no write leaves beside it', async () => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    await gate.withSubmit(OPEN, 5, async ({ over, press }) => {
      const commits = async (url: string, target?: 'subresource') => {
        const request = await ask(url, 'GET', target)
        assert.equal((await gate.onBeforeRequest(request)).kind, 'continue', 'a read passes')
        gate.onBeforeResponse(request, asRead)
        return over.aborted
      }
      assert.equal(await commits(LINK), false, 'the page went there by itself, before the host')
      press()
      assert.equal(await commits(LINK, 'subresource'), false, 'a script fetched it')
      assert.equal(await commits(`${APP}/verify?token=abd`), false, 'another link')
      for (const target of ['page_navigation', 'subresource'] as const) {
        const write = await gate.onBeforeRequest(await ask(LINK, 'POST', target))
        assert.equal(write.kind, 'refuse', target)
      }
      assert.equal(await commits(LINK), true)
    })
  })
})

describe('the write gate and the button behind a mailed link', () => {
  const APP = 'https://app-a.example'
  const TOKEN = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
  let hops = 0
  const ask = (path: string, method: string, target: 'page_navigation' | 'subresource') =>
    readSignInRequest({
      ...{ id: `press-${++hops}`, method, url: new URL(path, APP), destination: 'exact', target },
      ...{ headers: asRawCallerHeaders({}), body: { kind: 'none' } },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
  const answered = { kind: 'answered', status: 200, redirect: null } as const
  const answer = { ...answered, delivery: { kind: 'not_inspected' } } as const

  /** A gate whose link was opened, in the step of the press; `pressed` first when the host did. */
  async function inPress(run: (gate: SignInCustodyGate, press: () => void) => Promise<void>) {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    const url = `${APP}/verify?token=${TOKEN}`
    await gate.withSubmit({ kind: 'mailed_link', url }, 5, async ({ press }) => {
      press()
      const opened = await ask(url, 'GET', 'page_navigation')
      await gate.onBeforeRequest(opened)
      gate.onBeforeResponse(opened, answer)
    })
    await gate.withSubmit({ kind: 'mailed_link_button', tokens: [TOKEN] }, 5, step =>
      run(gate, step.press),
    )
  }

  test('nothing is written before the press, not even with the token', async () => {
    await inPress(async gate => {
      for (const target of ['page_navigation', 'subresource'] as const) {
        const write = await ask(`/confirm?token=${TOKEN}`, 'POST', target)
        assert.equal((await gate.onBeforeRequest(write)).kind, 'refuse', target)
      }
    })
  })

  for (const [what, path, method, target] of [
    ['the form it sends', '/confirm', 'POST', 'page_navigation'],
    ['the page it goes to', '/confirm', 'GET', 'page_navigation'],
    ['a write with the token', `/confirm?token=${TOKEN}`, 'POST', 'subresource'],
    ['a read with the token', `/confirm?token=${TOKEN}`, 'GET', 'subresource'],
  ] as const)
    test(`the answer to ${what} ends the step, and nothing is written after it`, async () => {
      await inPress(async (gate, press) => {
        press()
        const sent = await ask(path, method, target)
        assert.equal((await gate.onBeforeRequest(sent)).kind, 'continue')
        gate.onBeforeResponse(sent, answer)
        for (const [again, by] of [
          [`/confirm?token=${TOKEN}`, 'subresource'],
          ['/logout', 'page_navigation'],
        ] as const)
          assert.equal((await gate.onBeforeRequest(await ask(again, 'POST', by))).kind, 'refuse')
      })
    })
})

test('the catcher gives the messages after an id, with the text of an HTML one line per element', async () => {
  const [dataDir, projectId] = [mkdtempSync(join(DATA, 'lab-')), 'project-a']
  const folder = join(dataDir, 'lab-ext', 'lab-a')
  mkdirSync(folder, { recursive: true, mode: 0o700 })
  mkdirSync(join(dataDir, 'lab-ext', 'by-project'))
  symlinkSync('../lab-a', join(dataDir, 'lab-ext', 'by-project', projectId))
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 60, captureBudgetBytes: 256 * 1024 },
    {
      ...{ statePath: join(folder, 'ext-host-state.json'), socketDir: folder },
      ...{ loopback: 'disabled', nowMs: Date.now },
    },
  )
  const mailbox = labMailboxPort()({ dataDir, projectId })
  assert.equal(await mailbox.newestId(), 0)
  const receive = async (to: string, html: string) => {
    const head = 'Subject: Sign in\r\nContent-Type: text/html; charset=utf-8'
    const smtp = host.smtp.openSession('mock-smtp', { kind: 'loopback_tcp', peerIp: '127.0.0.1' })
    smtp.feed(
      Buffer.from(
        `EHLO app\r\nMAIL FROM:<app@app-a.test>\r\nRCPT TO:<${to}>\r\nDATA\r\n${head}\r\n\r\n${html}\r\n.\r\n`,
      ),
    )
    await host.persist()
  }
  await receive('ada@app-a.test', '<p>old</p>')
  const before = await mailbox.newestId()
  const url = 'http://app-a-web:3000/verify?a=1&amp;b=2'
  await receive(
    'bob@app-a.test',
    `<style>b{top:1234px}</style><p>Your code is <b>48&#50;913</b>. Or <a href="${url}">open</a></p>`,
  )
  const [mail, ...older] = await mailbox.after(before)
  assert.equal(older.length, 0)
  assert.deepEqual(mail?.to, ['bob@app-a.test'])
  assert.deepEqual(mail?.links, ['http://app-a-web:3000/verify?a=1&b=2'])
  assert.deepEqual(mail?.lines, ['Sign in', 'Your code is', '482913', '. Or', 'open'])
  await assert.rejects(labMailboxPort()({ dataDir, projectId: 'other' }).newestId(), /boot the lab/)
})

describe('kovo persona add', () => {
  const MAIL = [{ email: 'ada@app-a.test', via: 'mail-code', hint: 'Your code is' }]
  const addLab = (t: TestContext, signInFile: unknown, secret: string | null = null) =>
    personaAddLab(t, { signIn: signInFile, secret })

  test('asks for no password when the flag or the lab file says the app mails the account', async t => {
    const { add, registered } = await addLab(t, { mail: MAIL })
    const listed = await add({ handle: 'ada', email: 'ada@app-a.test' })
    assert.equal(listed.code, 0, listed.message)
    assert.equal(listed.loginConfig.signInVia, 'mail-code')
    assert.equal(listed.loginConfig.mailHint, 'Your code is')
    assert.match(listed.message, /has no password.*types the code/)
    const asked = await add({
      ...{ handle: 'bob', email: 'bob@app-a.test', 'sign-in-via': 'mail-link' },
    })
    assert.equal(asked.loginConfig.signInVia, 'mail-link')
    assert.equal('mailHint' in asked.loginConfig, false)
    assert.notEqual(registered[0].secret, registered[1].secret, 'a random value nobody types')

    const plain = await add({ handle: 'cyd', email: 'cyd@app-a.test' })
    assert.equal(plain.code, 0)
    assert.match(plain.message, /--sign-in-via mail-link/)
  })

  test('refuses a password, a username or a JSON login for such an account', async t => {
    const { add, registered } = await addLab(t, { mail: MAIL }, 'lab-ada-1')
    const link = { handle: 'mal', email: 'mal@app-a.test', 'sign-in-via': 'mail-link' }
    for (const flags of [
      link,
      { handle: 'ada', email: 'ada@app-a.test' },
      { ...link, 'secret-stdin': false, email: undefined, username: 'mal' },
      { ...link, 'secret-stdin': false, adapter: 'json' },
    ])
      assert.equal((await add(flags)).code, 8, JSON.stringify(flags))
    assert.equal(registered.length, 0)
    assert.equal(
      (await add({ handle: 'ada', email: 'ada@app-a.test', 'sign-in-via': 'form' })).code,
      0,
    )
  })

  test('says what is wrong with `signIn.mail` instead of asking for a password', async t => {
    for (const [mail, why] of [
      [[], /must list the test accounts/],
      [[{ email: 'ada@app-a.test', via: 'sms' }], /mail\[0\] needs an `email` and a `via`/],
      [[{ ...MAIL[0], password: 'x' }], /has "password"/],
      [[...MAIL, ...MAIL], /lists ada@app-a\.test twice/],
    ] as const) {
      const { add } = await addLab(t, { mail })
      const refused = await add({ handle: 'ada', email: 'ada@app-a.test' })
      assert.equal(refused.code, 1)
      assert.match(refused.message, why)
    }
  })

  test('mail accounts alone turn no sign-in provider on, and one address signs in one way', async t => {
    const { labRepo } = await import('./helpers/lab-idp-lab.ts')
    assert.deepEqual(labIdpCli.readLabSignIn(labRepo(t, { signIn: { mail: MAIL } })), {
      kind: 'off',
    })
    const accounts = [{ email: 'ada@app-a.test', password: 'lab-ada' }]
    const both = { oidc: { redirectUris: ['/cb'] }, accounts, mail: MAIL }
    const read = labIdpCli.readLabSignIn(labRepo(t, { signIn: both }))
    assert.match(read.reason, /in both `accounts` and `mail`/)
  })

  test('the server takes such an account in a local lab only, by its email address', async () => {
    const domain = await import('../src/domain.ts')
    const { store } = await import('../src/server/store.ts')
    const { createProjectPersona } = await import('../src/server/boundary/custody/vault.ts')
    const register = (environment: 'local-lab' | 'public', login: Record<string, unknown> = {}) => {
      const origin = environment === 'public' ? 'https://app-a.example' : 'http://app-a-web:3000'
      const project = { requestId: randomUUID(), name: environment, seeds: [origin], environment }
      const projectId = store().createProject(project).id
      const loginConfig = { adapter: 'browser_session', email: 'ada@app-a.test', ...login }
      return createProjectPersona(
        store(),
        domain.createPersona.parse({
          ...{
            requestId: randomUUID(),
            projectId,
            handle: 'ada',
            roleLabel: '',
            authKind: 'login',
          },
          ...{ originAllowlist: [origin], secret: 'random', loginConfig },
        }),
      )
    }
    const mail = { signInVia: 'mail-link', mailHint: '/verify' }
    assert.equal(register('local-lab', mail).handle, 'ada')
    assert.throws(() => register('public', mail), /never from a real mailbox/)
    assert.throws(() => register('local-lab', { ...mail, email: 'ada' }), /needs its email address/)
    assert.throws(() => register('local-lab', { mailHint: '/verify' }), /has a mail hint/)
  })
})
