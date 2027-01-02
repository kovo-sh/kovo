/**
 * A lab app without passwords, unless its page has a form for one (loopback only): its sign-in page asks for an email, mails that address a link or a code
 * that works once, and gives a session for it. The mail goes to a stub of the lab's catcher.
 */
import { randomBytes, randomInt } from 'node:crypto'
import type { TestContext } from 'node:test'
import type { LabMail, LabMailbox } from '../../src/server/core/ports/lab-mail.ts'
import type { SignInMail } from '../../src/server/boundary/auth/sign-in-mail.ts'
import { serveWriteLedger } from './chatty-login-app.ts'
import { ACCOUNT } from './form-login-driver.ts'
import { ON_LOAD_WRITE } from './sign-in-flow-app.ts'

type Outgoing = Omit<LabMail, 'id'>

export class StubCatcher implements LabMailbox {
  readonly #mails: LabMail[] = []
  deliver(mail: Outgoing): void {
    this.#mails.unshift({ id: this.#mails.length + 1, ...mail })
  }
  async newestId(): Promise<number> {
    return this.#mails[0]?.id ?? 0
  }
  async after(id: number): Promise<readonly LabMail[]> {
    return this.#mails.filter(mail => mail.id > id)
  }
}

/** What the app mails for one request, given what it would normally send. */
export type Mailer = (normal: Outgoing, origin: string) => readonly Outgoing[]

const EMAIL_PAGE = `<form method="post" action="/request"><input type="email" name="email" autocomplete="email">
  <button type="submit">Continue</button></form>`
const CODE_PAGE = `<form method="post" action="/verify"><input name="code" autocomplete="one-time-code">
  <button type="submit">Sign in</button></form>`

export async function mailSignInApp(
  t: TestContext,
  secret: SignInMail['secret'],
  send: Mailer = normal => [normal],
  loginPage: string = EMAIL_PAGE,
  /** The page behind the link, for an app that signs in only when somebody presses something there (`/confirm`). */
  behindLink: ((token: string) => string) | null = null,
) {
  const catcher = new StubCatcher()
  /** Every token or code the app gave out, and the ones somebody used, in order. */
  const issued: string[] = []
  const used: string[] = []
  const landed: string[] = []
  /** The token of each link that was opened, when a page stands behind it. */
  const opened: string[] = []
  const live = new Set<string>()
  let origin = ''
  const issue = (): string => {
    const value = secret === 'link' ? randomBytes(16).toString('hex') : String(randomInt(1e5, 1e6))
    issued.push(value)
    live.add(value)
    return value
  }
  const mailFor = (value: string, to: string): Outgoing => ({
    to: [to],
    links: secret === 'link' ? [`${origin}/verify?token=${value}`] : [],
    lines: ['Sign in to App A', ...(secret === 'code' ? ['Your code is', value] : ['Sign in'])],
  })
  const app = await serveWriteLedger(t, (req, res, body) => {
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const page = (html: string) =>
      void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html>${html}`)
    const redirect = (location: string, headers: Record<string, string> = {}) =>
      void res.writeHead(303, { location, ...headers }).end()
    const session = () => ({
      'set-cookie': `sid=mail_session_${randomBytes(12).toString('hex')}; Path=/`,
    })
    const verify = (value: string) => {
      used.push(value)
      if (!live.delete(value)) return redirect('/login?error=expired')
      redirect('/home', session())
    }
    switch (`${req.method} ${url.pathname}`) {
      case 'GET /login':
        return page(loginPage)
      case 'POST /request': {
        const to = new URLSearchParams(body).get('email') ?? ''
        for (const mail of send(mailFor(issue(), to), origin)) catcher.deliver(mail)
        return redirect(secret === 'link' ? '/sent' : '/code')
      }
      // Beside the mail, for an account that has a password.
      case 'POST /password': {
        const sent = new URLSearchParams(body)
        const known =
          sent.get('email') === ACCOUNT.email && sent.get('password') === ACCOUNT.password
        return known ? redirect('/home', session()) : page('Wrong address or password')
      }
      case 'GET /code':
        return page(CODE_PAGE)
      case 'GET /verify': {
        const token = url.searchParams.get('token') ?? ''
        if (behindLink === null) return verify(token)
        opened.push(token)
        return page(behindLink(token))
      }
      case 'GET /confirm':
        return verify(url.searchParams.get('token') ?? '')
      case 'POST /confirm':
        return verify(new URLSearchParams(body).get('token') ?? '')
      case 'POST /verify':
        return verify(new URLSearchParams(body).get('code') ?? '')
      case 'GET /home':
        return page(ON_LOAD_WRITE)
      case 'GET /seen':
        landed.push(url.search.slice(1))
        return page('')
      default:
        return page('Check your email')
    }
  })
  origin = app.origin
  const mail = (hint: string | null = null): SignInMail => ({
    ...{ kind: 'lab_mail', secret, hint, mailbox: catcher },
  })
  /** A mail with a working link or code nobody asked for just now. */
  const deliverEarlier = (to: string): void => catcher.deliver(mailFor(issue(), to))
  return { ...app, ...{ catcher, issued, used, landed, opened, mail, deliverEarlier } }
}
