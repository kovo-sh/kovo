/**
 * Sign-in, one way per server: a shared token, given as a bearer header or exchanged on the sign-in page for a cookie; or the
 * Tailscale account `tailscale serve` names in a header, which only a server on a private Unix socket may believe.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

export type ViewerAuth =
  | { readonly kind: 'token'; readonly token: string }
  | ({ readonly kind: 'tailscale' } & Allowlist)

/** An account is let in when it is listed itself or its whole domain is. */
interface Allowlist {
  readonly allowedDomains: readonly string[]
  readonly allowedAccounts: readonly string[]
}

const COOKIE = 'kovo_run_viewer'

const digest = (value: string): Buffer => createHash('sha256').update(value).digest()
/** Constant time, whatever the lengths. */
const isSame = (a: string, b: string): boolean => timingSafeEqual(digest(a), digest(b))

export class TokenSignIn {
  readonly kind = 'token'
  private readonly token: string
  /** Derived from the token, so it outlives a restart and says nothing about the token. */
  private readonly session: string

  constructor(token: string) {
    this.token = token
    this.session = createHmac('sha256', token).update('run-viewer-session').digest('base64url')
  }

  accepts(headers: Headers): boolean {
    const bearer = /^Bearer (.+)$/i.exec(headers.get('authorization') ?? '')?.[1]
    if (bearer !== undefined) return isSame(bearer, this.token)
    const cookies = (headers.get('cookie') ?? '').split(';').map(part => part.trim())
    const cookie = cookies.find(part => part.startsWith(`${COOKIE}=`))
    return cookie !== undefined && isSame(cookie.slice(COOKIE.length + 1), this.session)
  }

  /** The longest body the form can send with the right token; anything longer is wrong, so it is not read. */
  get formBytes(): number {
    return 'token='.length + 3 * Buffer.byteLength(this.token)
  }

  /** Answer a submitted form, then go on to the page that asked for the sign-in. */
  submit(form: string, next: string | null): Response {
    const token = new URLSearchParams(form).get('token')?.trim() ?? ''
    if (!isSame(token, this.token)) return signInPage(next, 'That token is not right.')
    return new Response(null, {
      status: 303,
      headers: {
        location: ownPath(next),
        // Lax, so a link a teammate shared in a chat opens signed in.
        'set-cookie': `${COOKIE}=${this.session}; Path=/; HttpOnly; SameSite=Lax`,
      },
    })
  }
}

/** `next` when it is a page of this viewer, else the runs list. */
function ownPath(next: string | null): string {
  const base = 'http://viewer.invalid'
  const url = next?.startsWith('/') && URL.canParse(next, base) ? new URL(next, base) : null
  return url?.origin === base ? `${url.pathname}${url.search}` : '/'
}

export function signInPage(next: string | null, problem: string | null = null): Response {
  const action = `/sign-in?${new URLSearchParams({ next: ownPath(next) })}`
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Kovo runs</title>
<link rel="icon" href="data:,">
<style>
:root { color-scheme: light dark; font: 14px/20px system-ui, sans-serif }
body { min-height: 100vh; margin: 0; display: grid; place-items: center }
form { display: grid; gap: 12px; width: 300px }
h1 { margin: 0; font-size: 18px }
p { margin: 0 }
label { display: grid; gap: 4px }
input, button { font: inherit; padding: 7px 10px }
[role=alert] { color: light-dark(#b3261e, #ff8a80) }
</style>
</head>
<body>
<form method="post" action="${action}">
<h1>Kovo runs</h1>
${problem === null ? '' : `<p role="alert">${problem}</p>`}
<label>Access token<input type="password" name="token" autocomplete="current-password" required autofocus></label>
<button>Sign in</button>
</form>
</body>
</html>
`
  return new Response(html, {
    status: 401,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  })
}

/** Anyone can get an account at these, so allowing the whole domain would let in everyone. */
const PUBLIC_MAIL_DOMAINS: ReadonlySet<string> = new Set([
  ...['gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com'],
  ...['msn.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'aol.com'],
  ...['fastmail.com', 'hey.com', 'ymail.com', 'gmx.com', 'mail.com'],
])
const DOMAIN = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/

/** The domain of a lowercased account name; null when it is not one plain `name@domain`. */
function domainOf(account: string): string | null {
  const [local, domain, ...more] = account.split('@')
  if (!local || domain === undefined || more.length > 0) return null
  return /[\s\p{Cc},<>]/u.test(local) || !DOMAIN.test(domain) ? null : domain
}

/** The lists in the form they are compared in. Throws, with a message for the operator, rather than pass over an entry. */
function checkAllowlist({ allowedDomains, allowedAccounts }: Allowlist): Allowlist {
  const domains = allowedDomains.map(entry => entry.trim().toLowerCase().replace(/^@/, ''))
  const accounts = allowedAccounts.map(entry => entry.trim().toLowerCase())
  if (domains.length + accounts.length === 0)
    throw new Error(
      'Tailscale sign-in needs at least one entry in --allowed-domains or --allowed-accounts.',
    )
  for (const domain of domains) {
    if (!DOMAIN.test(domain))
      throw new Error(`--allowed-domains: ${JSON.stringify(domain)} is not a domain.`)
    if (PUBLIC_MAIL_DOMAINS.has(domain))
      throw new Error(
        `--allowed-domains: anyone can get an account at ${domain}; list each person in --allowed-accounts instead.`,
      )
  }
  for (const account of accounts)
    if (/[*/]/.test(account) || domainOf(account) === null)
      throw new Error(`--allowed-accounts: ${JSON.stringify(account)} is not an account.`)
  return { allowedDomains: domains, allowedAccounts: accounts }
}

/** The same from comma-separated text, where empty text is an empty list. */
export function parseAllowlist(domains: string, accounts: string): Allowlist {
  const split = (text: string): string[] => (text === '' ? [] : text.split(','))
  return checkAllowlist({ allowedDomains: split(domains), allowedAccounts: split(accounts) })
}

type AccountCheck =
  | { readonly kind: 'allowed'; readonly user: string }
  /** The reason is fixed text, never what the request sent. */
  | { readonly kind: 'refused'; readonly reason: string }

export class TailscaleSignIn {
  readonly kind = 'tailscale'
  private readonly domains: ReadonlySet<string>
  private readonly accounts: ReadonlySet<string>

  constructor(allowlist: Allowlist) {
    const { allowedDomains, allowedAccounts } = checkAllowlist(allowlist)
    this.domains = new Set(allowedDomains)
    this.accounts = new Set(allowedAccounts)
  }

  /** Takes Node's `rawHeaders`: `headers` joins a repeated header into one value, which would hide the repeat. */
  check(rawHeaders: readonly string[]): AccountCheck {
    const refused = (reason: string): AccountCheck => ({ kind: 'refused', reason })
    const names = rawHeaders.filter(
      (_, i) => i % 2 === 1 && rawHeaders[i - 1]?.toLowerCase() === 'tailscale-user-login',
    )
    const [name] = names
    if (name === undefined) return refused('No Tailscale account was sent with this request.')
    if (names.length > 1) return refused('Multiple Tailscale accounts were sent with this request.')
    if (name.trim() === '') return refused('Empty Tailscale account name.')
    const user = name.toLowerCase()
    if (user === 'tagged-devices' || user.startsWith('tagged-devices@'))
      return refused('Tagged machines cannot open the run viewer.')
    const domain = domainOf(user)
    if (domain === null) return refused('Malformed Tailscale account name.')
    if (!this.accounts.has(user) && !this.domains.has(domain))
      return refused('This account is not allowed to open the run viewer.')
    return { kind: 'allowed', user }
  }
}

export function refusalPage(reason: string): Response {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Not allowed · Kovo runs</title>
<link rel="icon" href="data:,">
<style>
:root { color-scheme: light dark; font: 14px/20px system-ui, sans-serif }
body { min-height: 100vh; margin: 0; display: grid; place-items: center }
main { display: grid; gap: 12px; width: 300px }
h1 { margin: 0; font-size: 18px }
p { margin: 0 }
</style>
</head>
<body>
<main>
<h1>Kovo runs</h1>
<p role="alert">${reason}</p>
<p>The run viewer opens for team accounts signed in to Tailscale.</p>
</main>
</body>
</html>
`
  return new Response(html, {
    status: 403,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  })
}
