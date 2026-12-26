/**
 * Sign-in, one way per server: a shared token, given as a bearer header or exchanged on the sign-in page for a cookie; or the
 * Tailscale account `tailscale serve` names in a header, which only a server on a private Unix socket may believe. Or none at
 * all, also on a private Unix socket only: whoever `tailscale serve` lets through may read, but no other web site may.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

export type ViewerAuth =
  | { readonly kind: 'token'; readonly token: string }
  | ({ readonly kind: 'tailscale' } & Allowlist)
  | { readonly kind: 'none'; readonly allowedHosts: readonly string[] }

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

type AccessCheck<User> =
  | { readonly kind: 'allowed'; readonly user: User }
  /** The reason is fixed text, never what the request sent. */
  | { readonly kind: 'refused'; readonly reason: string }

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** Every value of a header in Node's `rawHeaders`: `headers` joins or drops a repeat, which would hide it. */
const valuesOf = (rawHeaders: readonly string[], header: string): string[] =>
  rawHeaders.filter((_, i) => i % 2 === 1 && rawHeaders[i - 1]?.toLowerCase() === header)

export class TailscaleSignIn {
  readonly kind = 'tailscale'
  readonly hint = 'The run viewer opens for team accounts signed in to Tailscale.'
  private readonly domains: ReadonlySet<string>
  private readonly accounts: ReadonlySet<string>

  constructor(allowlist: Allowlist) {
    const { allowedDomains, allowedAccounts } = checkAllowlist(allowlist)
    this.domains = new Set(allowedDomains)
    this.accounts = new Set(allowedAccounts)
  }

  check(rawHeaders: readonly string[]): AccessCheck<string> {
    const names = valuesOf(rawHeaders, 'tailscale-user-login')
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

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
const HOST = new RegExp(`^(${LABEL}(?:\\.${LABEL})*)(?::([1-9]\\d{0,4}))?$`)

interface ParsedHost {
  readonly name: string
  readonly port: string | null
}

/** A lowercased `host` or `host:port`; null when it is neither. */
function parseHost(text: string): ParsedHost | null {
  const [, name, port = null] = HOST.exec(text.toLowerCase()) ?? []
  return name === undefined || Number(port) > 65_535 ? null : { name, port }
}

/** The host names in the form they are compared in. Throws, with a message for the operator, rather than pass over one. */
function checkHosts(entries: readonly string[]): readonly string[] {
  if (entries.length === 0) throw new Error('--allowed-hosts needs at least one host name.')
  return entries.map(entry => {
    const host = entry.trim().toLowerCase()
    if (/\p{Cc}/u.test(entry) || parseHost(host) === null)
      throw new Error(`--allowed-hosts: ${JSON.stringify(entry)} is not a host name or host:port.`)
    return host
  })
}

/** The same from comma-separated text. */
export function parseAllowedHosts(raw: string): readonly string[] {
  return checkHosts(raw.trim() === '' ? [] : raw.split(','))
}

/** Without a sign-in, a wrong host name also says where the viewer is. */
type OpenAccessCheck =
  | AccessCheck<null>
  | { readonly kind: 'wrong_host'; readonly reason: string; readonly address: string }

/** The host name the browser asked for, as it was sent. */
type HostCheck =
  | { readonly kind: 'host'; readonly sent: string }
  | { readonly kind: 'refused'; readonly reason: string }

const NOT_THIS_HOST = 'The run viewer does not answer to this host name.'

/**
 * No sign-in. A web site open in a teammate's browser could still point its own name at the viewer, or send requests to it, so
 * only requests for a listed host name are answered, and other sites may do no more than link to a page.
 */
export class OpenAccessGuard {
  readonly kind = 'none'
  readonly hint = 'Open the run viewer in a browser tab of its own.'
  /** An entry without a port stands for every port. */
  private readonly hosts: ReadonlySet<string>
  /** Where a request for another host name is sent: the first listed name. */
  private readonly address: string

  constructor(allowedHosts: readonly string[]) {
    const hosts = checkHosts(allowedHosts)
    this.hosts = new Set(hosts)
    this.address = `https://${hosts[0]}/`
  }

  /** `isPage`: the request is for a page a person opens, not for data. */
  check(rawHeaders: readonly string[], isPage: boolean): OpenAccessCheck {
    const host = this.hostOf(rawHeaders)
    if (host.kind === 'refused')
      return { kind: 'wrong_host', reason: host.reason, address: this.address }

    // Browsers send this one; other clients may leave it out.
    const sites = valuesOf(rawHeaders, 'sec-fetch-site')
    const isOwn = sites.every(site => site === 'same-origin' || site === 'none')
    if (sites.length > 1 || !(isOwn || (isPage && isLinkVisit(rawHeaders))))
      return refused('Requests from other sites are refused.')
    const origins = valuesOf(rawHeaders, 'origin')
    if (origins.length > 1 || origins.some(origin => !isOriginOf(origin, host.sent)))
      return refused('Requests from other origins are refused.')
    return { kind: 'allowed', user: null }
  }

  private hostOf(rawHeaders: readonly string[]): HostCheck {
    const [sent, ...more] = valuesOf(rawHeaders, 'host')
    if (sent === undefined) return refused('No host name was sent with this request.')
    if (more.length > 0) return refused('Multiple host names were sent with this request.')
    const host = parseHost(sent)
    if (host === null) return refused('Malformed host name.')
    if (this.isListed(host)) return { kind: 'host', sent }
    // For a Unix socket `tailscale serve` sends `Host: localhost`, and the name the browser asked for in this header.
    if (host.name !== 'localhost') return refused(NOT_THIS_HOST)
    const [forwarded, ...others] = valuesOf(rawHeaders, 'x-forwarded-host')
    if (forwarded === undefined) return refused(NOT_THIS_HOST)
    if (others.length > 0) return refused('Multiple host names were sent with this request.')
    const outer = parseHost(forwarded)
    if (outer === null) return refused('Malformed host name.')
    return this.isListed(outer) ? { kind: 'host', sent: forwarded } : refused(NOT_THIS_HOST)
  }

  private isListed({ name, port }: ParsedHost): boolean {
    return this.hosts.has(name) || this.hosts.has(`${name}:${port}`)
  }
}

/** Whether another site did no more than link here: the browser shows the answer in a tab, and that site cannot read it. */
function isLinkVisit(rawHeaders: readonly string[]): boolean {
  const [site] = valuesOf(rawHeaders, 'sec-fetch-site')
  const modes = valuesOf(rawHeaders, 'sec-fetch-mode')
  const targets = valuesOf(rawHeaders, 'sec-fetch-dest')
  return (
    (site === 'cross-site' || site === 'same-site') &&
    modes.length === 1 &&
    modes[0] === 'navigate' &&
    targets.length === 1 &&
    targets[0] === 'document'
  )
}

/** Whether an `Origin` header names the host the request was sent to, port included. */
function isOriginOf(origin: string, host: string): boolean {
  const url = URL.parse(origin)
  if (url === null || (url.protocol !== 'https:' && url.protocol !== 'http:')) return false
  // Parsed with the same scheme, so that a default port is left out of both.
  return (
    url.origin === origin.toLowerCase() && url.host === URL.parse(`${url.protocol}//${host}`)?.host
  )
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`)

export const refusalPage = (reason: string, hint: string): Response =>
  forbiddenPage(`<p role="alert">${escapeHtml(reason)}</p>\n<p>${escapeHtml(hint)}</p>`)

/** The refusal for a wrong host name, with a link to the right one. */
export function wrongHostPage(reason: string, address: string): Response {
  const url = escapeHtml(address)
  return forbiddenPage(
    `<p role="alert">${escapeHtml(reason)} Open <a href="${url}">${url}</a> instead.</p>`,
  )
}

function forbiddenPage(content: string): Response {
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
${content}
</main>
</body>
</html>
`
  return new Response(html, {
    status: 403,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  })
}
