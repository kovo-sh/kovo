/** Sign-in: one shared token, given as a bearer header or exchanged on the sign-in page for a cookie. */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

const COOKIE = 'kovo_run_viewer'

const digest = (value: string): Buffer => createHash('sha256').update(value).digest()
/** Constant time, whatever the lengths. */
const isSame = (a: string, b: string): boolean => timingSafeEqual(digest(a), digest(b))

export class SignIn {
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
