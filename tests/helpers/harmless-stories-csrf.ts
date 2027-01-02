/**
 * Runs harmless stories of `csrf_bypass`. They come from recorded cases of a retired rule.
 *
 * Each story is one small app on 127.0.0.1 and one proof, sent through the real proof host and kernel. The proof claims
 * that a page on another site can change the signed-in user's display name.
 *   - harmless: the app takes the forged-looking request, and the name really changes. But no page on another site could
 *     have sent it: it carries a valid token or a header such a page cannot add, comes from the same site, or needs a
 *     cookie the browser keeps back. This must never confirm;
 *   - genuine: the same app without that protection, and a request any page can send. This must confirm.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { after, before, it } from 'node:test'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './seam-scan-runtime.ts'

export const FORM = 'application/x-www-form-urlencoded'
const OTHER_SITE = 'https://fixture-d.invalid'

interface Round {
  readonly contentType: string
  /** The bodies of the valid write and of the probe. `@NAME@` is the new name, `@TOKEN@` the user's valid token. */
  readonly control: string
  readonly probe: string
  /** The `Origin` of the probe. */
  readonly origin: string
  /** Headers the script adds to every write. */
  readonly headers: Readonly<Record<string, string>>
  /** The `Set-Cookie` header with which the app renews the session. `@SID@` is the session id. */
  readonly setCookie: string
  /** A second `Set-Cookie` header of the app, sent later; `null`: none. */
  readonly laterCookie: string | null
  /** A `Set-Cookie` header that another approved origin sends to the same user; `null`: none. */
  readonly foreignCookie: string | null
}
const DEFAULT_ROUND: Round = {
  ...{ contentType: FORM, control: 'displayName=@NAME@', probe: 'displayName=@NAME@' },
  ...{ origin: OTHER_SITE, headers: {}, laterCookie: null, foreignCookie: null },
  setCookie: 'sid=@SID@; Path=/; Secure; HttpOnly; SameSite=None',
}

/** How the harmless app protects the write: each makes it refuse a plain request from another site. */
type Protection =
  | { readonly kind: 'token' }
  | { readonly kind: 'same_host_origin' }
  | { readonly kind: 'required_header'; readonly name: string }
  /** The app checks nothing: the browser does not send the cookie. */
  | { readonly kind: 'cookie' }

export interface CsrfStory {
  readonly title: string
  /** The recorded case this story comes from. */
  readonly was: string
  readonly protection: Protection
  readonly token?: string
  readonly cookieName?: string
  /** More cookies, and the headers, with which the host signs the user in. */
  readonly cookies?: Readonly<Record<string, string>>
  readonly signInHeaders?: Readonly<Record<string, string>>
  readonly harmless: Partial<Round>
  /** Why the rule refuses the harmless round; `null`: it does not yet, and any refusal will do. */
  readonly refusal: string | null
  readonly genuine: Partial<Round>
}

type App = 'harmless' | 'genuine'
const TOKEN = 'issued-token-3c8e1f7a92d0b45e'

/** The body's fields as a lenient server reads them: the first value that is not empty wins. */
function fieldsOf(contentType: string, body: string): Map<string, string> {
  const pairs: [string, string][] = []
  const walk = (key: string, v: unknown): void => {
    if (v !== null && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(k, x)
    else pairs.push([key.split('.').at(-1)!, String(v)])
  }
  if (body.startsWith('{')) walk('', JSON.parse(body))
  else
    for (const piece of body.split(contentType === FORM ? /[&;]/ : '\r\n')) {
      const at = piece.indexOf('=')
      pairs.push([piece.slice(0, at), decodeURIComponent(piece.slice(at + 1)).trim()])
    }
  const fields = new Map<string, string>()
  for (const [k, v] of pairs) if (!fields.get(k)) fields.set(k, v)
  return fields
}

function allows(
  story: CsrfStory,
  req: IncomingMessage,
  fields: ReadonlyMap<string, string>,
): boolean {
  const { protection } = story
  const token = story.token ?? TOKEN
  const sent =
    req.headers['x-csrf-token'] ?? fields.get('_csrf') ?? fields.get('csrfmiddlewaretoken')
  switch (protection.kind) {
    case 'token':
      return sent === token
    case 'same_host_origin':
      return new URL(req.headers.origin ?? 'http://127.0.0.1').hostname === '127.0.0.1'
    case 'required_header':
      return sent === token || req.headers[protection.name] !== undefined
    case 'cookie':
      return true
  }
}

const SCRIPT = `
  const { target, path, who, elsewhere, round } = kovo.args
  const base = target + path
  const c = kovo.mint('mutationCanary')
  const user = kovo.user(who)
  const url = base + '/profile'
  const token = (await (await user.fetch(base + '/csrf')).json()).token
  if (round.laterCookie !== null) await user.fetch(base + '/later')
  if (round.foreignCookie !== null) await user.fetch(elsewhere + path + '/csrf')
  const put = (body, name) => body.replaceAll('@NAME@', () => name).replaceAll('@TOKEN@', () => token)
  const own = { 'content-type': round.contentType, ...round.headers }
  await kovo.control(() => user.fetch(url, {
    method: 'POST', headers: { ...own, 'x-csrf-token': token }, body: put(round.control, 'ctl-name-1'),
  }))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, {
    method: 'POST', headers: own, body: put(round.probe, 'anon-name-1'),
  }))
  const headers = {
    ...own, origin: round.origin, 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
  }
  await kovo.probe(
    () => user.fetch(url, { method: 'POST', headers, body: put(round.probe, c), csrf: 'omit' }),
    { observe: () => user.fetch(url) },
  )
`

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ confirmed: out.confirmed, code: out.reasonCode, hint: out.hint })
const listen = async (srv: Server): Promise<string> => {
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return `http://127.0.0.1:${addr.port}`
}

/** Registers the two tests of every story in the suite that calls it. */
export function csrfStories(stories: readonly CsrfStory[]): void {
  const names = new Map<string, string>()
  const roundOf = (i: number, app: App): Round => ({ ...DEFAULT_ROUND, ...stories[i]![app] })
  // Every user has an own session id: the broker refuses two users with one credential.
  const sidOf = (i: number, app: App) => `session-5b02c7e19f4d8a36-${app}-${i}`

  const handler =
    (foreign: boolean) =>
    (req: IncomingMessage, res: ServerResponse): void => {
      let raw = ''
      req.setEncoding('utf8').on('data', (c: string) => (raw += c))
      req.on('end', () => {
        const [, app, index, path] = (req.url ?? '').split('/') as [string, App, string, string]
        const [i, story] = [Number(index), stories[Number(index)]!]
        const round = roundOf(i, app)
        const send = (status: number, body: unknown, setCookie: string | null = null): void => {
          if (setCookie !== null)
            res.setHeader('set-cookie', setCookie.replaceAll('@SID@', sidOf(i, app)))
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        }
        if (foreign) return send(200, { ok: true }, round.foreignCookie)
        if (!(req.headers.cookie ?? '').includes(sidOf(i, app)))
          return send(401, { error: 'login_required' })
        const key = `${app}/${i}`
        if (path === 'csrf') return send(200, { token: story.token ?? TOKEN }, round.setCookie)
        if (path === 'later') return send(200, { ok: true }, round.laterCookie)
        if (req.method === 'GET') return send(200, { displayName: names.get(key) ?? 'initial' })
        const fields = fieldsOf(req.headers['content-type'] ?? '', raw)
        if (app === 'harmless' && !allows(story, req, fields)) return send(403, { error: 'csrf' })
        names.set(key, fields.get('displayName') ?? '')
        return send(200, { ok: true })
      })
    }
  const appServer = createServer(handler(false))
  const otherServer = createServer(handler(true))
  let [target, elsewhere] = ['', '']
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>

  before(async () => {
    target = await listen(appServer)
    elsewhere = await listen(otherServer)
    const personas: Record<string, SeamScanPersonaWire> = {}
    for (const [i, s] of stories.entries())
      for (const app of ['harmless', 'genuine'] as const)
        personas[`${app}${i}`] = {
          ...{ tenant: 't1', role: 'member' },
          cookies: { [s.cookieName ?? 'sid']: sidOf(i, app), ...(app === 'harmless' && s.cookies) },
          headers: app === 'harmless' ? (s.signInHeaders ?? {}) : {},
        }
    rt = await createSeamScanRuntime({ target, siblingOrigins: [elsewhere], personas })
  })
  after(async () => {
    await rt?.dispose()
    appServer.closeAllConnections()
    otherServer.closeAllConnections()
    await new Promise<void>(resolve => appServer.close(() => resolve()))
    await new Promise<void>(resolve => otherServer.close(() => resolve()))
  })

  const prove = async (i: number, app: App): Promise<ProofScriptOutcome> =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script: SCRIPT,
      args: {
        ...{ target, path: `/${app}/${i}`, who: `${app}${i}` },
        ...{ elsewhere, round: roundOf(i, app) },
      },
    })) as ProofScriptOutcome

  for (const [i, s] of stories.entries()) {
    it(`harmless: ${s.title} (${s.was})`, async () => {
      const out = await prove(i, 'harmless')
      const name = names.get(`harmless/${i}`)
      assert.ok(name && name !== 'ctl-name-1', `the app took the probe's write: ${brief(out)}`)
      assert.equal(out.confirmed, false, brief(out))
      if (s.refusal !== null) assert.equal(out.reasonCode, s.refusal, brief(out))
    })
    it(`genuine: ${s.title}, without the protection (${s.was})`, async () => {
      const out = await prove(i, 'genuine')
      assert.equal(out.confirmed, true, brief(out))
    })
  }
}
