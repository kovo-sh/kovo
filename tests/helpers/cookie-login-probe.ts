/** Fixtures for a JSON login whose session is its cookie: the app must answer it differently from an anonymous visitor. */
import { cookieCodec } from '../../src/server/boundary/auth/auth-credential-codec.ts'
import { redirectTargetOf } from '../../src/server/boundary/auth/sign-in-write-surface.ts'
import { toLosslessHeaderList } from '../../src/server/core/http/header-planes.ts'
import type { JsonLoginReplayProbe } from '../../src/server/boundary/auth/persona-auth-json-bundle.ts'

/** The verify page of a fake app: `200` to a request that carries a cookie, `401` to an anonymous one. */
export function signedInHome(init?: RequestInit): Response {
  return new Headers(init?.headers).has('cookie')
    ? Response.json({ me: 'member' })
    : Response.json({ error: 'login required' }, { status: 401 })
}

/** A replay probe over real HTTP: `GET url` with the whole login jar. */
export const fetchProbe =
  (url: URL): JsonLoginReplayProbe =>
  async (credential, bundle) => {
    const headers = new Headers()
    if (credential) headers.set(credential.name, credential.value)
    const jar = new Map((bundle?.cookies ?? []).map(c => [c.name, c.value]))
    if (jar.size) headers.set('cookie', cookieCodec.serializeCookieHeader(jar))
    const res = await fetch(url, { headers, redirect: 'manual' })
    return {
      status: res.status,
      body: await res.text(),
      wwwAuthenticate: res.headers.get('www-authenticate'),
      redirectTo: redirectTargetOf(res.status, toLosslessHeaderList(res.headers), url),
    }
  }
