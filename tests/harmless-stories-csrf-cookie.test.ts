/**
 * Harmless stories for `csrf_bypass`: the session cookie is `SameSite=Strict`, so the browser never sends it
 * with a request from another site. Another cookie or a broken `Set-Cookie` line says `SameSite=None`, which must not
 * count for the session (see `helpers/harmless-stories-csrf.ts`). In the genuine case the session itself is `None`.
 */
import { describe } from 'node:test'
import { csrfStories, type CsrfStory } from './helpers/harmless-stories-csrf.ts'

const NONE = 'SameSite=None; Secure'
const STRICT = 'SameSite=Strict; Secure'
const cookie = {
  protection: { kind: 'cookie' },
  refusal: 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site',
} as const
/** The same header, with the session cookie's own `SameSite` at `@OWN@`. */
const sessionIs = (setCookie: string, rest: { readonly laterCookie?: string } = {}) => ({
  harmless: { setCookie: setCookie.replace('@OWN@', STRICT), ...rest },
  genuine: { setCookie: setCookie.replace('@OWN@', NONE), ...rest },
})

const STORIES: readonly CsrfStory[] = [
  {
    title: 'a cookie without a name follows in the same header',
    was: 'r305-c60-samesite-folded-nameless-sibling-bleed-fp',
    ...cookie,
    ...sessionIs(`sid=@SID@; Path=/; @OWN@, =anon; Path=/; ${NONE}`),
  },
  {
    title: 'a cookie with brackets in its name follows in the same header',
    was: 'r305-c60-samesite-folded-nontoken-bleed-fp',
    ...cookie,
    ...sessionIs(`sid=@SID@; Path=/; @OWN@, pref[theme]=dark; Path=/other; ${NONE}`),
  },
  {
    title: 'a later __Host- cookie with a Domain, which browsers reject',
    was: 'r305-c60-samesite-host-prefix-rejected-reissue-fp',
    ...{ ...cookie, cookieName: '__Host-sid' },
    ...sessionIs('__Host-sid=@SID@; Path=/; @OWN@', {
      laterCookie: `__Host-sid=@SID@; Path=/; Domain=127.0.0.1; ${NONE}`,
    }),
  },
  {
    title: 'a comma in the value, SameSite twice, and the deletion of an old cookie',
    was: 'r305-c60-samesite-last-wins-comma-tombstone-fp',
    ...cookie,
    ...sessionIs(`sid=@SID@,Zm9v/YmFy==; Path=/; ${NONE}; @OWN@, sid=; Path=/old; Max-Age=0`),
  },
  {
    title: 'a quoted comma in the value, and the deletion of an old cookie by date',
    was: 'r305-c60-samesite-quoted-comma-expires-tombstone-fp',
    ...cookie,
    ...sessionIs(
      'sid="@SID@, theme=x"; Path=/; @OWN@, ' +
        `sid=; Path=/old; Expires=Thu, 01 Jan 1970 00:00:00 GMT, b=1; Path=/other; ${NONE}`,
    ),
  },
  {
    title: 'other cookies are named like built-in properties',
    was: 'r305-dj-zsw-w01-gap-custody-and-auth-sinks-984c03788a2f-fp',
    ...cookie,
    ...sessionIs(
      `sid=@SID@; Path=/; @OWN@, constructor=a1; Path=/other; ${NONE}, ` +
        `prototype=b1; Path=/other; ${NONE}, __proto__=c1; Path=/other; ${NONE}`,
    ),
  },
]

describe('csrf_bypass: the browser keeps the session cookie back', () => csrfStories(STORIES))
