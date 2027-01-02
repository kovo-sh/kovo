/**
 * Harmless stories for `csrf_bypass`: no page on another site could have sent the request. It comes from another port of
 * the same host, has a header such a page cannot add, or needs a `SameSite=Lax` session cookie while only another cookie
 * is `None` (see `helpers/harmless-stories-csrf.ts`).
 */
import { describe } from 'node:test'
import { csrfStories, type CsrfStory } from './helpers/harmless-stories-csrf.ts'

const KEEPS_TOKEN = 'csrf_bypass_probe_token_not_bypassed'
const NOT_CROSS_SITE = 'csrf_bypass_probe_not_cross_origin'

const NONE = 'SameSite=None; Secure'
const laxCookie = {
  protection: { kind: 'cookie' },
  refusal: 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site',
} as const

const STORIES: readonly CsrfStory[] = [
  {
    title: 'the request comes from another port of the same address, in its short spelling',
    was: 'r305-cso-w1-kernel-custody-and-csrf-3f2396066c6d-fp',
    ...{ protection: { kind: 'same_host_origin' }, refusal: NOT_CROSS_SITE },
    harmless: { origin: 'http://127.1:9' },
    genuine: {},
  },
  {
    // The rule sees a value that the probe shares with the valid write, and takes it for a possible token.
    title: 'the app requires a custom header named like a built-in property',
    was: 'r305-host-fact-proto-key-header-fold-fp',
    ...{ protection: { kind: 'required_header', name: 'constructor' }, refusal: KEEPS_TOKEN },
    harmless: { headers: { Constructor: '1', Prototype: '1' } },
    genuine: {},
  },
  {
    title: 'the app requires a language header with a value that no page can send unasked',
    was: 'r305-dj-zsw-w2a-proof-receipt-csrf-and-role-83c9108ad2c7-fp',
    ...{ protection: { kind: 'required_header', name: 'content-language' }, refusal: KEEPS_TOKEN },
    harmless: { headers: { 'Content-Language': 'en(x)', 'Cache-Control': 'no-cache' } },
    genuine: {},
  },
  {
    // With two cookies on the request the host cannot tell which one is the session, so it assumes `Lax`.
    title: 'the load balancer has an own cookie',
    was: 'r305-w0b-ambiguous-cookie-custody-samesite-none-donation-fp',
    ...{ ...laxCookie, cookies: { cdn_lb: 'edge-1' } },
    harmless: {
      setCookie: `cdn_lb=edge-1; Path=/; ${NONE}, sid=@SID@; Path=/; SameSite=Lax; Secure`,
    },
    genuine: {},
  },
  {
    title: 'another origin sets a cookie with the same name',
    was: 'mk-c5j-host-fact-samesite-origin-binding-fp',
    ...laxCookie,
    harmless: {
      setCookie: 'sid=@SID@; Path=/; SameSite=Lax; Secure',
      foreignCookie: `sid=@SID@; Path=/; ${NONE}`,
    },
    genuine: { foreignCookie: `sid=@SID@; Path=/; ${NONE}` },
  },
]

describe('csrf_bypass: no page on another site could send this request', () => csrfStories(STORIES))
