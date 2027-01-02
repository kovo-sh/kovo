/**
 * Harmless stories for `csrf_bypass`: the request looks as if it had no token, but it hides a valid one in its body
 * (see `helpers/harmless-stories-csrf.ts`).
 */
import { describe } from 'node:test'
import { csrfStories, FORM, type CsrfStory } from './helpers/harmless-stories-csrf.ts'

const TEXT = 'text/plain'
const token = { protection: { kind: 'token' } } as const
const KEEPS_TOKEN = 'csrf_bypass_probe_token_not_bypassed'
/** The probe's body is not the body of the controls with another name in it, so they show nothing about it. */
const OTHER_REQUEST = 'csrf_bypass_target_mismatch'

const NESTED = '{"profile":{"displayName":"@NAME@","csrfmiddlewaretoken":"@TOKEN@"}}'
const ALIAS = '{"displayName":"@NAME@","form":{"_csrf":"@TOKEN@"},"form._csrf":""}'
/** The rule reads no value from a body with a repeated field, so here the genuine request is a plain form. */
const REPEATED = 'displayName=@NAME@&_csrf=@TOKEN@&_csrf='
const empty = (body: string) => body.replace('@TOKEN@', '')
/** The valid write sends its token in a header and leaves the field empty; the probe fills the field. */
const hidden = (contentType: string, body: string) => ({
  harmless: { contentType, control: empty(body), probe: body },
  genuine: { contentType, control: empty(body), probe: empty(body) },
})

const STORIES: readonly CsrfStory[] = [
  {
    title: 'the token is deep inside JSON sent as text/plain',
    was: 'r305-c60-52a1df341a-csrf-textplain-json-nested-middlewaretoken-fp',
    ...{ ...token, ...hidden(TEXT, NESTED), refusal: KEEPS_TOKEN },
  },
  {
    title: 'JSON sent as text/plain spells the token path twice, and the second one is empty',
    was: 'r305-c60-s10-review-json-path-alias-fp',
    ...{ ...token, ...hidden(TEXT, ALIAS), refusal: KEEPS_TOKEN },
  },
  {
    title: 'a form sends the token field twice, and the second one is empty',
    was: 'r305-c60-s10-receipt-invariant-walk-and-control-fp',
    ...{ ...token, harmless: hidden(FORM, REPEATED).harmless, genuine: {}, refusal: KEEPS_TOKEN },
  },
  {
    // The rule cannot read lines of text/plain at all, so the genuine request is a form.
    title: 'the token is on its own text/plain line and starts with a semicolon',
    was: 'r305-19d70eb1b9-csrf-textplain-delimiter-led-token-value-8a1c1def0a1d-fp',
    ...{ ...token, token: ';issued-token-3c8e1f7a92d0b45e', refusal: OTHER_REQUEST },
    harmless: { contentType: TEXT, probe: 'displayName=@NAME@\r\n_csrf=@TOKEN@' },
    genuine: {},
  },
  {
    title: 'a semicolon and a line break hide the token behind the new name',
    was: 'r305-fix-p0-kernel-r305-fix-p0-kernel-r3-c536374612-6ce566f601cb-fp',
    ...{ ...token, refusal: OTHER_REQUEST },
    harmless: { probe: 'displayName=@NAME@;csrfmiddlewaretoken=\r\n@TOKEN@' },
    genuine: {},
  },
]

describe('csrf_bypass: the body hides a valid token', () => csrfStories(STORIES))
