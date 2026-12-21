// Resend, driven by the official `resend` client (base URL from `RESEND_BASE_URL`, the variable the SDK reads).
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'resend'

/** The SDK returns `{ data, error }` instead of throwing; surface `error` as a thrown status for the classifiers. */
const unwrap = async promise => {
  const { data, error } = await promise
  if (error)
    throw Object.assign(new Error(`${error.name}: ${error.message}`), {
      status: error.statusCode ?? null,
    })
  return data
}

/** @param {{ seed: any, tokens: Record<string, any> }} ctx */
export async function run({ seed, tokens }) {
  process.env.RESEND_BASE_URL = emulateUrl(seed.port)
  const { Resend } = await import('resend')
  const key = Object.keys(tokens).find(t => t.startsWith('re_'))
  const resend = new Resend(key)
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up API key refused', () =>
      expectRefused('GET /domains', () => unwrap(new Resend(bogus('re_')).domains.list())),
    ),
  )
  let id
  out.push(
    await p('emails.send', () =>
      expectOk(
        'POST /emails',
        () =>
          unwrap(
            resend.emails.send({
              from: 'app@example.com',
              to: 'user@example.com',
              subject: 'hi',
              html: '<p>hi</p>',
            }),
          ),
        d => {
          id = d.id
          return typeof d.id === 'string' ? works() : differs('no id', 'yes')
        },
      ),
    ),
  )
  out.push(
    await p('emails.get', () =>
      expectOk(
        'GET /emails/:id',
        () => unwrap(resend.emails.get(id)),
        d => (d.subject === 'hi' ? works() : differs(`subject=${d.subject}`, 'yes')),
      ),
    ),
  )
  out.push(
    await p('emails.send from an unverified domain refused', () =>
      // Real Resend answers 403 validation_error for a `from` domain the account has not verified.
      resend.emails
        .send({ from: 'app@unverified.test', to: 'user@example.com', subject: 'x', text: 'x' })
        .then(r => {
          if (r.error?.statusCode === 403 && r.error.name === 'validation_error') return works()
          return differs(
            r.error
              ? `answered ${r.error.statusCode} ${r.error.name}, not the vendor's 403 validation_error`
              : 'sent from a domain that is not seeded or verified (vendor answers 403 validation_error)',
            'yes',
          )
        }),
    ),
  )
  out.push(
    await p('domains.list', () =>
      expectOk(
        'GET /domains',
        () => unwrap(resend.domains.list()),
        d => (Array.isArray(d.data) ? works() : differs('no data array', 'yes')),
      ),
    ),
  )
  out.push(
    await p('emails.list pagination (limit + after)', () =>
      expectOk(
        'GET /emails?limit=1',
        () => unwrap(resend.emails.list({ limit: 1 })),
        d =>
          d.data?.length === 1 && 'has_more' in d
            ? works()
            : differs(`limit=1 returned ${d.data?.length}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('webhooks.create', () =>
      expectOk(
        'POST /webhooks',
        () =>
          unwrap(
            resend.webhooks.create({
              endpoint: 'http://probe:8080/resend',
              events: ['email.sent'],
            }),
          ),
        () => works(),
      ),
    ),
  )
  return out
}
