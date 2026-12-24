// Resend, driven by the official `resend` client (base URL from `RESEND_BASE_URL`, the variable the SDK reads). Behind the
// Kovo layer, sent mail goes by SMTP to `mock-smtp:2525`, which is this container (`../run.mts`): a minimal catcher takes
// it, and the send rows also check that each message arrived.
import net from 'node:net'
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

/** Every message the catcher took, as sent. */
const caught = []

/** The lab's mail catcher as far as a send needs it. @returns {Promise<net.Server>} */
function startCatcher() {
  const server = net.createServer(socket => {
    let data = null
    let rest = ''
    socket.on('error', () => socket.destroy())
    socket.write('220 mock-smtp\r\n')
    socket.on('data', chunk => {
      const lines = (rest + chunk).split('\r\n')
      rest = lines.pop()
      for (const line of lines) {
        if (data === null) {
          if (line === 'DATA') data = []
          socket.write(line === 'DATA' ? '354 go on\r\n' : '250 ok\r\n')
        } else if (line === '.') {
          caught.push(data.join('\r\n'))
          data = null
          socket.write('250 ok\r\n')
        } else data.push(line)
      }
    })
  })
  return new Promise(resolve => server.listen(2525, '0.0.0.0', () => resolve(server)))
}

/** `works` when every id came back and, behind the layer, every subject reached the catcher. */
const sent = (ids, subjects) => {
  if (!ids.every(id => typeof id === 'string')) return differs('no id', 'yes')
  const behindLayer = process.env.KOVO_RESEND_API_KEY !== undefined
  const lost = subjects.filter(s => !caught.some(mail => mail.includes(`Subject: ${s}\r\n`)))
  return behindLayer && lost.length > 0
    ? differs(`not delivered: ${lost.join(', ')}`, 'yes')
    : works()
}

/** @param {{ seed: any, tokens: Record<string, any> }} ctx */
export async function run({ seed, tokens }) {
  const catcher = await startCatcher()
  process.env.RESEND_BASE_URL = emulateUrl(seed.port)
  const { Resend } = await import('resend')
  const key = Object.keys(tokens).find(t => t.startsWith('re_'))
  const resend = new Resend(key)
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up API key refused', () =>
      // Resend documents 400 for an unknown key on every endpoint but the sending ones, which answer 401.
      expectRefused('GET /domains', () => unwrap(new Resend(bogus('re_')).domains.list()), {
        statuses: [400],
      }),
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
          return sent([d.id], ['hi'])
        },
      ),
    ),
  )
  out.push(
    await p('batch.send', () =>
      expectOk(
        'POST /emails/batch',
        () =>
          unwrap(
            resend.batch.send(
              ['one', 'two'].map(subject => ({
                from: 'app@example.com',
                to: ['user@example.com'],
                subject,
                text: subject,
              })),
            ),
          ),
        d => sent([d.data[0]?.id, d.data[1]?.id], ['one', 'two']),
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
  catcher.close()
  return out
}
