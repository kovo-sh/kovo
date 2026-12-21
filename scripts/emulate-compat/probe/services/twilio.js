// Twilio, driven by the official `twilio` client. The SDK has no base-URL option, so (as Emulate's README directs) a
// RequestClient subclass rewrites the product hosts onto Emulate's path prefixes; any other host fails closed, so no
// request can reach a real Twilio host.
import twilio from 'twilio'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  probe,
  works,
} from '../lib.js'

export const service = 'twilio'

const PRODUCT_PREFIX = {
  'api.twilio.com': '',
  'verify.twilio.com': '/verify',
  'messaging.twilio.com': '/messaging',
  'conversations.twilio.com': '/conversations',
}

/** @param {{ seed: any, waitForDelivery: (path: string) => Promise<any> }} ctx */
export async function run({ seed, waitForDelivery }) {
  const base = emulateUrl(seed.port)
  class EmulateRequestClient extends twilio.RequestClient {
    request(opts) {
      const url = new URL(opts.uri)
      const prefix = PRODUCT_PREFIX[url.hostname]
      if (prefix === undefined) throw new Error(`refusing to send a request to ${url.hostname}`)
      return super.request({ ...opts, uri: `${base}${prefix}${url.pathname}${url.search}` })
    }
  }
  const { sid, auth_token } = seed.account
  const client = token =>
    twilio(sid, token, { httpClient: new EmulateRequestClient(), autoRetry: false })
  const tw = client(auth_token)
  const from = seed.phone_numbers[0].phone_number
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up auth token refused', () =>
      expectRefused('GET Accounts/{sid}.json', () =>
        client(bogus()).api.v2010.accounts(sid).fetch(),
      ),
    ),
  )
  out.push(
    await p('messages.create', () =>
      expectOk(
        'POST /2010-04-01/Accounts/{sid}/Messages.json',
        () => tw.messages.create({ from, to: '+15550001111', body: 'hi' }),
        m =>
          m.sid?.startsWith('SM') && m.status
            ? works()
            : differs(`message sid=${m.sid} status=${m.status}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('messages.list pagination (pageSize + nextPageUrl)', () =>
      expectOk(
        'GET Messages.json?PageSize=1',
        async () => {
          await tw.messages.create({ from, to: '+15550002222', body: 'two' })
          const page = await tw.messages.page({ pageSize: 1 })
          const next = await page.nextPage()
          return { first: page.instances, next: next?.instances ?? [] }
        },
        r =>
          r.first.length === 1 && r.next.length === 1 && r.first[0].sid !== r.next[0].sid
            ? works()
            : differs(`PageSize=1: page1=${r.first.length}, page2=${r.next.length}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('verify start + check', () =>
      expectOk(
        'POST /verify/v2/Services/{sid}/Verifications + VerificationCheck',
        async () => {
          const services = await tw.verify.v2.services.list({ limit: 1 })
          const svc = tw.verify.v2.services(services[0].sid)
          await svc.verifications.create({ to: '+15550003333', channel: 'sms' })
          return svc.verificationChecks.create({
            to: '+15550003333',
            code: seed.verify_services[0].code,
          })
        },
        r => (r.status === 'approved' ? works() : differs(`check status=${r.status}`, 'yes')),
      ),
    ),
  )
  out.push(
    await p('inbound SMS webhook (X-Twilio-Signature)', async () => {
      const sim = await fetch(`${base}/_twilio/simulate/inbound-message`, {
        method: 'POST',
        headers: {
          authorization: `Basic ${Buffer.from(`${sid}:${auth_token}`).toString('base64')}`,
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ To: from, From: '+15550004444', Body: 'inbound' }),
      })
      if (!sim.ok) return differs(`simulator answered ${sim.status}`, 'unknown')
      const hit = await waitForDelivery('/twilio-sms')
      if (!hit) return missing('inbound SMS webhook delivery to the seeded sms_url', 'no')
      const params = Object.fromEntries(new URLSearchParams(hit.body))
      const ok = twilio.validateRequest(
        auth_token,
        String(hit.headers['x-twilio-signature'] ?? ''),
        seed.phone_numbers[0].sms_url,
        params,
      )
      return ok
        ? works()
        : differs('X-Twilio-Signature does not validate with twilio.validateRequest', 'yes')
    }),
  )
  return out
}
