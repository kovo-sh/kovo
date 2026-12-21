// Google, driven by `openid-client` (OIDC sign-in in both documented client-auth styles) and the official
// `@googleapis/gmail` / `@googleapis/drive` clients pointed at Emulate (`rootUrl`).
import { drive } from '@googleapis/drive'
import { gmail } from '@googleapis/gmail'
import { codeFlow, codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'google'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const app = seed.oauth_clients[0]
  const oauth = {
    issuer: base,
    clientId: app.client_id,
    secret: app.client_secret,
    scope:
      'openid email profile https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/drive',
  }
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  for (const style of ['client_secret_basic', 'client_secret_post']) {
    out.push(await p(`oidc code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })))
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  // The API probes below need a signed-in user's token; a failed sign-in is one visible row, never a thrown run().
  let access_token
  const signIn = await p('oidc sign-in for the API probes', async () => {
    access_token = (await codeFlow({ ...oauth, style: 'client_secret_post' })).access_token
    return typeof access_token === 'string'
      ? works()
      : differs('token response has no access_token', 'yes')
  })
  if (signIn.result.kind !== 'works') return [...out, signIn]
  const opts = token => ({
    version: 'v1',
    rootUrl: `${base}/`,
    auth: undefined,
    headers: { authorization: `Bearer ${token}` },
    retry: false,
  })
  const mail = gmail(opts(access_token))
  out.push(
    await p('auth: made-up access token refused (strict_scopes)', () =>
      expectRefused('gmail users.messages.list', () =>
        gmail(opts(bogus('ya29.'))).users.messages.list({ userId: 'me' }),
      ),
    ),
  )
  out.push(
    await p('gmail users.messages.list pagination (maxResults + pageToken)', () =>
      expectOk(
        'GET /gmail/v1/users/me/messages?maxResults=1',
        () => mail.users.messages.list({ userId: 'me', maxResults: 1 }),
        async first => {
          if (first.data.messages?.length !== 1 || !first.data.nextPageToken)
            return differs(
              `maxResults=1 returned ${first.data.messages?.length} messages, nextPageToken=${first.data.nextPageToken}`,
              'yes',
            )
          const second = await mail.users.messages.list({
            userId: 'me',
            maxResults: 1,
            pageToken: first.data.nextPageToken,
          })
          return second.data.messages?.[0]?.id !== first.data.messages[0].id
            ? works()
            : differs('pageToken did not advance', 'yes')
        },
      ),
    ),
  )
  out.push(
    await p('gmail users.messages.get format=metadata', () =>
      expectOk(
        'GET /gmail/v1/users/me/messages/:id',
        async () => {
          const list = await mail.users.messages.list({ userId: 'me', maxResults: 1 })
          return mail.users.messages.get({
            userId: 'me',
            id: list.data.messages[0].id,
            format: 'metadata',
            metadataHeaders: ['Subject'],
          })
        },
        r =>
          r.data.payload?.headers?.some(h => h.name === 'Subject')
            ? works()
            : differs('no Subject header in metadata payload', 'yes'),
      ),
    ),
  )
  const files = drive({ ...opts(access_token), version: 'v3' })
  out.push(
    await p('drive files.create + list (fields)', () =>
      expectOk(
        'POST /drive/v3/files',
        async () => {
          await files.files.create({ requestBody: { name: 'probe.txt', mimeType: 'text/plain' } })
          return files.files.list({ q: "name = 'probe.txt'", fields: 'files(id,name)' })
        },
        r =>
          r.data.files?.length === 1
            ? works()
            : differs(`files.list q=name returned ${r.data.files?.length} files`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('userinfo with issued token', () =>
      expectOk(
        'GET /oauth2/v2/userinfo',
        () =>
          fetch(`${base}/oauth2/v2/userinfo`, {
            headers: { authorization: `Bearer ${access_token}` },
          }).then(r => r.json()),
        u => (typeof u.email === 'string' ? works() : differs('userinfo has no email', 'yes')),
      ),
    ),
  )
  out.push(
    await p('gmail push notifications (users.watch to Pub/Sub)', () =>
      expectOk(
        'POST /gmail/v1/users/me/watch',
        () => mail.users.watch({ userId: 'me', requestBody: { topicName: 'projects/p/topics/t' } }),
        r => (r.data.historyId ? works() : differs('watch returned no historyId', 'yes')),
      ),
    ),
  )
  return out
}
