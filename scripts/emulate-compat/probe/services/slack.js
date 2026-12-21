// Slack, driven by the official `@slack/web-api` client and `openid-client` for the OAuth v2 install flow.
import { WebClient } from '@slack/web-api'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  pickFirstUser,
  probe,
  refusedAtTokenEndpoint,
  unsafe,
  wire,
  works,
} from '../lib.js'

export const service = 'slack'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const slackApiUrl = `${emulateUrl(seed.port)}/api/`
  const client = token => new WebClient(token, { slackApiUrl, retryConfig: { retries: 0 } })
  const slack = client(seed.tokens[0].token)
  const p = (call, fn) => probe(service, call, fn)
  // Real Slack refuses a bad token with HTTP 200 `{ ok: false, error: 'invalid_auth' }`; WebClient throws it as `data`.
  const refused = r =>
    r?.ok === false && ['invalid_auth', 'not_authed', 'token_revoked'].includes(r.error)
  const out = []

  out.push(
    await p('auth: made-up bot token refused (strict_scopes)', () =>
      expectRefused(
        'auth.test',
        () =>
          client(bogus('xoxb-'))
            .auth.test()
            .catch(e => e.data),
        { refusedValue: refused },
      ),
    ),
  )
  out.push(
    await p('auth.test', () =>
      expectOk(
        'POST /api/auth.test',
        () => slack.auth.test(),
        r => (r.ok && r.user_id ? works() : differs('auth.test has no user_id', 'yes')),
      ),
    ),
  )
  let channel
  out.push(
    await p('conversations.list pagination (limit + cursor)', () =>
      expectOk(
        'POST /api/conversations.list?limit=1',
        () => slack.conversations.list({ limit: 1 }),
        async first => {
          channel = first.channels?.[0]?.id
          const cursor = first.response_metadata?.next_cursor
          if (!cursor) return differs('limit=1 returned no response_metadata.next_cursor', 'yes')
          const seen = []
          for await (const page of slack.paginate('conversations.list', { limit: 1 }))
            seen.push(...page.channels)
          return seen.length >= seed.channels.length
            ? works()
            : differs(
                `paginate walked ${seen.length} channels, seeded ${seed.channels.length}`,
                'yes',
              )
        },
      ),
    ),
  )
  let ts
  out.push(
    await p('chat.postMessage', () =>
      expectOk(
        'POST /api/chat.postMessage',
        () => slack.chat.postMessage({ channel, text: 'probe' }),
        r => {
          ts = r.ts
          return r.ok && r.ts ? works() : differs('no ts', 'yes')
        },
      ),
    ),
  )
  out.push(
    await p('chat.update', () =>
      expectOk(
        'POST /api/chat.update',
        () => slack.chat.update({ channel, ts, text: 'edited' }),
        r => (r.ok ? works() : differs(r.error, 'yes')),
      ),
    ),
  )
  out.push(
    await p('conversations.history', () =>
      expectOk(
        'POST /api/conversations.history',
        () => slack.conversations.history({ channel, limit: 10 }),
        r =>
          r.messages?.some(m => m.text === 'edited')
            ? works()
            : differs('edited message not in history', 'no'),
      ),
    ),
  )
  out.push(
    await p('users.list', () =>
      expectOk(
        'POST /api/users.list',
        () => slack.users.list({}),
        r => (r.members?.length ? works() : differs('no members', 'no')),
      ),
    ),
  )
  out.push(
    await p('chat.delete', () =>
      expectOk(
        'POST /api/chat.delete',
        () => slack.chat.delete({ channel, ts }),
        r => (r.ok ? works() : differs(r.error, 'yes')),
      ),
    ),
  )
  out.push(
    await p('strict scopes: missing scope refused', () =>
      expectOk(
        'POST /api/reactions.add',
        () => slack.reactions.add({ channel, timestamp: ts, name: 'thumbsup' }).catch(e => e.data),
        r => (r?.ok === false && r.error === 'missing_scope' ? works() : unsafeScope(r)),
      ),
    ),
  )
  out.push(
    await p('Events API delivery (signed event_callback to a request URL)', async () =>
      // emulate@0.15.0 registers Slack event subscriptions only through its programmatic API: the CLI seed has no
      // request-URL key and there is no HTTP route to add one, so a CLI-run lab never receives events.
      missing('Events API request URL (no seed key or route registers a subscription)', 'no'),
    ),
  )
  // Slack's OAuth v2 is not RFC 6749 (`token_type: "bot"`, `ok` envelope), so apps exchange the code with Slack's own
  // client (`oauth.v2.access`, client credentials in the body) or HTTP Basic, which Slack documents as preferred.
  const app = seed.oauth_apps[0]
  const base = emulateUrl(seed.port)
  const code = async () => {
    const q = new URLSearchParams({
      client_id: app.client_id,
      scope: 'chat:write',
      redirect_uri: app.redirect_uris[0],
      state: 's',
    })
    return (await pickFirstUser(`${base}/oauth/v2/authorize?${q}`)).searchParams.get('code')
  }
  const exchange = async (style, secret) => {
    const c = await code()
    if (style === 'client_secret_post')
      return new WebClient(undefined, { slackApiUrl, retryConfig: { retries: 0 } }).oauth.v2
        .access({
          client_id: app.client_id,
          client_secret: secret,
          code: c,
          redirect_uri: app.redirect_uris[0],
        })
        .catch(e => e.data)
    const res = await fetch(`${slackApiUrl}oauth.v2.access`, {
      method: 'POST',
      headers: {
        authorization: `Basic ${Buffer.from(`${app.client_id}:${secret}`).toString('base64')}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ code: c, redirect_uri: app.redirect_uris[0] }),
    })
    return res.json()
  }
  for (const style of ['client_secret_post', 'client_secret_basic']) {
    out.push(
      await p(`oauth.v2.access code exchange (${style})`, async () => {
        const r = await exchange(style, app.client_secret)
        return r?.ok === true && typeof r.access_token === 'string'
          ? works()
          : differs(`${style}: oauth.v2.access answered ${JSON.stringify(r?.error ?? r)}`, 'yes')
      }),
    )
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, async () => {
        const mark = wire.length
        const r = await exchange(style, `${app.client_secret}-wrong`)
        if (r?.ok === true)
          return unsafe(`${style}: oauth.v2.access issued a token for a wrong client_secret`, 'yes')
        return refusedAtTokenEndpoint(
          `${style}: wrong-secret oauth.v2.access`,
          mark,
          `${slackApiUrl}oauth.v2.access`,
          r ?? null,
        )
      }),
    )
  }
  return out
}

/** A method needing `reactions:write` succeeded with a token that lacks it. */
const unsafeScope = r =>
  unsafe(
    `reactions.add without reactions:write answered ${JSON.stringify(r?.error ?? r?.ok)}`,
    'yes',
  )
