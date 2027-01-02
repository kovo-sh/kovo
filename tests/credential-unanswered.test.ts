/**
 * What the transport of a credential says of a request without a usable answer, over real sockets: the same through Kovo's
 * gateway and through a `fetch` of an embedder. Bugs, a stopped run and a tripped kill switch are no such answer: they throw.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { RequestListener } from 'node:http'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import { readAnswer } from '../src/server/boundary/auth/credential-unanswered.ts'
import { proveSessionHeaders } from '../src/server/boundary/auth/issued-session-header-proof.ts'
import { defaultResolveHost } from '../src/server/boundary/egress/gateway-address.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { flatMapResult, isErr } from '../src/server/core/fx/result.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const TIME_LIMIT_MS = 300

const transportOf = (fetchImpl: typeof fetch | undefined, killSwitch = new GlobalKillSwitch()) =>
  new CredentialTransport({
    ...{ fetchImpl, resolveHost: defaultResolveHost, resolveHostInjected: false },
    ...{ egress: defaultEgressBoundary, killSwitch, timeoutMs: TIME_LIMIT_MS },
  })

/** The kind of what came of `GET origin/`, body and all. */
async function asked(transport: CredentialTransport, origin: string, signal?: AbortSignal) {
  const scope = { allowlist: [origin], plaintext: 'https_only' } as const
  const target = await transport.assertCredentialTarget(`${origin}/`, scope, 'URL')
  if (isErr(target)) return target.error.kind
  const sent = await transport.credentialFetch(`${origin}/`, {}, target.value, signal)
  const text = isErr(sent) ? sent : await readAnswer(() => sent.value.text())
  return isErr(text) ? text.error.kind : 'answered'
}

const APPS: ReadonlyArray<[name: string, app: RequestListener, kind: string]> = [
  ['answers', (_req, res) => void res.end('{}'), 'answered'],
  ['refuses the account', (_req, res) => void res.writeHead(401).end('{}'), 'answered'],
  ['hangs up', req => void req.socket.destroy(), 'cut_off'],
  [
    'stops in its answer',
    (_req, res) => {
      res.writeHead(200, { 'content-length': '99' })
      res.write('{', () => res.destroy())
    },
    'cut_off',
  ],
  ['answers no HTTP', req => void req.socket.end('no status line\r\n\r\n'), 'unreadable_answer'],
]

for (const [through, fetchImpl] of [
  ['the gateway', undefined],
  ['an injected fetch', fetch],
] as const) {
  for (const [name, app, kind] of APPS)
    test(`${through}: an app that ${name} is ${kind}`, async t => {
      const { origin } = await listenDisposable(t, app)
      assert.equal(await asked(transportOf(fetchImpl), origin), kind)
    })

  test(`${through}: an app that does not answer in time is cut off`, async t => {
    const { origin } = await listenDisposable(t, () => undefined)
    assert.equal(await asked(transportOf(fetchImpl), origin), 'cut_off')
  })

  test(`${through}: a closed port is not connected`, async t => {
    const origin = `http://127.0.0.1:${await claimPort(t)}`
    assert.equal(await asked(transportOf(fetchImpl), origin), 'not_connected')
  })

  test(`${through}: an abort of the caller and a tripped kill switch throw`, async t => {
    const { origin } = await listenDisposable(t, () => undefined)
    const stop = new AbortController()
    const stopped = new Error('the run is over')
    setTimeout(() => stop.abort(stopped), 30)
    await assert.rejects(asked(transportOf(fetchImpl), origin, stop.signal), stopped)
    const killSwitch = new GlobalKillSwitch()
    setTimeout(() => void killSwitch.trip({ reason: 'test' }), 30)
    await assert.rejects(asked(transportOf(fetchImpl, killSwitch), origin), KillSwitchTrippedError)
  })
}

test('the gateway: a failed TLS handshake is not connected; an odd status, an unknown coding and too long a body are unreadable', async t => {
  const plain = await listenDisposable(t, (_req, res) => void res.end('{}'))
  assert.equal(
    await asked(transportOf(undefined), `https://127.0.0.1:${plain.port}`),
    'not_connected',
  )
  const answers: RequestListener[] = [
    (_req, res) => void res.writeHead(999).end('{}'),
    (_req, res) => void res.writeHead(600).end(),
    (_req, res) => void res.writeHead(200, { 'content-encoding': 'x-own' }).end('{}'),
    (_req, res) => void res.writeHead(200, { 'content-encoding': 'gzip' }).end('no gzip'),
    (_req, res) => void res.end(Buffer.alloc(3 * 1024 * 1024)),
  ]
  for (const answer of answers) {
    const { origin } = await listenDisposable(t, answer)
    assert.equal(await asked(transportOf(undefined), origin), 'unreadable_answer')
  }
})

test('an address the policy refuses, and one that is none, are refused by it in the same words', async () => {
  const scope = { allowlist: ['https://app-a.example.com'], plaintext: 'https_only' } as const
  for (const [url, message] of [
    ['no url', 'URL is not a valid URL.'],
    ['https://other.example/', 'URL host other.example is outside the persona origin allowlist.'],
  ] as const) {
    const target = await transportOf(undefined).assertCredentialTarget(url, scope, 'URL')
    assert.deepEqual(target, { ok: false, error: { kind: 'refused_by_policy', message } })
  }
})

test('a bug is no failure of the network', async t => {
  const bug = new TypeError('x is not a function')
  const broken = async () => Promise.reject(bug)
  const { origin } = await listenDisposable(t, (_req, res) => void res.end())
  await assert.rejects(asked(transportOf(broken), origin), bug)
  const transport = new CredentialTransport({
    ...{ fetchImpl: undefined, resolveHost: defaultResolveHost, resolveHostInjected: false },
    ...{ egress: createEgressBoundary({ fetch: broken }), killSwitch: new GlobalKillSwitch() },
    timeoutMs: TIME_LIMIT_MS,
  })
  await assert.rejects(asked(transport, origin), bug)
})

/**
 * The proof of a token header over a loopback app that checks it; `meets` sees each replay before it goes out. With
 * `odd_status` the app answers it with 999.
 */
async function headerProof(
  t: TestContext,
  meets: (replay: number) => 'send' | 'lose' | 'odd_status' | Error,
) {
  const live = 'session-token-of-the-second-sign-in'
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    const status = req.headers['x-session'] === live ? 200 : 401
    res.writeHead(hasOddStatus ? 999 : status).end('{}')
  })
  const transport = transportOf(undefined)
  let replays = 0
  let hasOddStatus = false
  const proof = succeeded(
    await proveSessionHeaders({
      deps: {
        timeoutMs: 5_000,
        assertCredentialTarget: (...args) => transport.assertCredentialTarget(...args),
        credentialFetch: async (url, init, target, _purpose, ...rest) => {
          const met = meets((replays += 1))
          if (met instanceof Error) throw met
          hasOddStatus = met === 'odd_status'
          const sent = await transport.credentialFetch(url, init, target, ...rest)
          return met !== 'lose'
            ? sent
            : flatMapResult(
                sent,
                () =>
                  ({
                    ...{ ok: false, error: { kind: 'cut_off', message: 'lost' } },
                  }) as const,
              )
        },
      },
      candidates: {
        headers: new Map([['x-session', live]]),
        ...{ witnesses: [`${origin}/me`], issuedBySignIn: true, issuers: new Set() },
      },
      compared: { kind: 'pair', values: new Map([['x-session', 'token-of-the-first-sign-in']]) },
      ...{ identifier: 'ada@app-a.test', verifyUrl: null, pages: [], cookieFor: () => 'locale=en' },
      ...{ scope: { allowlist: [origin], plaintext: 'https_only' }, signal: undefined },
      tenantId: null,
    }),
  )
  return { proof, replays }
}

test('session headers: a lost replay never proves anything, whichever it is, and a bug is not one', async t => {
  const whole = await headerProof(t, () => 'send')
  assert.equal(whole.proof.kind, 'proven')
  for (let lost = 1; lost <= whole.replays; lost += 1) {
    for (const how of ['lose', 'odd_status'] as const) {
      const { proof } = await headerProof(t, replay => (replay === lost ? how : 'send'))
      const place = `${how}: replay ${lost} of ${whole.replays}`
      assert.ok(proof.kind === 'unproven', `${place}: ${proof.kind}`)
      assert.equal(proof.reason, 'replay_failed', place)
    }
    const bug = new TypeError('x is not a function')
    await assert.rejects(
      headerProof(t, replay => (replay === lost ? bug : 'send')),
      bug,
    )
  }
})
