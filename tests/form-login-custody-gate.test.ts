/**
 * What the scripted sign-in of a `form_login` browser may write (`form-login-write-guard.ts`): the gate alone, with the
 * production reader of what crosses the wire; the test says when each answer arrives. In a real browser:
 * `tests/ui/form-login-write-gate-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  SignInCustodyGate,
  type SignInAnswer,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import {
  deliveredValues,
  readSignInRequest,
  redirectTargetOf,
  type SignInRequest,
  type SignInRequestBody,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders, toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'

const APP = 'https://app-a.example'
const IDP = 'https://idp.example.test'
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'pass word+1&é'
const SECRET: SignInStepIntent = { kind: 'secret', typed: PASSWORD, account: EMAIL }
const IDENTIFIER: SignInStepIntent = { kind: 'identifier', typed: EMAIL }
const MFA: SignInStepIntent = { kind: 'mfa', typed: '424242' }
const HANDOFF: SignInStepIntent = { kind: 'handoff' }
const JSON_TYPE = { 'content-type': 'application/json' }

interface Ask {
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly body?: unknown
  readonly target?: SignInRequest['target']
  readonly stream?: boolean
  readonly declared?: Record<string, string>
}

let hops = 0
/** One request of the page, read as the CDP gate reads it. */
async function request(url: string, ask: Ask = {}): Promise<SignInRequest> {
  const { method = 'POST', headers = JSON_TYPE, body, target = 'subresource' } = ask
  const bytes = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body ?? {}))
  const none = method === 'GET' || body === undefined
  const sent: SignInRequestBody = ask.stream
    ? { kind: 'opaque_stream' }
    : none
      ? { kind: 'none' }
      : { kind: 'bytes', bytes }
  const at = new URL(url, APP)
  return await readSignInRequest({
    ...{ id: `hop-${++hops}`, method, url: at, target, body: sent },
    destination: at.origin === APP ? 'exact' : at.origin === IDP ? 'idp' : 'other',
    ...{
      headers: asRawCallerHeaders(headers),
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders(ask.declared ?? {}), lab: [] },
    },
  })
}
const login = (ask: Ask = {}) =>
  request('/login', { body: { email: EMAIL, password: PASSWORD }, ...ask })

interface Reply {
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly json?: unknown
  readonly unreadable?: boolean
}
/** The answer to `asked`, told as the CDP gate tells it: only what the gate asks for. */
function reply(gate: SignInCustodyGate, asked: SignInRequest, answer: Reply = {}) {
  const { status = 200, headers = {}, json } = answer
  const lines = toLosslessHeaderList(headers)
  const to = redirectTargetOf(status, lines, asked.url)
  const wanted = gate.inspects(asked)
  const body = json === undefined ? '' : typeof json === 'string' ? json : JSON.stringify(json)
  const told: SignInAnswer = {
    ...{ kind: 'answered', status },
    redirect:
      to === null
        ? null
        : {
            url: to,
            destination: to.origin === APP ? 'exact' : to.origin === IDP ? 'idp' : 'other',
          },
    delivery:
      wanted === 'nothing'
        ? { kind: 'not_inspected' }
        : answer.unreadable
          ? { kind: 'unreadable' }
          : {
              ...{ kind: 'read', setsCookie: 'set-cookie' in headers },
              values:
                wanted === 'everything'
                  ? deliveredValues({ url: asked.url, status, headers: lines, body })
                  : [],
            },
  }
  return gate.onBeforeResponse(asked, told)
}

const open = (allowLocalLab = false) => new SignInCustodyGate({ allowLocalLab })
const admits = async (gate: SignInCustodyGate, asked: SignInRequest) =>
  (await gate.onBeforeRequest(asked)).kind === 'continue'
/** Send it, and have it answered. */
async function exchange(gate: SignInCustodyGate, asked: SignInRequest, answer?: Reply) {
  assert.equal(await admits(gate, asked), true, `${asked.method} ${asked.url.pathname}`)
  return reply(gate, asked, answer)
}
async function refusal(gate: SignInCustodyGate, asked: SignInRequest) {
  const ruling = await gate.onBeforeRequest(asked)
  assert.ok(ruling.kind === 'refuse', `${asked.method} ${asked.url.pathname} left`)
  return ruling
}
/** Drive one step without waiting for answers nobody will give. */
const step = <T>(
  gate: SignInCustodyGate,
  intent: SignInStepIntent,
  run: Parameters<typeof SignInCustodyGate.prototype.withSubmit<T>>[2],
) => gate.withSubmit(intent, 5, run)
const turn = () => new Promise(done => setImmediate(done))

describe('the phases of a scripted sign-in', () => {
  test('a step waits for the answers still due, unless it gave up', async () => {
    for (const givesUp of [false, true]) {
      const gate = open()
      let isOver = false
      const asked = await request('/ingest')
      const ended: Promise<string> = gate
        .withSubmit(SECRET, 60_000, async ({ giveUp }) => {
          assert.equal(await admits(gate, asked), true)
          if (givesUp) giveUp()
          return 'the stop'
        })
        .finally(() => (isOver = true))
      for (let turns = 0; turns < 5; turns++) await turn()
      assert.equal(isOver, givesUp)
      if (!givesUp) await reply(gate, asked)
      assert.equal(await ended, 'the stop')
      assert.equal(await admits(gate, await request('/ingest')), false, 'the step is over')
    }
  })

  test('reads always pass; a write needs a step, and the proxy knows only that', async () => {
    const gate = open(true)
    const idle = async () => {
      for (const method of ['GET', 'HEAD', 'OPTIONS'])
        assert.equal(await admits(gate, await request('/any', { method })), true, method)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', ''])
        assert.equal(await admits(gate, await request('/any', { method })), false, method)
      assert.equal(gate.allowsPlaintextWriteNow(), false)
    }
    await idle()
    await step(gate, SECRET, async () => {
      assert.equal(gate.allowsPlaintextWriteNow(), true)
      await exchange(gate, await request('/ingest'))
      const framed = await login({ target: 'foreign_navigation' })
      assert.equal(await admits(gate, framed), false, 'a frame or a popup')
      assert.equal(await admits(gate, await request('/any', { method: '' })), false)
    })
    await idle()
    await assert.rejects(
      step(gate, SECRET, async () => Promise.reject(new Error('no button'))),
      /no button/,
    )
    await idle()
    gate.markSignedIn()
    await idle()
    await assert.rejects(
      step(gate, SECRET, async () => undefined),
      /sign-in is over/,
    )
    gate.beginOperatorStep()
    assert.equal(gate.allowsPlaintextWriteNow(), true)
    assert.equal(await admits(gate, await request('/checkout')), true)
    assert.equal(await admits(gate, await login({ target: 'foreign_navigation' })), false)
  })

  test('only a completed sign-in on a local lab reaches an operator step', () => {
    const hosted = open()
    hosted.markSignedIn()
    assert.throws(() => hosted.beginOperatorStep(), /local-lab/)
    assert.throws(() => open(true).beginOperatorStep(), /completed sign-in/)
  })

  test('a completed sign-in refuses a write that was still held', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      assert.equal(await admits(gate, await login()), true)
      const held = gate.onBeforeRequest(await request('/orders'))
      gate.markSignedIn()
      assert.equal((await held).kind, 'refuse')
    })
  })

  test('a write after a step that sent none is told apart from background noise', async () => {
    const gate = open()
    const noise = await refusal(gate, await request('/poll'))
    const reason = 'no sign-in step was under way'
    const said = { lostSignIn: null, evidence: false, makesNothing: false }
    assert.deepEqual(noise, { kind: 'refuse', reason, ...said })
    await step(gate, SECRET, async () => undefined)
    assert.match((await refusal(gate, await login())).lostSignIn ?? '', /already over/)
    await gate.onBeforeRequest(await request('/', { method: 'GET', target: 'page_navigation' }))
    assert.equal((await refusal(gate, await login())).lostSignIn, null, 'the page is another one')
  })
})

describe('the write that commits a sign-in', () => {
  const form = 'application/x-www-form-urlencoded'
  const multipart = (value: string) =>
    `--x\r\nContent-Disposition: form-data; name="1_password"\r\n\r\n${value}\r\n--x--\r\n`
  const basic = `Basic ${Buffer.from(`${EMAIL}:${PASSWORD}`).toString('base64')}`
  const query = `/login?${new URLSearchParams({ password: PASSWORD })}`
  for (const [name, url, ask] of [
    ['JSON', '/login', { body: { a: [{ password: PASSWORD }] } }],
    [
      'a form',
      '/login',
      { headers: { 'content-type': form }, body: `${new URLSearchParams({ p: PASSWORD })}` },
    ],
    [
      'multipart',
      '/login',
      { headers: { 'Content-Type': 'multipart/form-data; boundary=x' }, body: multipart(PASSWORD) },
    ],
    ['the query', query, {}],
    ['a read', query, { method: 'GET' }],
    ['typed Basic', '/login', { headers: { Authorization: basic } }],
    ['typed Basic on a read', '/login', { method: 'GET', headers: { Authorization: basic } }],
  ] as const satisfies readonly (readonly [string, string, Ask])[])
    test(`carries the typed secret as ${name}: its answer ends the step before the page has it`, async () => {
      const gate = open()
      await step(gate, SECRET, async ({ over }) => {
        const asked = await request(url, ask)
        assert.equal(await admits(gate, asked), true)
        assert.equal(gate.inspects(asked), 'nothing', 'ruled on without reading anything')
        assert.equal(over.aborted, false)
        assert.deepEqual(reply(gate, asked), { kind: 'continue' })
        assert.equal(over.aborted, true)
        assert.equal(gate.allowsPlaintextWriteNow(), false)
        const after = await refusal(gate, await request('/orders'))
        assert.match(after.lostSignIn ?? '', /already been answered/)
        assert.equal(after.evidence, true)
      })
    })

  test('a numeric code counts, and an account name in a read does not', async () => {
    const gate = open()
    await step(gate, MFA, async ({ over }) => {
      await exchange(gate, await request('/verify', { body: { code: 424242 } }))
      assert.equal(over.aborted, true)
    })
    const other = open()
    await step(other, IDENTIFIER, async ({ over }) => {
      await exchange(other, await request(`/exists?email=${EMAIL}`, { method: 'GET' }))
      assert.equal(over.aborted, false)
      await exchange(other, await request('/identify', { body: { email: EMAIL } }))
      assert.equal(over.aborted, true)
    })
  })

  test('an error answer ends nothing, and the sign-in may be sent again', async () => {
    const gate = open()
    await step(gate, SECRET, async ({ over }) => {
      for (const status of [401, 422, 500]) await exchange(gate, await login(), { status })
      assert.equal(over.aborted, false)
      await exchange(gate, await login(), { status: 302, headers: { location: '/home' } })
      assert.equal(over.aborted, true)
    })
  })

  test('one whose answer never came lets only the secret itself through again', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      const lost = await login()
      assert.equal(await admits(gate, lost), true)
      gate.onBeforeResponse(lost, { kind: 'lost' })
      assert.match((await refusal(gate, await request('/orders'))).lostSignIn ?? '', /never came/)
      assert.equal(await admits(gate, await login()), true)
    })
  })

  test('the writes of a sign-in ended without an answer if one to the app did', async () => {
    const endOf = async (path: string, ends: 'answered' | 'lost', method = 'POST') => {
      const gate = open()
      await step(gate, SECRET, async () => {
        const other = await request(path, { method })
        assert.equal(await admits(gate, other), true)
        if (ends === 'lost') gate.onBeforeResponse(other, { kind: 'lost' })
        else reply(gate, other)
        await exchange(gate, await login())
      })
      gate.markSignedIn()
      return await gate.writesEnded()
    }
    assert.equal(await endOf('/visit', 'answered'), 'answered')
    assert.equal(await endOf('/visit', 'lost'), 'unknown')
    assert.equal(await endOf('/logo', 'lost', 'GET'), 'answered', 'a read changes nothing')
  })

  // MF-2
  test('while it is under way every other write is held; a success refuses them, an error lets them go', async () => {
    for (const [status, leaves] of [
      [200, false],
      [303, false],
      [401, true],
    ] as const) {
      const gate = open()
      await step(gate, SECRET, async () => {
        const commit = await login()
        assert.equal(await admits(gate, commit), true)
        const held = [await request('/orders'), await login({ target: 'page_navigation' })]
        const rulings = held.map(asked => gate.onBeforeRequest(asked))
        let settled = 0
        for (const ruling of rulings) void ruling.then(() => (settled += 1))
        await turn()
        assert.equal(settled, 0)
        assert.equal(await admits(gate, await request('/csrf', { method: 'GET' })), true, 'a read')
        reply(gate, commit, { status, headers: status === 303 ? { location: '/home' } : {} })
        const first = await rulings[0]!
        assert.equal(first.kind, leaves ? 'continue' : 'refuse', String(status))
        if (first.kind === 'refuse') assert.equal(first.evidence, true)
        if (!leaves) assert.equal((await rulings[1]!).kind, 'refuse')
      })
    }
  })

  /** The ruling on `asked`, and whether it is there yet. */
  const asking = async (gate: SignInCustodyGate, asked: SignInRequest) => {
    const state = { ruled: false }
    const ruling = gate.onBeforeRequest(asked).finally(() => (state.ruled = true))
    await turn()
    return { state, ruling }
  }

  // Q12, Q13: a write that was let go may still wait for a connection, and takes the cookies of when it gets one.
  test('it waits until every write let go before it was answered or given up, in whatever step it left', async () => {
    const secretRead = { method: 'GET', target: 'subresource' } as const
    for (const commit of [
      () => login(),
      () => login({ target: 'page_navigation' }),
      () => request(`/login?${new URLSearchParams({ password: PASSWORD })}`, secretRead),
    ])
      for (const earlier of [false, true])
        for (const how of ['head', 'answer', 'lost'] as const) {
          const gate = open()
          const transfer = await request('/api/transfer')
          const leave = async () => assert.equal(await admits(gate, transfer), true)
          if (earlier) await step(gate, IDENTIFIER, leave)
          await step(gate, SECRET, async ({ over }) => {
            if (!earlier) await leave()
            const asked = await commit()
            const { state, ruling } = await asking(gate, asked)
            assert.equal(state.ruled, false, 'held')
            if (how === 'head') gate.onAnswerHead(transfer)
            else if (how === 'answer') reply(gate, transfer)
            else gate.onBeforeResponse(transfer, { kind: 'lost' })
            assert.equal((await ruling).kind, 'continue', how)
            const { state: order, ruling: refused } = await asking(gate, await login())
            assert.equal(order.ruled, false, 'and now holds the ones after it')
            reply(gate, asked)
            assert.equal(over.aborted, true)
            assert.equal((await refused).kind, 'refuse')
          })
        }
  })

  test('held to the end of its step it is refused, and said to be the sign-in', async () => {
    const endings: Record<string, (gate: SignInCustodyGate) => void> = {
      'the action returned': () => undefined,
      'the sign-in is over': gate => gate.markSignedIn(),
    }
    for (const [name, end] of Object.entries(endings))
      for (const method of ['POST', 'GET']) {
        const gate = open()
        let ruling: ReturnType<typeof gate.onBeforeRequest> | undefined
        await step(gate, SECRET, async () => {
          assert.equal(await admits(gate, await request('/api/transfer')), true)
          const asked = await request(`/login?${new URLSearchParams({ p: PASSWORD })}`, { method })
          ruling = (await asking(gate, asked)).ruling
          end(gate)
        })
        const ruled = await ruling!
        assert.ok(ruled.kind === 'refuse', name)
        if (name === 'the action returned') assert.match(ruled.lostSignIn ?? '', /still under way/)
      }
  })

  // S1
  test("a navigation commits only as the host's own press", async () => {
    const gate = open()
    const locale = () => request('/locale', { target: 'page_navigation' })
    const home = { method: 'GET', target: 'page_navigation' } as const
    await step(gate, SECRET, async ({ over, press }) => {
      await exchange(gate, await locale(), { status: 302, headers: { location: '/login' } })
      await gate.onBeforeRequest(await request('/login', home))
      assert.equal(over.aborted, false, 'the page changed its language before the press')
      press()
      await exchange(gate, await request('/login', { target: 'page_navigation' }))
      assert.equal(over.aborted, true, 'a form that sent only a hash')
    })
    // An SSO button: its form leads to the provider, and the sign-in goes on.
    await step(open(), HANDOFF, async () => undefined)
    const sso = open()
    await step(sso, HANDOFF, async ({ over, press }) => {
      press()
      const away = { status: 303, headers: { location: `${IDP}/authorize?state=s-1` } }
      await exchange(sso, await request('/start', { target: 'page_navigation' }), away)
      assert.equal(over.aborted, false)
    })
  })

  test('the page landing on the app after it wrote ends the step', async () => {
    const gate = open()
    const landing = { method: 'GET', target: 'page_navigation' } as const
    await step(gate, SECRET, async ({ over, press }) => {
      press()
      await exchange(gate, await request('/srp', { body: { proof: 'p-1' } }))
      await gate.onBeforeRequest(await request('/home', landing))
      assert.equal(over.aborted, true)
      assert.equal((await refusal(gate, await request('/orders'))).lostSignIn, null)
    })
  })

  test('a later step takes no notice of an answer to an earlier one, and waits for its own', async () => {
    const gate = open()
    const late = await request('/ingest')
    await step(gate, IDENTIFIER, async () => void (await gate.onBeforeRequest(late)))
    await step(gate, SECRET, async () => {
      reply(gate, late, { headers: { 'set-cookie': 'a=1' }, json: { token: 'late-1' } })
      const next = await request('/ingest', { headers: { cookie: 'a=1', 'x-any': 'late-1' } })
      assert.equal(await admits(gate, next), true)
    })
    // The next page may show before the answer to this one's write is in.
    const drained = open()
    const identify = await request('/identify', { body: { email: EMAIL } })
    let ended = false
    const first = drained
      .withSubmit(IDENTIFIER, 5_000, async () => void (await drained.onBeforeRequest(identify)))
      .then(() => (ended = true))
    await turn()
    assert.equal(ended, false)
    assert.equal(await admits(drained, await request('/ingest')), false, 'nothing new leaves')
    reply(drained, identify)
    await first
  })
})

describe('a write that commits nothing', () => {
  const cookie = 'XSRF-TOKEN=v2; laravel_session=s2'

  test('may rotate every cookie: the sign-in passes with them, another write does not', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      const rotates = { headers: { 'set-cookie': 'laravel_session=s2' } }
      await exchange(gate, await request('/telemetry', { headers: { cookie: 'a=1' } }), rotates)
      const carrying = await refusal(gate, await request('/orders', { headers: { cookie } }))
      assert.match(carrying.lostSignIn ?? '', /set a cookie/)
      const omits = await refusal(gate, await request('/omit', { headers: {} }))
      assert.match(omits.lostSignIn ?? '', /another write had already left/)
      assert.equal(await admits(gate, await login({ headers: { ...JSON_TYPE, cookie } })), true)
    })
    // A cookie the page's script or a read set says nothing.
    const other = open()
    await step(other, SECRET, async () => {
      const csrf = await request('/csrf', { method: 'GET' })
      assert.equal(await admits(other, csrf), true)
      assert.equal(other.inspects(csrf), 'nothing')
      await exchange(other, await request('/more', { headers: { cookie: '_ga_X=1' } }))
    })
  })

  // MF-1
  test('gives a value no later write may sign itself with, in any header or cookie', async () => {
    const token = 't0k3nabc'
    for (const [answer, headers] of [
      [{ json: { token } }, { 'x-custom-auth': token }],
      [{ json: { token } }, { 'X-Custom-Auth': `Token ${token}` }],
      [{ json: { token: `Bearer ${token}` } }, { 'x-custom-auth': token }],
      [{ json: `)]}',\n${JSON.stringify([{ token }])}` }, { 'x-custom-auth': token }],
      [{ json: token }, { 'x-custom-auth': token }],
      [{ headers: { 'x-issued': token } }, { 'x-custom-auth': token }],
      [{ json: { token } }, { cookie: `theme=dark; t=${token}` }],
    ] as const satisfies readonly (readonly [Reply, Record<string, string>])[]) {
      const gate = open()
      await step(gate, SECRET, async () => {
        const hashed = {
          body: { email: EMAIL, hash: 'c0ffee' },
          headers: { 'x-client-version': '1.2' },
        }
        await exchange(gate, await request('/api/login', hashed), answer)
        const order = await refusal(gate, await request('/api/orders', { headers }))
        assert.match(order.lostSignIn ?? '', /earlier answer had given/)
        assert.equal(order.evidence, true, 'the session is still captured')
        assert.equal(await admits(gate, await login({ headers: { 'x-flow': token } })), true)
      })
    }
  })

  test('leaves out what a read gave, what the browser sent first, and the anti-forgery headers', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      const csrf = await request('/api/auth/csrf', { method: 'GET' })
      await exchange(gate, csrf, { json: { csrfToken: 'c-1' } })
      const version = { 'x-client-version': '1.2' }
      const echo = { json: { version: '1.2', csrf: 'c-2' } }
      await exchange(
        gate,
        await request('/ingest', { headers: { ...version, 'x-app': 'c-1' } }),
        echo,
      )
    })
    await step(gate, SECRET, async () => {
      const version = { 'x-client-version': '1.2' }
      const next = {
        ...version,
        'x-app': 'c-1',
        'x-csrf-token': 'c-2',
        'content-type': 'text/plain',
      }
      assert.equal(await admits(gate, await request('/ingest', { headers: next })), true)
    })
  })

  test('that could not be read whole, or was sent from a stream, lets only the sign-in follow', async () => {
    for (const [ask, answer] of [
      [{}, { unreadable: true }],
      [{ stream: true }, {}],
    ] as const) {
      const gate = open()
      await step(gate, SECRET, async () => {
        await exchange(gate, await request('/upload', ask), answer)
        assert.match((await refusal(gate, await request('/orders'))).lostSignIn ?? '', /read whole/)
        assert.equal(await admits(gate, await login()), true)
      })
    }
  })

  // Q1n
  test('leaves once in a step, answered or not; a failed login does not count, the sign-in always may', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      await exchange(gate, await login(), { status: 401 })
      const first = await request('/api/session/init')
      assert.equal(await admits(gate, first), true)
      for (const answered of [false, true]) {
        if (answered) reply(gate, first)
        const { lostSignIn } = await refusal(gate, await request('/orders'))
        assert.match(lostSignIn ?? '', /another write had already left/)
      }
      await exchange(gate, await login())
    })
    const steps = open()
    for (const intent of [IDENTIFIER, SECRET])
      await step(steps, intent, async () => void (await exchange(steps, await request('/ingest'))))
  })

  // Q1, Q1f, Q2a, Q2b
  test('gives a value no later step’s write may carry in its body, its URL or an encoded header', async () => {
    const token = 't0k3nabc9876'
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const basic = (pair: string) => Buffer.from(pair).toString('base64')
    const arrive = async () => {
      const gate = open()
      await step(gate, SECRET, async () => {
        await exchange(gate, await request('/api/login', { body: { hash: 'c0ffee' } }), {
          json: { token },
        })
      })
      return gate
    }
    for (const [where, url, ask] of [
      ['body', '/orders', { body: { auth: [{ token }], item: 1 } }],
      ['body', '/orders', { body: { auth: `Bearer ${token}` } }],
      ['body', '/orders', { headers: form, body: `access_token=${token}&item=1` }],
      ['body', '/orders', { headers: {}, body: `access_token=${token}` }],
      ['body', '/orders', { headers: { 'content-type': 'text/plain' }, body: token }],
      ['body', `/orders?access_token=${token}`, {}],
      ['headers', '/orders', { headers: { 'x-custom-auth': `Token ${token}` } }],
      ['headers', '/orders', { headers: { 'x-custom-auth': `Token token="${token}"` } }],
      ['headers', '/orders', { headers: { 'x-custom-auth': basic(`u:${token}`) } }],
      ['headers', '/orders', { headers: { 'x-custom-auth': `Basic ${basic(`${token}:`)}` } }],
    ] as const satisfies readonly (readonly [string, string, Ask])[]) {
      const gate = await arrive()
      await step(gate, SECRET, async () => {
        const { lostSignIn, evidence } = await refusal(gate, await request(url, ask))
        assert.match(lostSignIn ?? '', new RegExp(`${where} carried a value an earlier answer`))
        assert.equal(evidence, true)
        assert.equal(await admits(gate, await request('/ingest', { body: { item: 1 } })), true)
      })
    }
  })

  // Q5, Q5b
  test('does not stand in the way of the sign-in, which may repeat what it gave', async () => {
    const nonce = 'n0nce1234567890ab'
    for (const [ask, press] of [
      [{ headers: { ...JSON_TYPE, 'x-login-nonce': nonce } }, false],
      [{ body: { password: PASSWORD, nonce } }, false],
      [{ target: 'page_navigation', body: { password: PASSWORD, nonce } }, true],
      [{ target: 'page_navigation', body: { hash: 'c0ffee', nonce } }, true],
    ] as const satisfies readonly (readonly [Ask, boolean])[]) {
      const gate = open()
      await step(gate, SECRET, async handle => {
        if (press) handle.press()
        await exchange(gate, await request('/api/session/init'), { json: { nonce } })
        await exchange(gate, await login(ask))
        assert.equal(handle.over.aborted, true)
      })
    }
  })

  test('is refused once a secret was accepted: a later step passes only what it types', async () => {
    const gate = open()
    await step(gate, SECRET, async () => void (await exchange(gate, await login())))
    await step(gate, MFA, async () => {
      assert.match((await refusal(gate, await request('/widgets'))).lostSignIn ?? '', /next one/)
      assert.equal(await admits(gate, await request('/verify', { body: { otp: '424242' } })), true)
    })
  })
})

describe('a header made for a credential', () => {
  test('signs a write on sight, before and beside the secret; what the app declared does not', async () => {
    const gate = open()
    await step(gate, SECRET, async () => {
      for (const name of [
        ...['Authorization', 'Proxy-Authorization', 'X-Api-Key', 'X-Auth-Token'],
        ...['X-Access-Token', 'X-Session-Token'],
      ]) {
        const headers = { ...JSON_TYPE, [name]: 'Bearer k-1' }
        for (const asked of [await request('/orders', { headers }), await login({ headers })]) {
          const { lostSignIn, evidence } = await refusal(gate, asked)
          assert.match(lostSignIn ?? '', /credential header/, name)
          assert.equal(evidence, false, 'nothing typed has left: its headers are not kept')
        }
      }
      const other = `Basic ${Buffer.from(`${EMAIL}:guess`).toString('base64')}`
      assert.equal(await admits(gate, await login({ headers: { authorization: other } })), false)
      const headers = {
        'X-Api-Key': 'public-1',
        'X-Client-Version': '1.2',
        'Apollo-Require-Preflight': 'true',
      }
      const declared = { 'x-api-key': 'public-1' }
      await exchange(gate, await request('/ingest', { headers, declared }))
      const changed = await request('/ingest', { headers: { 'x-api-key': 'other' }, declared })
      assert.equal(await admits(gate, changed), false)
    })
  })
})

describe('what an identity provider gives', () => {
  const idToken = 'id-1'
  const toIdp = () => request(`${IDP}/signIn`, { body: { email: EMAIL, password: PASSWORD } })
  const callback = (headers: Record<string, string> = {}): [Ask, Reply] => [
    { method: 'GET', target: 'page_navigation' },
    { headers },
  ]

  test('goes to the app once, in a body; in a header or a cookie it signs a write', async () => {
    const gate = open()
    await step(gate, SECRET, async ({ over }) => {
      await exchange(gate, await toIdp(), { json: { idToken, access_token: 'at-1' } })
      for (const [name, value] of [
        ...[['authorization', 'Bearer at-1'] as const, ['x-custom-auth', 'at-1'] as const],
        ...[['x-custom-auth', 'Token at-1'] as const, ['cookie', 'tok=at-1'] as const],
      ]) {
        const headers = { [name]: value }
        assert.equal((await refusal(gate, await request('/graphql', { headers }))).evidence, true)
      }
      await exchange(gate, await request('/ingest'), {})
      assert.equal(over.aborted, false, 'telemetry is not the hand-off')
      const handoff = { body: { idToken }, headers: { ...JSON_TYPE, 'x-client-version': '1.2' } }
      await exchange(gate, await request('/api/sessionLogin', handoff))
      assert.equal(over.aborted, true)
    })
  })

  test('is one hand-off when nobody saw what it was, and again after a new answer', async () => {
    const gate = open()
    await step(gate, HANDOFF, async ({ over }) => {
      await exchange(gate, await toIdp())
      await exchange(gate, await request('/exchange'), { status: 503 })
      await exchange(gate, await request('/exchange'))
      assert.equal(over.aborted, true)
    })
    const posted = open()
    await step(posted, HANDOFF, async ({ over }) => {
      await exchange(posted, await toIdp(), { headers: { 'x-any': '1' } })
      await exchange(posted, await request('/callback', { target: 'page_navigation' }))
      assert.equal(over.aborted, true, 'an OpenID Connect form_post')
    })
  })

  test('a page that only loads its script is nobody yet', async () => {
    const gate = open()
    await step(gate, SECRET, async ({ over }) => {
      await gate.onBeforeRequest(await request(`${IDP}/gsi/client`, { method: 'GET' }))
      await exchange(gate, await request('/ingest'))
      assert.equal(over.aborted, false)
    })
  })

  test('a way back that set a cookie signed in by itself; only what the provider gave may follow', async () => {
    const [ask, signedIn] = callback({ 'set-cookie': 'sid=1' })
    const arrive = async () => {
      const gate = open()
      const authorize = { method: 'GET', target: 'page_navigation' } as const
      const sent = { headers: { location: `${APP}/callback?code=c-1&state=s-1` }, status: 302 }
      await exchange(gate, await request(`${IDP}/authorize?state=s-1`, authorize), sent)
      return gate
    }
    for (const [body, leaves] of [
      [{ code: 'c-1' }, true],
      [{ page: 'home' }, false],
    ] as const) {
      const gate = await arrive()
      await step(gate, HANDOFF, async () => {
        await exchange(gate, await request('/callback?code=c-1&state=s-1', ask), signedIn)
        // The state was the app's own before the provider repeated it.
        const headers = { ...JSON_TYPE, cookie: 'sid=1; oauth_state=s-1' }
        assert.equal(await admits(gate, await request('/any', { body, headers })), leaves)
      })
    }
  })

  test('a token behind the # signs no write, whoever cleans the URL up', async () => {
    const gate = open()
    await step(gate, HANDOFF, async () => {
      const back = await request('/cb#access_token=at-9&token_type=bearer', {
        ...{ method: 'GET', target: 'page_navigation' },
      })
      await gate.onBeforeRequest(back)
      gate.observeFragment('#/route')
      for (const [name, value] of [
        ['x-custom-auth', 'at-9'],
        ['cookie', 'tok=at-9'],
      ] as const)
        assert.equal(
          await admits(gate, await request('/orders', { headers: { [name]: value } })),
          false,
        )
    })
  })

  test('an answer nobody could read lets only the secret follow', async () => {
    const gate = open()
    await step(gate, IDENTIFIER, async () => {
      const probe = await request(`${IDP}/probe`, { method: 'GET' })
      assert.equal(await admits(gate, probe), true)
      reply(gate, probe, { unreadable: true })
      assert.equal(await admits(gate, await request('/ingest')), false)
    })
  })
})

describe("the proof for the lab's own sign-in page", () => {
  const PROOF = 'pRoof_-0123456789abcdefghijklmnopqrstuvwxyz'
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
  const held = () => {
    const gate = open(true)
    gate.proof.hold({ proof: PROOF, origin: IDP })
    return gate
  }
  const answer = (at: string, ask: Ask = {}) =>
    request(at, { body: `account=ada&proof=${PROOF}`, headers: FORM, ...ask })

  test('leaves in one request to the origin of its page', async () => {
    const gate = held()
    await step(gate, HANDOFF, async () => {
      assert.equal(await admits(gate, await request(`${IDP}/logo`, { method: 'GET' })), true)
      const submit = await answer(`${IDP}/kovo/sign-in`, { target: 'page_navigation' })
      const back = { status: 302, headers: { location: `${APP}/callback?code=c-1` } }
      assert.deepEqual(await exchange(gate, submit, back), { kind: 'continue' })
      const again = await refusal(gate, await answer(`${IDP}/kovo/sign-in`))
      assert.match(again.reason, /which had got it already/)
      assert.equal(again.lostSignIn, null, 'the sign-in had left')
      const callback = await request('/callback?code=c-1&q=100%', { method: 'GET' })
      assert.equal(await admits(gate, callback), true)
    })
  })

  test('leaves for no other origin, wherever it stands in the request', async () => {
    const gate = held()
    const escaped = [...PROOF].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
    const elsewhere = ['https://pay.example.test', 'https://idp.example.test:8443', APP]
    await step(gate, HANDOFF, async () => {
      for (const at of elsewhere) {
        for (const asked of [
          await answer(`${at}/x`),
          await answer(`${at}/x`, { target: 'page_navigation' }),
          await answer(`${at}/x`, { body: { proof: PROOF }, headers: JSON_TYPE }),
          await request(`${at}/x?p=${PROOF}`, { method: 'GET' }),
          await request(`${at}/x?p=${escaped}`, { method: 'GET' }),
          await request(`${at}/${PROOF}?p=%zz`, { method: 'GET' }),
          await request(`${at}/x`, { method: 'GET', headers: { 'x-a': `is ${PROOF}` } }),
        ]) {
          const { reason, lostSignIn } = await refusal(gate, asked)
          assert.match(reason, /made for the sign-in page of https:\/\/idp\.example\.test alone$/)
          assert.equal(lostSignIn, reason, 'the page still has to answer')
        }
        const read = await request(`${at}/x?p=${PROOF.length}`, { method: 'GET' })
        assert.equal(await admits(gate, read), true, at)
      }
      assert.equal(await admits(gate, await answer(`${IDP}/kovo/sign-in`)), true, 'not used up')
    })
  })
})

describe('a redirect that would repeat a write', () => {
  for (const [method, status, vetoed] of [
    ...([307, 308] as const).map(code => ['POST', code, true] as const),
    ...([301, 302] as const).flatMap(code => [
      ['PUT', code, true] as const,
      ['PATCH', code, true] as const,
      ['DELETE', code, true] as const,
      ['POST', code, false] as const,
    ]),
    ...[['PUT', 303, false] as const, ['GET', 307, false] as const],
  ])
    test(`${status} to a ${method} is ${vetoed ? 'refused, and says where it led' : 'followed'}`, async () => {
      const gate = open()
      await step(gate, SECRET, async () => {
        const away = { status, headers: { location: '/api/mutate?token=t-1' } }
        const ruling = await exchange(gate, await request('/r', { method, headers: {} }), away)
        assert.equal(ruling.kind, vetoed ? 'veto' : 'continue')
        if (ruling.kind === 'veto') {
          assert.match(ruling.reason, new RegExp(`${status} .*${APP}/api/mutate$`))
          assert.equal(ruling.reason.includes('t-1'), false)
        }
      })
    })

  test("of the operator's own write is followed, as the write it repeats is admitted", async () => {
    const gate = open(true)
    gate.markSignedIn()
    gate.beginOperatorStep()
    for (const status of [307, 308]) {
      const moved = { status, headers: { location: '/checkout/confirm' } }
      assert.equal((await exchange(gate, await request('/checkout'), moved)).kind, 'continue')
      assert.equal(await admits(gate, await request('/checkout/confirm')), true)
    }
  })

  test('of the sign-in itself ends the step all the same', async () => {
    const gate = open()
    await step(gate, SECRET, async ({ over }) => {
      const moved = { status: 308, headers: { location: '/login/' } }
      assert.equal((await exchange(gate, await login(), moved)).kind, 'veto')
      assert.equal(over.aborted, true)
    })
  })
})
