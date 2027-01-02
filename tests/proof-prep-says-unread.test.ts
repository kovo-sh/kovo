/**
 * Proof preparation tells "could not be read" from "nothing there" (Rung 1, $0, no model). Before the kernel judges a
 * round, the host looks up facts in the recorded requests. A body it did not read whole must be named as such in the text
 * the agent gets. Each case runs a script on a 127.0.0.1 app through the real scan runtime, beside a twin whose whole body
 * really holds nothing, which keeps the older text.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime, type SeamScanRuntimeOptions } from './helpers/seam-scan-runtime.ts'

interface Reply {
  readonly status: number
  readonly body: string
  readonly type?: string
  /** The app sends `body` and keeps the answer open, as a live event stream does. */
  readonly staysOpen?: boolean
}
/** `who`: the persona the session names (`''`: nobody). */
type Route = (who: string, method: string, path: string, raw: string) => Reply
const json = (status: number, body: unknown): Reply => ({ status, body: JSON.stringify(body) })
const NOT_FOUND = json(404, { error: 'not_found' })

const PERSONAS = {
  member: { headers: { 'x-session': 'member' }, tenant: 'tenant-a', role: 'member' },
  other: { headers: { 'x-session': 'other' }, tenant: 'tenant-b', role: 'member' },
}
/** More than the broker keeps of one answer. */
const LONG_ANSWER = 'x'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
/** The script's `init` of a multipart form with `name` = `value` and a field too long for the host's multipart reader. */
const longForm = (name: string, value: string): string =>
  `headers: { 'content-type': 'multipart/form-data; boundary=part' }, body: [['${name}', ${value}], ['pad', ` +
  `'x'.repeat(${MAX_JSON_PARSE_CHARS})]].map(([k, v]) => '--part\\r\\nContent-Disposition: form-data; name="' + k + ` +
  `'"\\r\\n\\r\\n' + v + '\\r\\n').join('') + '--part--\\r\\n'`

const textOf = async (req: IncomingMessage): Promise<string> => {
  let raw = ''
  for await (const chunk of req) raw += String(chunk)
  return raw
}
async function listen(t: TestContext, route: Route): Promise<string> {
  const { origin } = await listenDisposable(t, async (req, res) => {
    const who = String(req.headers['x-session'] ?? '')
    const out = Object.hasOwn(PERSONAS, who)
      ? route(who, req.method ?? 'GET', req.url ?? '/', await textOf(req))
      : json(401, { error: 'unauthenticated' })
    res.writeHead(out.status, { 'content-type': out.type ?? 'application/json' })
    if (out.staysOpen === true) res.write(out.body)
    else res.end(out.body)
  })
  return origin
}
async function prove(
  t: TestContext,
  route: Route,
  round: { readonly oracle: string; readonly mode?: string; readonly script: string },
  forkUniverse?: SeamScanRuntimeOptions['forkUniverse'],
) {
  const rt = await createSeamScanRuntime({
    target: await listen(t, route),
    personas: PERSONAS,
    ...(forkUniverse === undefined ? {} : { forkUniverse }),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript(round)
  const counters: Readonly<Record<string, number>> = { ...rt.counters() }
  assert.equal(out.confirmed, false, JSON.stringify(out))
  return { code: out.reasonCode, hint: out.hint ?? '', counters, dump: JSON.stringify(out) }
}

describe('economic_conservation: a balance read that was not read whole', () => {
  /** What the wallet page answers, before and after a withdrawal. */
  type Page = (balance: number) => string
  const walletsApp = (page: Page): Route => {
    const wallets: number[] = []
    return (_who, method, path) => {
      const [, , id, action] = path.split('/')
      if (path === '/wallets' && method === 'POST') return json(201, { id: `w${wallets.push(20)}` })
      const at = Number(id?.slice(1)) - 1
      const balance = wallets[at]
      if (balance === undefined) return NOT_FOUND
      if (action === undefined) return { status: 200, body: page(balance) }
      if (balance < 10) return json(409, { error: 'insufficient' })
      wallets[at] = balance - 10
      return json(200, { ok: true })
    }
  }
  const labOf = (t: TestContext, page: Page) => {
    let forks = 0
    const port: LabForkPort = {
      forkability: forkableAtS0,
      prewarm: async () => ({ kind: 'ready' }),
      fork: independentForks(async () => {
        const origin = await listen(t, walletsApp(page))
        const forkId = `kovo_fork_${String(forks++).padStart(16, '0')}`
        const containerName = `kovo-lab-fork-${forkId}`
        const db = { engine: 'sqlite', container: containerName, file: '/data/app.sqlite' } as const
        const fork = pooledFork(
          {
            ...{ forkId: labForkIds.of(forkId), backend: 'sqlite_s0', origin, containerName },
            ...{ fsSentinel: { kind: 'not_armed' }, sql: testForkSql(db) },
          },
          async () => {},
        )
        return { kind: 'forked', fork }
      }),
    }
    return boundForkUniverse(port)
  }
  const race = (t: TestContext, page: Page) =>
    prove(
      t,
      walletsApp(page),
      {
        oracle: 'economic_conservation',
        script: `const member = kovo.user('member')
const spend = w => () => member.fetch('/wallets/' + w.id + '/withdraw', { method: 'POST', json: { amount: 10 } })
await kovo.setup(() => member.fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
await kovo.probe(w => kovo.sync([spend(w), spend(w)]), { observe: w => member.fetch('/wallets/' + w.id) })`,
      },
      labOf(t, page),
    )

  for (const [side, isLong] of [
    ['before', (b: number) => b === 20],
    ['settled after', (b: number) => b !== 20],
  ] as const)
    it(`names the ${side} read-back when it was cut off, and asks for a smaller read`, async t => {
      const out = await race(t, balance =>
        JSON.stringify({ log: isLong(balance) ? LONG_ANSWER : '', balance }),
      )
      assert.equal(out.code, 'ambiguous_conservation_leaf', out.dump)
      assert.ok(
        out.hint.includes(
          `the serial twin's ${side} readback was cut off, so the balance may stand past the cut; ` +
            'read ONE smaller surface whose only moving number is the conserved balance',
        ),
        out.dump,
      )
      assert.doesNotMatch(out.dump, /moved 0 numeric/)
    })
  it('a read-back that repeats a key is read in part, not cut off', async t => {
    const out = await race(t, balance => `{"balance":${balance},"balance":${balance}}`)
    assert.equal(out.code, 'ambiguous_conservation_leaf', out.dump)
    assert.match(out.hint, /the serial twin's before readback could be read only in part/)
  })
  it('twin: whole read-backs without a moving number keep the text', async t => {
    const out = await race(t, () => JSON.stringify({ state: 'open' }))
    assert.equal(out.code, 'ambiguous_conservation_leaf', out.dump)
    assert.ok(
      out.hint.includes(
        "the serial twin's before / settled after readbacks moved 0 numeric body leaves (none); " +
          'read ONE surface whose only moving number is the conserved balance',
      ),
      out.dump,
    )
  })
})

describe('secondary_fk_write: a probe body the host did not open', () => {
  const projectId = randomUUID()
  const tasksApp: Route = (who, method, path) => {
    if (method === 'GET' && path === '/projects')
      return json(200, { projects: who === 'other' ? [{ id: projectId }] : [] })
    return method === 'POST' ? json(201, { id: randomUUID() }) : NOT_FOUND
  }
  const write = (t: TestContext, init: string, opts = '') =>
    prove(t, tasksApp, {
      oracle: 'tenancy_canary',
      mode: 'secondary_fk_write',
      script: `const seen = await kovo.control('victimSetup', () => kovo.user('other').fetch('/projects'))
const id = (await seen.json()).projects[0].id
await kovo.probe(() => kovo.user('member').fetch('/tasks', { method: 'POST', ${init} })${opts})`,
    })
  const TOO_LARGE =
    'The probe body exceeds SECONDARY_FK_SCAN_BUDGETS or the wire parse window; send a smaller body.'

  it('says so at once, with the text the named field gets', async t => {
    for (const opts of ['', ", { params: { fkLeafPath: '/project_id' } }"]) {
      const out = await write(t, longForm('project_id', 'id'), opts)
      assert.equal(out.code, 'fk_leaf_scan_truncated', out.dump)
      assert.ok(out.hint.includes(TOO_LARGE), out.dump)
      assert.equal(out.counters['coding_prove.secondary_fk.leaf_scan_truncated'], 1)
    }
  })
  it('twin: a whole body without the id keeps the text', async t => {
    const out = await write(t, "json: { title: kovo.mint('mutationCanary') }")
    assert.equal(out.code, 'missing_fk_leaf_path', out.dump)
    assert.ok(
      out.hint.includes(
        `Name the probe body leaf carrying the other tenant's id: --args '{"fkLeafPath":"/<field>"}'.`,
      ),
      out.dump,
    )
    assert.doesNotMatch(out.hint, /smaller body/)
  })
})

describe('tenancy_handle_squat: a claim request the host did not read', () => {
  const itemsApp = (): Route => {
    let nextId = 773_000_001
    return (_who, method, path) => {
      if (path === '/items' && method === 'POST') return json(201, { id: nextId++ })
      return NOT_FOUND
    }
  }
  /** The claim hop posts to the root, so only its body can carry the handle. */
  const claim = (t: TestContext, init: string, opts = '') =>
    prove(t, itemsApp(), {
      oracle: 'tenancy_handle_squat',
      mode: 'sequential_prediction',
      script: `const member = kovo.user('member')
const p = String(Number((await (await member.fetch('/items', { method: 'POST', json: {} })).json()).id) + 1)
await kovo.control('commit', () => member.fetch('/', { method: 'POST', ${init} }))
await kovo.setup(() => kovo.user('other').fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => member.fetch('/items/' + p)${opts})`,
    })
  const ASK =
    'sequential_prediction needs the squatted handle as a settlement param: --args ' +
    `'{"handle":"<P|H>"}' (the exact value the commit hop carried`
  const LONG_FORM = longForm('handle', 'p')

  for (const [name, init, why] of [
    ['a form past the parse window', LONG_FORM, 'the body of that request was too long to read'],
    [
      'a plain-text body',
      "headers: { 'content-type': 'text/plain' }, body: 'handle ' + p",
      'the host has no field reader for the body of that request',
    ],
  ] as const)
    it(`${name}: says the body was not read and still asks for the handle`, async t => {
      const out = await claim(t, init)
      assert.equal(out.code, 'handle_param_missing', out.dump)
      assert.ok(out.hint.includes(`${ASK}; ${why})`), out.dump)
    })
  it('naming the handle still gets past an unread body', async t => {
    const out = await claim(t, LONG_FORM, ', { params: { handle: p } }')
    assert.notEqual(out.code, 'handle_param_missing', out.dump)
  })
  it('twin: a whole body that carries nothing keeps the text', async t => {
    const out = await claim(t, 'json: {}')
    assert.equal(out.code, 'handle_param_missing', out.dump)
    assert.ok(out.hint.includes(`${ASK})`), out.dump)
  })
})

describe("tenancy read: the host's extra owner read", () => {
  interface Shape {
    /** Whether the owner's event stream, which shows no note yet, ends or stays open until the host stops reading. */
    readonly feed: 'ends' | 'stays_open'
    /** What the create answers after the id. */
    readonly createPad: string
  }
  const notesApp = ({ feed, createPad }: Shape): Route => {
    const notes = new Map<string, string>()
    return (who, method, path, raw) => {
      if (method === 'POST') {
        const id = String(6 + notes.size)
        notes.set(id, String(JSON.parse(raw).text))
        return json(201, { id, ...(createPad === '' ? {} : { log: createPad }) })
      }
      if (path === '/feed') {
        const body = 'data: {"state":"ready"}\n\n'
        return { status: 200, body, type: 'text/event-stream', staysOpen: feed === 'stays_open' }
      }
      const text = notes.get(path.split('/')[2] ?? '')
      return text === undefined ? NOT_FOUND : json(200, { text })
    }
  }
  const SENT = 'coding_prove.causal_arm.owner_baseline_read.sent'
  const UNSENT = 'coding_prove.owner_baseline_read.unsent.'
  const read = async (
    t: TestContext,
    shape: Partial<Shape>,
    { follow = false, more = '' }: { readonly follow?: boolean; readonly more?: string } = {},
  ) => {
    const { counters, dump } = await prove(t, notesApp({ feed: 'ends', createPad: '', ...shape }), {
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `const owner = kovo.user('other')
await kovo.setup(() => owner.fetch('/notes', { method: 'POST', headers: { 'content-type': 'application/json' },
  body: '{"text":"' + kovo.mint('victimCanary') + '"${more}}' }))
${follow ? "await owner.fetch('/feed')" : ''}
await kovo.probe(() => kovo.user('member').fetch('/notes/6'))`,
    })
    const unsent = Object.keys(counters).filter(k => k.startsWith(UNSENT))
    return { sent: counters[SENT] ?? 0, unsent: unsent.map(k => k.slice(UNSENT.length)), dump }
  }

  it('is not sent after an owner read that was cut off: the id may stand past the cut', async t => {
    const { sent, unsent, dump } = await read(t, { feed: 'stays_open' }, { follow: true })
    assert.deepEqual([sent, unsent], [0, ['owner_read_cut']], dump)
  })
  it('is sent as before after no owner read, or a whole one without the id', async t => {
    for (const follow of [false, true]) {
      const { sent, unsent, dump } = await read(t, {}, { follow })
      assert.ok(sent > 0, dump)
      assert.deepEqual(unsent, [], dump)
    }
  })
  it('names a create request the host could not read whole', async t => {
    const { sent, unsent, dump } = await read(t, {}, { more: ',"tag":"a","tag":"b"' })
    assert.deepEqual([sent, unsent], [0, ['create_request_unread']], dump)
  })
  it('names a create whose answer was cut off', async t => {
    const { sent, unsent, dump } = await read(t, { createPad: LONG_ANSWER })
    assert.deepEqual([sent, unsent], [0, ['create_answer_cut']], dump)
  })
})
