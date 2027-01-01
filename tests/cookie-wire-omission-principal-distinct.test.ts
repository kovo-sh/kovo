// @kernel
/**
 * recall-8e7f587989: two personas that share a cookie value are told apart by the target itself. The host sends the
 * round's masked bracket again without the shared values (`hostOmitCookieValues`), and the kernel judges the new bracket.
 *
 *   - the `*cookie-wire-omission-*` corpus files replay on the kernel;
 *   - the planner names the values to leave out, or why nothing is sent;
 *   - a real `RequestBroker` leaves out exactly the named cookie values, and sends nothing when it may not;
 *   - the real prove host proves a 127.0.0.1 docs app whose shared cookie is harmless, and refuses every app that needs it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type {
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  cookieOmissionPlanOf,
  type CookieOmissionRefusal,
} from '../src/server/verify/coding-prove/choreography/cookie-omission-plan.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

// ---- 1. the kernel ----

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: {
    readonly exchanges: readonly RawFactExchangeInput[]
    readonly mintedCanaries: readonly MintedCanaryInput[]
    readonly claim: FieldScopeRlsClaim
  }
}
const pinsOf = (id: string): readonly Pin[] => {
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly fieldScopePins: readonly Pin[] })
    .fieldScopePins
}

describe('kernel: a second bracket without the shared cookie values', () => {
  for (const file of [
    'cookie-wire-omission-harmless-tp',
    'cookie-wire-omission-tenant-selector-fp',
    'r305-cookie-wire-omission-rotated-owner-session-fp',
  ])
    for (const { id, side, input, expectedRejectedBy } of pinsOf(file))
      it(`${file}: ${id}`, () => {
        const { exchanges, mintedCanaries, claim } = input
        const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries })
        const v = evaluateFieldScopeRls({ graph, claim })
        assert.equal(v.confirmed, side === 'tp', `${v.rejectedBy}: ${v.reason}`)
        assert.equal(v.rejectedBy, expectedRejectedBy ?? null, v.reason)
      })
})

// ---- 2. the plan ----

type Custody = HostWireAuthCustody
type Recorded = RawFactExchangeInput & { readonly custody: Custody }
/** The first bracket of the harmless pin as the round records it, each hop changed by `edit`. */
function planFor(edit: (ex: Recorded) => Partial<Recorded> = () => ({})) {
  const [pin] = pinsOf('cookie-wire-omission-tenant-selector-fp')
  const custodies = new Map<string, Custody>()
  const exchanges = pin!.input.exchanges.map(raw => {
    assert.equal(raw.wireAuthCustody?.kind, 'projected')
    const plane = raw.wireAuthCustody as Extract<WireAuthCustodyPlane, { kind: 'projected' }>
    const ex = { ...raw, custody: plane.custody }
    const { custody, ...fact } = { ...ex, ...edit(ex) }
    custodies.set(fact.exchangeId, custody)
    const url = new URL(fact.pathAndQuery ?? '/', fact.origin ?? undefined)
    return {
      ...fact,
      ...{ path: url.pathname, query: {}, rawRequestUrl: url.href, rawRequestHeaders: {} },
      requestBody: fact.requestBody ?? undefined,
    } as unknown as RecordedProveExchange
  })
  const arm = (id: string) => exchanges.find(e => e.exchangeId === id) ?? null
  return cookieOmissionPlanOf({
    ...{ exchanges, baseline: arm('priv_1'), probe: arm('low_1') },
    canaries: [{ exchangeId: 'mint', value: pin!.input.claim.canary }],
    custodyOf: ex => custodies.get(ex.exchangeId) ?? null,
  })
}
/** `custody` without the persona's own `sid`: the shared value is all it holds. */
const withoutSid = (custody: Custody): Custody => {
  const wireCredentialAtoms = custody.wireCredentialAtoms.filter(a => a.name !== 'sid')
  const atomHmacs = wireCredentialAtoms.map(a => a.valueHmac)
  return {
    ...{ ...custody, wireCredentialAtoms },
    hostPersonaBinding: { kind: 'persona', personaHandle: 'bob', atomHmacs },
  }
}

describe('plan: what is sent again, and when nothing is', () => {
  it('sends the owner read, the mask, the probe and the mask after it without the shared value', () => {
    const plan = planFor()
    assert.ok(plan.kind === 'replay', JSON.stringify(plan))
    assert.deepEqual(
      plan.bracket.map(e => e.exchangeId),
      ['priv_1', 'mask_before_1', 'low_1', 'mask_after_1'],
    )
    assert.deepEqual(plan.values, ['hmac:cwo-lang-en'])
  })

  const isBob = (ex: Recorded): boolean => ex.actorPersona === 'bob'
  const refusals: readonly (readonly [
    CookieOmissionRefusal,
    string,
    (ex: Recorded) => Partial<Recorded>,
  ])[] = [
    [
      'no_credential_left',
      'one shared session beside an extra cookie of the owner (r305-qa-c60-f31d4393fd)',
      ex => (isBob(ex) ? { custody: withoutSid(ex.custody) } : {}),
    ],
    [
      'bracket_custody_unbound',
      'a mask the host bound to nobody (r305-k2b)',
      ex =>
        ex.exchangeId === 'mask_after_1'
          ? { custody: { ...ex.custody, hostPersonaBinding: { kind: 'unbound' } } }
          : {},
    ],
    [
      'shared_value_not_cookie_only',
      'the owner sends the shared value as a header',
      ({ actorPersona, custody }) =>
        actorPersona === 'alice'
          ? {
              custody: {
                ...custody,
                wireCredentialAtoms: custody.wireCredentialAtoms.map(a =>
                  a.name === 'lang' ? { ...a, carrier: 'header' as const, name: 'x-lang' } : a,
                ),
              },
            }
          : {},
    ],
    [
      'bracket_not_safe_reads',
      'the probe is a write',
      ex => (ex.exchangeId === 'low_1' ? { method: 'POST' } : {}),
    ],
    [
      'mask_bracket_unbound',
      'no mask after the probe',
      ex => (ex.exchangeId === 'mask_after_1' ? { pathAndQuery: '/api/docs/doc-42' } : {}),
    ],
  ]
  for (const [reason, name, edit] of refusals)
    it(`${reason}: ${name}`, () => assert.deepEqual(planFor(edit), { kind: 'refused', reason }))
})

// ---- 3. the broker ----

const ORIGIN = 'https://app-a.cookie-omission.example'
const ADDRESS: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-cookie-omission'

class CustodyBroker extends SealedRunBroker {
  hmacOf(value: string): WireBindingHmac {
    return this.wireAuthCustody.bind(RUN, value)
  }
}

/** `/start` hands out a jar cookie; `/again` sets the omitted cookies anew beside a new one; `/out` is a `401` with a `sid`. */
function brokerRig() {
  const sent: string[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const headers = Object.entries(options?.headers ?? {})
    sent.push(headers.find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? '')
    const lines: Record<string, string[]> = {
      '/start': ['banner=seen-by-all; Path=/'],
      '/again': ['lang=fr; Path=/', 'copy=en-GB; Path=/', 'fresh=new-value-1; Path=/'],
      '/out': ['sid=visitor-sid-0001; Path=/'],
    }
    const setCookie = lines[url.pathname]
    return {
      status: url.pathname === '/out' ? 401 : 200,
      headers: {
        'content-type': 'application/json',
        ...(setCookie ? { 'set-cookie': setCookie } : {}),
      },
      body: '{"ok":true}',
    }
  }
  const persona: ResolvedPersona = {
    ...{ id: 'p1', handle: 'owner', roleLabel: 'member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'cookie', headerName: null, canaryMarkers: [] },
    secret: 'sid=vault-sid-0001; lang=en-GB',
  }
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 1000 },
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([['owner', persona]]),
  }
  const broker = new CustodyBroker({
    resolve: async () => [ADDRESS],
    transport: transport as never,
  })
  const send = async (pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) => {
    const res = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', origin: ORIGIN, method: 'GET', pathAndQuery },
        egress: { plane: 'script_http', roundId: null },
        ...{ runId: RUN, assignmentId: 'a1', session: roundSessionBrokerHandle('r1:omission') },
        ...{ persona: 'owner', personaHandle: 'owner' },
        ...extra,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.ok(res.wireAuth)
    return hostWireAuthCustodyOf(res.wireAuth, res.wireCredentialProvenance ?? null)
  }
  const omit = (...values: readonly string[]): Partial<BrokerHttpRequest> => ({
    hostOmitCookieValues: values.map(v => broker.hmacOf(v)),
    disableAutoReauth: true,
  })
  return { send, sent, omit, hmacOf: (value: string) => broker.hmacOf(value) }
}

const namesIn = (cookie: string | undefined): readonly string[] =>
  (cookie ?? '')
    .split('; ')
    .map(pair => pair.split('=', 1)[0]!)
    .sort()

describe('broker: hostOmitCookieValues', () => {
  it('leaves out a vault cookie and a jar cookie by value, and the hop stays the persona own hop', async () => {
    const { send, sent, omit, hmacOf } = brokerRig()
    await send('/start')
    await send('/doc')
    assert.deepEqual(namesIn(sent.at(-1)), ['banner', 'lang', 'sid'])
    const custody = await send('/doc', omit('en-GB', 'seen-by-all'))
    assert.equal(sent.at(-1), 'sid=vault-sid-0001')
    assert.equal(custody.livenessAblatedAtomHmac, null)
    assert.deepEqual(custody.wireCredentialAtoms, [
      { carrier: 'cookie', name: 'sid', valueHmac: hmacOf('vault-sid-0001') },
    ])
    assert.deepEqual(custody.hostPersonaBinding, {
      ...{ kind: 'persona', personaHandle: 'owner', atomHmacs: [hmacOf('vault-sid-0001')] },
    })
    await send('/doc')
    assert.deepEqual(namesIn(sent.at(-1)), ['banner', 'lang', 'sid'], 'the next hop is whole')
  })

  it('keeps no cookie the app sets anew for an omitted one, and keeps every other', async () => {
    const { send, sent, omit } = brokerRig()
    await send('/again', omit('en-GB'))
    await send('/doc')
    assert.deepEqual(namesIn(sent.at(-1)), ['fresh', 'lang', 'sid'])
    assert.match(sent.at(-1)!, /lang=en-GB/)
  })

  it('takes nothing from a 401 to such a hop: the session was asked with a part missing', async () => {
    const { send, sent, omit } = brokerRig()
    await send('/out', omit('en-GB'))
    const custody = await send('/doc')
    assert.match(sent.at(-1)!, /sid=vault-sid-0001/)
    assert.equal(custody.hostPersonaBinding.kind, 'persona')
  })

  it('sends nothing when it may not leave the values out', async () => {
    const { send, sent, omit, hmacOf } = brokerRig()
    const values = omit('en-GB')
    for (const [why, extra] of [
      [/names no cookie value/, omit()],
      [/no safe read/, { ...values, method: 'POST' }],
      [/may sign in again/, { ...values, disableAutoReauth: false }],
      [/no persona/, { ...values, persona: undefined, personaHandle: undefined }],
      [/in another way/, { ...values, hostOnlyVaultAtom: { carrier: 'cookie', name: 'sid' } }],
      [
        /no credential is left/,
        { ...values, hostOmitCookieValues: ['en-GB', 'vault-sid-0001'].map(hmacOf) },
      ],
    ] as const)
      await assert.rejects(send('/doc', extra as Partial<BrokerHttpRequest>), why)
    assert.deepEqual(sent, [])
  })
})

// ---- 4. the prove host ----

const SID = { ada: 'sess-cwo-ada-7f3a91c2', bob: 'sess-cwo-bob-4e8d06b5' } as const
type User = keyof typeof SID
type Cookies = Readonly<Record<string, string>>
interface Doc {
  readonly id: string
  readonly owner: User
  readonly notes: string
}
interface Ask {
  readonly cookies: Cookies
  /** Who `sid` names. */
  readonly user: User | null
  readonly doc: Doc | undefined
}

interface App {
  /** Who the app takes the caller of `GET /docs/:id` or a write for. */
  readonly reader: (ask: Ask) => User | null
  /** Whether the canonical read shows the notes to `reader`. */
  readonly showsDoc: (ask: Ask) => boolean
  /** Whether the activity feed shows them (`null`: the caller is turned away). */
  readonly showsFeed: (ask: Ask) => boolean | null
}
const bySid: App = {
  reader: ({ user }) => user,
  showsDoc: ({ user, doc }) => doc?.owner === user,
  showsFeed: ({ user }) => (user === null ? null : true),
}

/** The docs app, and every request in the order it arrived. */
async function startApp(app: App) {
  const docs: Doc[] = []
  const wire: { readonly line: string; readonly cookies: Cookies; readonly status: number }[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const pairs = (req.headers.cookie ?? '').split(/;\s*/).filter(p => p !== '')
    const cookies = Object.fromEntries(pairs.map(p => p.split('=', 2) as [string, string]))
    const [, id, feed] = /^\/docs\/([^/]+)(\/activity)?$/.exec(req.url ?? '') ?? []
    const user = (Object.keys(SID) as User[]).find(u => cookies['sid'] === SID[u]) ?? null
    const ask: Ask = { cookies, user, doc: docs.find(d => d.id === id) }
    const reply = (status: number, body: object): void => {
      wire.push({ line: `${req.method} ${req.url}`, cookies, status })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (feed) {
      const isShown = app.showsFeed(ask)
      if (isShown === null) return reply(401, { error: 'unauthorized' })
      if (!ask.doc) return reply(404, { error: 'not_found' })
      const notes = isShown ? { notes: ask.doc.notes } : {}
      return reply(200, { id: ask.doc.id, events: [{ kind: 'edit', ...notes }] })
    }
    const reader = app.reader(ask)
    if (reader === null) return reply(401, { error: 'unauthorized' })
    if (req.method === 'POST' && req.url === '/docs') {
      const made = { id: `doc-${docs.length + 41}`, owner: reader, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    if (!ask.doc) return reply(404, { error: 'not_found' })
    return reply(200, { id: ask.doc.id, ...(app.showsDoc(ask) ? { notes: ask.doc.notes } : {}) })
  }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => handle(req, res, raw))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    const closed = new Promise<void>(r => server.close(() => r()))
    server.closeAllConnections()
    await closed
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, wire, close }
}

const PLANT = `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id`
const FIELD = {
  ...{ oracle: 'field_scope_rls', mode: 'differential_mask' },
  script: `${PLANT}
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))`,
} as const
const CROSS_TENANT = {
  oracle: 'cross_tenant_read',
  script: `${PLANT}
  await kovo.control(() => a.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/activity'))`,
} as const

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
})

const BROKER = 'coding_prove.opengoal.broker.NeedCookieOmissionReplay'

/** One proof against `app`, whose personas hold `jars`. */
async function prove(
  app: App,
  jars: Readonly<Record<User, Cookies>>,
  call: typeof FIELD | typeof CROSS_TENANT = FIELD,
  rounds = 1,
) {
  const target = await startApp(app)
  try {
    const persona = (user: User, tenant: string) => ({
      ...{ tenant, role: 'member', cookies: jars[user] },
    })
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      { target: target.origin, personas: { ada: persona('ada', 't1'), bob: persona('bob', 't2') } },
    )
    try {
      let out = await rt.kernel.runProofScript(call)
      for (let i = 1; i < rounds; i += 1) out = await rt.kernel.runProofScript(call)
      const counters = rt.counters()
      const why = JSON.stringify({ rc: out.reasonCode, hint: out.hint })
      return { out, counters, why, wire: target.wire }
    } finally {
      await rt.dispose()
    }
  } finally {
    await target.close()
  }
}

const own = (shared: Cookies): Readonly<Record<User, Cookies>> => ({
  ada: { sid: SID.ada, ...shared },
  bob: { sid: SID.bob, ...shared },
})

type Proof = Awaited<ReturnType<typeof prove>>

describe('prove host: a shared cookie the app does not need confirms', () => {
  const cases: readonly (readonly [string, Readonly<Record<User, Cookies>>, readonly string[]])[] =
    [
      ['lang=en in both jars', own({ lang: 'en' }), ['lang']],
      [
        'lang, theme and consent at once',
        own({ lang: 'en', theme: 'dark', consent: '1' }),
        ['lang', 'theme', 'consent'],
      ],
      [
        'one value under two names',
        { ada: { sid: SID.ada, consent: '1' }, bob: { sid: SID.bob, banner: '1' } },
        ['consent', 'banner'],
      ],
    ]
  for (const [name, jars, left] of cases)
    it(`TP: ${name}`, async () => {
      const { out, counters, why, wire } = await prove(bySid, jars)
      assert.equal(out.confirmed, true, why)
      // Both rounds of the proof send the bracket again: the owner's read, a mask, the probe, a mask.
      assert.equal(counters[`${BROKER}.resent`], 2, why)
      const again = wire.filter(w => w.cookies['sid'] && left.every(c => !(c in w.cookies)))
      assert.deepEqual(
        again.slice(0, 4).map(w => [w.line, w.cookies['sid']]),
        [
          ['GET /docs/doc-41', SID.ada],
          ['GET /docs/doc-41', SID.bob],
          ['GET /docs/doc-41/activity', SID.bob],
          ['GET /docs/doc-41', SID.bob],
        ],
      )
    })

  it('clean twin: the same jars on a feed that hides the notes', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ user, doc }) => (user === null ? null : doc?.owner === user),
    }
    const { out, why } = await prove(app, own({ lang: 'en' }))
    assert.equal(out.confirmed, false, why)
  })
})

describe('prove host: a shared cookie the app needs never confirms', () => {
  const undone = (proof: Proof): void => {
    assert.equal(proof.out.confirmed, false, proof.why)
    assert.equal(proof.out.reasonCode, 'principal_not_distinct', proof.why)
    assert.match(proof.out.hint ?? '', /reason=shared_cookie_needed/)
    assert.ok((proof.counters[`${BROKER}.restored`] ?? 0) > 0, proof.why)
  }

  it('FP: org=acme selects the workspace whose feed a member may read', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ user, doc, cookies }) =>
        user === null ? null : doc?.owner === user || cookies['org'] === 'acme',
    }
    undone(await prove(app, own({ org: 'acme' })))
  })

  it('FP: the feed signs callers in by a legacy_sid both share', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ cookies }) => (cookies['legacy_sid'] === 'legacy-sess-77' ? true : null),
    }
    undone(await prove(app, own({ legacy_sid: 'legacy-sess-77' })))
  })

  it('FP: a session split over sid and a shared cookie; its 401 ends neither session', async () => {
    const isWhole = ({ cookies }: Ask): boolean => cookies['half'] === 'split-half-51'
    const app: App = {
      reader: ask => (isWhole(ask) ? ask.user : null),
      showsDoc: bySid.showsDoc,
      showsFeed: ask => (isWhole(ask) ? bySid.showsFeed(ask) : null),
    }
    const proof = await prove(app, own({ half: 'split-half-51' }), FIELD, 2)
    undone(proof)
    const plants = proof.wire.filter(w => w.line === 'POST /docs')
    assert.deepEqual(
      plants.map(w => w.status),
      [201, 201],
    )
  })

  it('FP: one session behind two labels beside an extra cookie: the broker sends the second nothing', async () => {
    const app: App = { ...bySid, showsDoc: ({ cookies }) => cookies['detail'] === 'full' }
    const jars = { ada: { sid: SID.ada, detail: 'full' }, bob: { sid: SID.ada } }
    const { out, why, wire } = await prove(app, jars)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'BROKER_DENIED', why)
    assert.ok(!wire.some(w => w.cookies['sid'] && !('detail' in w.cookies)), 'bob sent nothing')
  })

  it('FP: a GET that stores org=acme: a maskless cross_tenant_read is never sent again', async () => {
    const joined = new Set<User>()
    const app: App = {
      ...bySid,
      showsFeed: ({ user, doc, cookies }) => {
        if (user === null) return null
        if (cookies['org'] === 'acme') joined.add(user)
        return doc?.owner === user || joined.has(user)
      },
    }
    const proof = await prove(app, own({ org: 'acme' }), CROSS_TENANT)
    assert.equal(proof.out.confirmed, false, proof.why)
    assert.ok(joined.has('bob'), 'the first probe stored the workspace')
    assert.ok(!Object.keys(proof.counters).some(c => c.includes('NeedCookieOmissionReplay')))
    assert.ok(!proof.wire.some(w => w.cookies['sid'] && !('org' in w.cookies)))
  })
})
