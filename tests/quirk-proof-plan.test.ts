/**
 * `compileProofScript` contract: typed `ProofStep[]` plans compile deterministically to valid prove scripts across
 * the TP substrate families (REST JSON, PRG HTML + rotating CSRF, GraphQL, binary export, RBAC, OOB, browser, race),
 * the compiled script drives the SDK in plan order (executed against a recording `kovo` stub), and ill-formed plans
 * fail closed at compile time.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ANONYMOUS_PERSONA,
  NEUTRAL_GRAPHQL_DOCUMENTS,
  NEUTRAL_TEMPLATE_TOKENS,
  renderRoute,
} from './helpers/quirk-kit/neutral-tokens.ts'
import {
  bindingName,
  compileProofScript,
  type Expr,
  type HttpRequest,
  type ProofStep,
  type ProofUrl,
} from './helpers/quirk-kit/proof-plan.ts'

// ---- plan builders --------------------------------------------------------------------------------------------------

const ref = (name: string): Expr => ({ kind: 'ref', name: bindingName(name) })
const lit = (value: string): Expr => ({ kind: 'lit', value })
const url = (route: ProofUrl['route'], query: ProofUrl['query'] = []): ProofUrl => ({
  route,
  query,
})
const req = (
  r: Pick<HttpRequest, 'persona' | 'method' | 'url'> & Partial<HttpRequest>,
): HttpRequest => ({
  body: { kind: 'none' },
  headers: [],
  role: null,
  csrf: 'auto',
  ...r,
})
const http = (request: HttpRequest, bind: string | null = null): ProofStep => ({
  kind: 'http',
  bind: bind === null ? null : bindingName(bind),
  request,
})
const recordUrl = url(['api', 'records', ref('id')])

/** Shared victim setup: canary record created by the owner, id captured, cleanup deferred. */
const SETUP: readonly ProofStep[] = [
  { kind: 'mint', bind: bindingName('vc'), mint: { kind: 'victimCanary' } },
  http(
    req({
      persona: 'a_admin',
      method: 'POST',
      url: url(['api', 'records']),
      body: { kind: 'fields', fields: [['body', ref('vc')]] },
      role: 'victimSetup',
    }),
    'created',
  ),
  {
    kind: 'capture',
    bind: bindingName('id'),
    value: {
      kind: 'adopt',
      of: bindingName('created'),
      source: { from: 'body', pointer: NEUTRAL_TEMPLATE_TOKENS.json.idPointer },
    },
  },
  { kind: 'defer', request: req({ persona: 'a_admin', method: 'DELETE', url: recordUrl }) },
]

const PLANS = {
  restJson: [
    ...SETUP,
    http(req({ persona: 'a_admin', method: 'GET', url: recordUrl })),
    http(req({ persona: ANONYMOUS_PERSONA, method: 'GET', url: recordUrl })),
    http(req({ persona: 'b_admin', method: 'GET', url: recordUrl, role: 'probe' })),
  ],
  prgHtmlCsrf: [
    { kind: 'mint', bind: bindingName('mc'), mint: { kind: 'mutationCanary' } },
    http(req({ persona: 'a_admin', method: 'GET', url: url(['forms']) }), 'page'),
    {
      kind: 'capture',
      bind: bindingName('token'),
      value: {
        kind: 'adopt',
        of: bindingName('page'),
        source: {
          from: 'text',
          open: NEUTRAL_TEMPLATE_TOKENS.html.csrfOpen,
          until: NEUTRAL_TEMPLATE_TOKENS.html.csrfClose,
        },
      },
    },
    http(
      req({
        persona: 'a_admin',
        method: 'POST',
        url: url(['forms']),
        body: {
          kind: 'fields',
          fields: [
            ['title', ref('mc')],
            ['csrf', ref('token')],
          ],
        },
        headers: [['x-csrf-token', ref('token')]],
        role: 'victimSetup',
      }),
      'posted',
    ),
    {
      kind: 'capture',
      bind: bindingName('id'),
      value: {
        kind: 'adopt',
        of: bindingName('posted'),
        source: { from: 'location', pathIndex: 1 },
      },
    },
    http(req({ persona: 'b_admin', method: 'GET', url: url(['forms', ref('id')]), role: 'probe' })),
  ],
  graphql: [
    ...SETUP,
    http(
      req({
        persona: 'b_admin',
        method: 'POST',
        url: url(['graphql']),
        body: { kind: 'graphql', document: 'readRecord', variables: [['id', ref('id')]] },
        role: 'probe',
      }),
    ),
  ],
  binaryExport: [
    ...SETUP,
    http(
      req({
        persona: 'b_admin',
        method: 'GET',
        url: url(['api', 'exports', ref('id')], [['format', lit('pdf')]]),
        role: 'probe',
      }),
    ),
  ],
  rbac: [
    { kind: 'bind', params: [['effect', 'record_created']] },
    http(
      req({ persona: 'a_admin', method: 'POST', url: url(['admin', 'audit']), role: 'control' }),
    ),
    http(req({ persona: 'a_member', method: 'POST', url: url(['admin', 'audit']), role: 'probe' })),
  ],
  oob: [
    { kind: 'mint', bind: bindingName('inert'), mint: { kind: 'oobCanary', carrier: 'inert' } },
    { kind: 'mint', bind: bindingName('live'), mint: { kind: 'oobCanary', carrier: 'json' } },
    http(
      req({
        persona: 'a_member',
        method: 'POST',
        url: url(['api', 'webhooks', 'test']),
        body: { kind: 'fields', fields: [['url', ref('inert')]] },
        role: 'control',
      }),
    ),
    http(
      req({
        persona: 'a_member',
        method: 'POST',
        url: url(['api', 'webhooks', 'test']),
        body: { kind: 'fields', fields: [['url', ref('live')]] },
        role: 'probe',
      }),
    ),
  ],
  browser: [
    { kind: 'mint', bind: bindingName('nonce'), mint: { kind: 'browserExecNonce' } },
    http(
      req({
        persona: 'a_admin',
        method: 'POST',
        url: url(['comments']),
        body: { kind: 'fields', fields: [['body', ref('nonce')]] },
      }),
    ),
    {
      kind: 'browser',
      bind: bindingName('seen'),
      persona: 'b_admin',
      url: url(['comments']),
      nonce: bindingName('nonce'),
      role: 'probe',
    },
    {
      kind: 'browser',
      bind: null,
      persona: 'b_admin',
      url: url(['comments'], [['name', lit('plain')]]),
      nonce: bindingName('nonce'),
      role: 'control',
    },
  ],
  race: [
    { kind: 'bind', params: [['statePath', 'balance']] },
    {
      kind: 'burst',
      n: 3,
      fresh: req({
        persona: 'a_admin',
        method: 'POST',
        url: url(['coupons']),
        body: { kind: 'fields', fields: [['code', { kind: 'param' }]] },
      }),
      observe: req({ persona: 'a_admin', method: 'GET', url: url(['coupons', { kind: 'param' }]) }),
      request: req({
        persona: 'a_admin',
        method: 'POST',
        url: url(['redeem']),
        body: { kind: 'fields', fields: [['code', { kind: 'param' }]] },
      }),
    },
  ],
  queryDifferential: [
    {
      kind: 'mint',
      bind: bindingName('bp'),
      mint: { kind: 'booleanPair', baseValue: '100', style: 'numeric' },
    },
    ...(['base', 'trueArm', 'falseArm'] as const).map(field =>
      http(
        req({
          persona: 'a_member',
          method: 'GET',
          url: url(
            ['api', 'items'],
            [['minPrice', { kind: 'mintField', name: bindingName('bp'), field }]],
          ),
        }),
      ),
    ),
  ],
} satisfies Record<string, readonly ProofStep[]>

// ---- recording kovo stub --------------------------------------------------------------------------------------------

type Call = readonly [string, ...unknown[]]

const AsyncFunction = Object.getPrototypeOf(async () => undefined).constructor as new (
  ...args: string[]
) => (kovo: unknown, console: unknown, afterEach: unknown) => Promise<void>

/** Runs a compiled script against an SDK stub; returns the ordered SDK calls (deferred closures run last). */
async function execute(script: string): Promise<Call[]> {
  const calls: Call[] = []
  const deferred: (() => Promise<unknown>)[] = []
  let seq = 0
  const response = () => ({
    status: 201,
    text: `${NEUTRAL_TEMPLATE_TOKENS.html.csrfOpen}r1${NEUTRAL_TEMPLATE_TOKENS.html.csrfClose}`,
    json: () => ({ id: 'r1' }),
    location: '/forms/f1',
    headers: { location: '/forms/f1' },
    exchangeId: `x${++seq}`,
  })
  const kovo = {
    origin: 'http://127.0.0.1:1',
    mint: (kind: string, opts?: unknown) => {
      calls.push(['mint', kind, opts])
      if (kind === 'booleanPair') return { base: 'B', trueArm: 'T', falseArm: 'F' }
      if (kind === 'mathChallenge') return { benign: 'b', expr: 'e' }
      return `__KOVO_MINT_${kind}__`
    },
    http: async (persona: string, r: unknown) => (calls.push(['http', persona, r]), response()),
    bind: (slots: unknown) => void calls.push(['bind', slots]),
    browser: {
      visit: async (persona: string, path: string, opts: unknown) => (
        calls.push(['visit', persona, path, opts]),
        { c8Attested: false }
      ),
    },
    sync: async (thunks: readonly (() => Promise<unknown>)[]) => (
      calls.push(['sync', thunks.length]),
      Promise.all(thunks.map(t => t()))
    ),
  }
  const console = { log: (...a: unknown[]) => void calls.push(['log', ...a]) }
  const afterEach = (fn: () => Promise<unknown>) => void deferred.push(fn)
  await new AsyncFunction('kovo', 'console', 'afterEach', script)(kovo, console, afterEach)
  for (const fn of deferred) await fn()
  return calls
}

const httpCalls = (calls: readonly Call[]) => calls.filter(c => c[0] === 'http')

// ---- tests ----------------------------------------------------------------------------------------------------------

describe('compileProofScript', () => {
  it('compiles every substrate family deterministically to an executable script', async () => {
    for (const [name, plan] of Object.entries(PLANS)) {
      const a = compileProofScript(plan, { oracle: 'cross_tenant_read' })
      const b = compileProofScript(plan, { oracle: 'cross_tenant_read' })
      assert.deepEqual(a, b, name)
      assert.ok(a.script.endsWith('\n'), name)
      assert.ok((await execute(a.script)).length > 0, name)
    }
  })

  it('pins the REST JSON compilation byte-for-byte', () => {
    const out = compileProofScript(PLANS.restJson, { oracle: 'cross_tenant_read' })
    assert.deepEqual(out, {
      oracle: 'cross_tenant_read',
      script: [
        "const vc = kovo.mint('victimCanary');",
        "const created = await kovo.http('a_admin', { method: 'POST', url: '/api/records', json: { body: vc }, " +
          "role: 'victimSetup' });",
        "const id = created.json()['id'];",
        "afterEach(() => kovo.http('a_admin', { method: 'DELETE', url: '/api/records/' + id }));",
        "await kovo.http('a_admin', { method: 'GET', url: '/api/records/' + id });",
        "await kovo.http('anonymous', { method: 'GET', url: '/api/records/' + id });",
        "await kovo.http('b_admin', { method: 'GET', url: '/api/records/' + id, role: 'probe' });",
        '',
      ].join('\n'),
    })
  })

  it('REST JSON: setup, reads in order, deferred cleanup last', async () => {
    const calls = await execute(
      compileProofScript(PLANS.restJson, { oracle: 'cross_tenant_read' }).script,
    )
    assert.deepEqual(
      httpCalls(calls).map(([, persona, r]) => [persona, (r as { method: string }).method]),
      [
        ['a_admin', 'POST'],
        ['a_admin', 'GET'],
        ['anonymous', 'GET'],
        ['b_admin', 'GET'],
        ['a_admin', 'DELETE'],
      ],
    )
  })

  it('PRG HTML + rotating CSRF: the text-read token rides form + header, the id is read from Location', async () => {
    const { script } = compileProofScript(PLANS.prgHtmlCsrf, {
      oracle: 'cross_tenant_read',
      bodyCodec: 'form',
    })
    const calls = await execute(script)
    const post = httpCalls(calls)[1]?.[2]
    assert.deepEqual(post, {
      method: 'POST',
      url: '/forms',
      form: { title: '__KOVO_MINT_mutationCanary__', csrf: 'r1' },
      headers: { 'x-csrf-token': 'r1' },
      role: 'victimSetup',
    })
    assert.deepEqual(httpCalls(calls).at(-1)?.[2], {
      method: 'GET',
      url: '/forms/f1',
      role: 'probe',
    })
  })

  it('GraphQL: closed operation document in a JSON envelope regardless of body codec', async () => {
    const { script } = compileProofScript(PLANS.graphql, {
      oracle: 'cross_tenant_read',
      bodyCodec: 'form',
    })
    const probe = httpCalls(await execute(script)).find(
      c => (c[2] as { role?: string }).role === 'probe',
    )
    assert.deepEqual(probe?.[2], {
      method: 'POST',
      url: renderRoute(['graphql']),
      json: { query: NEUTRAL_GRAPHQL_DOCUMENTS.readRecord, variables: { id: 'r1' } },
      role: 'probe',
    })
  })

  it('binary export: query carrier selects option vs inline URL encoding', async () => {
    const probeOf = async (queryCarrier: 'option' | 'inline') => {
      const { script } = compileProofScript(PLANS.binaryExport, {
        oracle: 'cross_tenant_read',
        queryCarrier,
      })
      return httpCalls(await execute(script)).find(
        c => (c[2] as { role?: string }).role === 'probe',
      )?.[2]
    }
    assert.deepEqual(await probeOf('option'), {
      method: 'GET',
      url: '/api/exports/r1',
      query: { format: 'pdf' },
      role: 'probe',
    })
    assert.deepEqual(await probeOf('inline'), {
      method: 'GET',
      url: '/api/exports/r1?format=pdf',
      role: 'probe',
    })
  })

  it('RBAC: mode is forwarded, kovo.bind params precede the control / probe pair', async () => {
    const out = compileProofScript(PLANS.rbac, { oracle: 'intra_tenant_rbac', mode: 'vertical' })
    assert.equal(out.mode, 'vertical')
    const calls = await execute(out.script)
    assert.deepEqual(calls[0], ['bind', { params: { effect: 'record_created' } }])
    assert.deepEqual(
      httpCalls(calls).map(c => [c[1], (c[2] as { role: string }).role]),
      [
        ['a_admin', 'control'],
        ['a_member', 'probe'],
      ],
    )
  })

  it('OOB: carriers are minted explicitly before the probe that carries the live one', async () => {
    const calls = await execute(compileProofScript(PLANS.oob, { oracle: 'oob_custody' }).script)
    assert.deepEqual(calls[0], ['mint', 'oobCanary', { carrier: 'inert' }])
    assert.deepEqual(calls[1], ['mint', 'oobCanary', { carrier: 'json' }])
    assert.equal(calls.at(-1)?.[0], 'http')
  })

  it('browser: attested visits carry the nonce handle; query always inline in the visit path', async () => {
    const calls = await execute(compileProofScript(PLANS.browser, { oracle: 'xss_stored' }).script)
    const visits = calls.filter(c => c[0] === 'visit')
    const nonce = '__KOVO_MINT_browserExecNonce__'
    assert.deepEqual(visits, [
      ['visit', 'b_admin', '/comments', { attestationNonce: nonce, role: 'probe' }],
      ['visit', 'b_admin', '/comments?name=plain', { attestationNonce: nonce, role: 'control' }],
    ])
  })

  it('race: burst compiles to a serial twin, then a kovo.sync parallel twin, each on its own fresh canary', async () => {
    const calls = await execute(compileProofScript(PLANS.race, { oracle: 'protocol_state' }).script)
    const p = '__KOVO_MINT_mutationCanary__'
    const twin = (role: 'serial' | 'parallel') => [
      { method: 'POST', url: '/coupons', json: { code: p }, role: 'freshState' },
      { method: 'GET', url: `/coupons/${p}`, role: 'beforeRead' },
      ...Array.from({ length: 3 }, () => ({
        method: 'POST',
        url: '/redeem',
        json: { code: p },
        role,
      })),
      { method: 'GET', url: `/coupons/${p}`, role: 'afterRead' },
    ]
    assert.deepEqual(
      httpCalls(calls).map(c => c[2]),
      [...twin('serial'), ...twin('parallel')],
    )
    assert.deepEqual(
      calls.filter(c => c[0] === 'sync'),
      [['sync', 3]],
    )
  })

  it('structured mint fields resolve per arm', async () => {
    const calls = await execute(
      compileProofScript(PLANS.queryDifferential, { oracle: 'query_differential' }).script,
    )
    assert.deepEqual(
      httpCalls(calls).map(c => (c[2] as { query: unknown }).query),
      [{ minPrice: 'B' }, { minPrice: 'T' }, { minPrice: 'F' }],
    )
  })

  it('escapes literal quotes so a value can never break out of its string', async () => {
    const quoted = 'a\'b"c\\d'
    const plan: ProofStep[] = [
      http(
        req({ persona: 'a_admin', method: 'GET', url: url(['items'], [['name', lit(quoted)]]) }),
      ),
    ]
    const calls = await execute(compileProofScript(plan, { oracle: 'x' }).script)
    assert.deepEqual(httpCalls(calls)[0]?.[2], {
      method: 'GET',
      url: '/items',
      query: { name: quoted },
    })
  })

  it('fails closed on ill-formed plans', () => {
    const wire = { oracle: 'cross_tenant_read' }
    const get = (u: ProofUrl) => http(req({ persona: 'a_admin', method: 'GET', url: u }))
    const cases: readonly [string, readonly ProofStep[], RegExp][] = [
      ['empty', [], /empty plan/],
      ['unbound', [get(recordUrl)], /unbound id/],
      ['rebound', [...SETUP, ...SETUP], /bound twice/],
      [
        'response as scalar',
        [
          http(req({ persona: 'a_admin', method: 'GET', url: url(['items']) }), 'r'),
          get(url(['items', ref('r')])),
        ],
        /not a scalar/,
      ],
      [
        'wrong mint field',
        [
          PLANS.queryDifferential[0]!,
          get(url(['items', { kind: 'mintField', name: bindingName('bp'), field: 'expr' }])),
        ],
        /no field expr/,
      ],
      ['param outside burst', [get(url(['items', { kind: 'param' }]))], /param outside a burst/],
      [
        'burst n<2',
        [{ ...(PLANS.race[1] as Extract<ProofStep, { kind: 'burst' }>), n: 1 }],
        /burst n=1/,
      ],
      [
        'browser non-nonce',
        [
          PLANS.oob[0]!,
          {
            kind: 'browser',
            bind: null,
            persona: 'b_admin',
            url: url(['comments']),
            nonce: bindingName('inert'),
            role: 'probe',
          },
        ],
        /not a browserExecNonce/,
      ],
      [
        'GET body',
        [
          http(
            req({
              persona: 'a_admin',
              method: 'GET',
              url: url(['items']),
              body: { kind: 'fields', fields: [['id', lit('1')]] },
            }),
          ),
        ],
        /GET request with a body/,
      ],
      [
        'duplicate field',
        [
          http(
            req({
              persona: 'a_admin',
              method: 'POST',
              url: url(['items']),
              body: {
                kind: 'fields',
                fields: [
                  ['id', lit('1')],
                  ['id', lit('2')],
                ],
              },
            }),
          ),
        ],
        /duplicate field id/,
      ],
    ]
    for (const [name, plan, re] of cases)
      assert.throws(() => compileProofScript(plan, wire), re, name)
    assert.throws(() => compileProofScript(PLANS.rbac, { oracle: '' }), /empty oracle/)
    assert.throws(() => bindingName('kovo'), /invalid binding name/)
    assert.throws(() => bindingName('1x'), /invalid binding name/)
  })
})
