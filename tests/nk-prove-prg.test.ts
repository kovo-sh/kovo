/**
 * Rung-1 guard (<5s, `$0`, loopback) for the PRG (`POST -> 302 / 303 + Location`) asymmetries of the prove host; the
 * untouched kernel judges every end-to-end verdict:
 *   - R5A-02: a read baseline the owner minted through a PRG `Location` keeps its confirmation (custody veto);
 *   - R5A-05: a `Location`-only container create (`201` or PRG) produces its containment edge;
 *   - R5A-08: the sibling-guard witness is brokered for a PRG anonymous create;
 *   - R5A-NA-01: an untagged `missing_authentication` control is the probe's own operation, never an unrelated `GET`;
 *   - R5A-NA-04: a probe-addressed `slug` / `uuid` canary created through a PRG binds on the owner's stored readback.
 * Each has its clean twin or fail-closed pins (login sink, canonical move, broken `Location` custody, flash echo).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  containmentChainClaims,
  sealHostBindingLedger,
} from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import {
  vetoConfirmedTenancy,
  type ConfirmedTenancyClaim,
} from '../src/server/verify/coding-prove/prove-canaryless-causal-dispatch.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  brokerSiblingGuard,
  type MissingAuthWitnessPorts,
} from '../src/server/verify/coding-prove/prove-missing-auth-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { formattedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  principal_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  principal_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(async () => await shared.dispose())

/**
 * `/admin/ops/notices` (PRG; its `/api` twin answers `201`) misses its session check in the vulnerable twin; its
 * sibling `/admin/ops/users` is guarded in both. `/workspaces` creates by client slug through a PRG; the vulnerable
 * twin serves any tenant's workspace by slug.
 */
async function startApp(t: T, twin: Twin): Promise<string> {
  const notices: { id: string; body: string }[] = []
  const workspaces = new Map<string, { slug: string; tenant: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const send = (status: number, value: unknown, headers = {}): void => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(value))
    }
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    const post = req.method === 'POST'
    const form = new URLSearchParams(raw)
    if (/^\/(admin|api)\/ops\/notices$/.test(url.pathname)) {
      if (!tenant && !(post && twin === 'vulnerable')) return send(302, {}, { location: '/login' })
      if (!post) return send(200, { notices })
      const notice = { id: randomUUID(), body: form.get('body') ?? '' }
      notices.push(notice)
      return url.pathname.startsWith('/api/')
        ? send(201, notice)
        : send(303, {}, { location: '/admin/ops/notices?saved=1' })
    }
    if (!tenant && url.pathname === '/admin/ops/users') return send(302, {}, { location: '/login' })
    if (!tenant) return send(401, { error: 'unauthorized' })
    if (/^\/(admin|api)\/ops\/users$/.test(url.pathname) && post)
      return send(201, { id: randomUUID() })
    if (url.pathname === '/workspaces') {
      if (!post)
        return send(
          200,
          [...workspaces.values()]
            .filter(w => w.tenant === tenant)
            .map(w => ({ id: w.slug, ...w })),
        )
      const slug = form.get('slug') ?? ''
      workspaces.set(slug, { slug, tenant })
      return send(303, {}, { location: '/workspaces' })
    }
    const found = workspaces.get(/^\/workspaces\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!found) return send(404, { error: 'not_found' })
    if (twin === 'clean' && found.tenant !== tenant) return send(403, { error: 'forbidden' })
    return send(200, { id: found.slug, ...found })
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

async function prove(
  t: T,
  twin: Twin,
  round: { readonly oracle: string; readonly mode?: 'read' },
  scriptOf: (origin: string) => string,
) {
  const target = await startApp(t, twin)
  const host = { kind: 'shared', host: shared } as const
  const rt = await createSeamScanRuntimeOnHost(host, { target, personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ ...round, script: scriptOf(target) })
}

const ORIGIN = 'http://127.0.0.1:4310'
const ID = '0b5e9c4e-6f0e-4d1f-9a43-3f2c1d7e8a90'
const CUSTODY = { locationCount: 1, headerTruncated: false }

/** A recorded exchange of `principal_a` (override the actor for others); `target` is the request path + query. */
function ex(
  exchangeId: string,
  seq: number,
  target: string,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: target.split('?')[0]!,
    pathAndQuery: target,
    query: {},
    rawRequestUrl: target,
    rawRequestHeaders: {},
    rawRequestBody: over.requestBody,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'principal_a',
    actorTenant: 'tenant-a',
    actorRole: 'admin',
    credentialFingerprint: 'fa',
    usedHandles: [],
    ...over,
  }
}
const asB = { actorPersona: 'principal_b', actorTenant: 'tenant-b', credentialFingerprint: 'fb' }
const asAnon = {
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
}
/** A non-read answering `status` with one attested `Location`. */
const located = (location: string, status = 303): Partial<RecordedProveExchange> => ({
  method: 'POST',
  status,
  responseHeaders: { location },
  headerCustody: CUSTODY,
})

describe('R5A-02: PRG-minted baseline custody', () => {
  const read = ex('r', 2, `/d/${ID}`, { responseBody: `{"id":"${ID}"}` })
  const probe = ex('p', 9, `/d/${ID}`, { ...asB, roleTag: 'probe' })
  const veto = async (...prior: RecordedProveExchange[]) => {
    const state = { exchanges: [...prior, read, probe], canaries: [] } as unknown as RoundState
    const claim = {
      result: { confirmed: true },
      probe,
      noMintBaseline: { canary: ID, anchor: read, ownerPersona: 'a', ownerTenant: 'tenant-a' },
    } as unknown as ConfirmedTenancyClaim
    const out = await vetoConfirmedTenancy({} as ProveHostCore, state, claim, '/d/:id')
    return out?.reasonCode ?? null
  }

  it('keeps the confirmation when the owner PRG Location minted the id', async () => {
    for (const status of [302, 303])
      assert.equal(await veto(ex('w', 1, '/d', located(`/d/${ID}`, status))), null)
  })

  it('still vetoes every Location that is no owner mint (0 FP)', async () => {
    const minted = located(`/d/${ID}`)
    const cases: Record<string, RecordedProveExchange[]> = {
      'login sink': [ex('w', 1, '/d', located(`/login?next=/d/${ID}`))],
      'canonical move': [ex('w', 1, `/d`, located(`/${ID}/d`, 302))],
      'method-preserving 307': [ex('w', 1, '/d', located(`/d/${ID}`, 307))],
      'id only in the Location query': [ex('w', 1, '/d', located(`/d?ref=${ID}`))],
      'unattested header block': [ex('w', 1, '/d', { ...minted, headerCustody: undefined })],
      'duplicated Location': [
        ex('w', 1, '/d', { ...minted, headerCustody: { ...CUSTODY, locationCount: 2 } }),
      ],
      'listed before the write': [
        ex('l', 0, '/d', { responseBody: ID }),
        ex('w', 1, '/d', { ...minted }),
      ],
      'request already carried it': [ex('w', 1, '/d', { ...minted, requestBody: `id=${ID}` })],
      'another tenant wrote it': [ex('w', 1, '/d', { ...minted, ...asB })],
    }
    for (const [name, prior] of Object.entries(cases))
      assert.equal(await veto(...prior), 'missing_same_operation_denied_control', name)
  })
})

describe('R5A-05: Location-only container creates', () => {
  const edgesOf = (container: Partial<RecordedProveExchange>, childTarget: string) => {
    const child = ex('b', 2, childTarget, { method: 'POST', status: 201, responseBody: '{}' })
    const exchanges = [ex('p', 1, '/projects', container), child]
    const { entries } = sealHostBindingLedger({
      kind: 'live',
      source: {
        round: {
          exchanges,
          factExchanges: exchanges.map(({ exchangeId, seq }) => ({
            exchangeId,
            sentOrder: 2 * seq,
            doneOrder: 2 * seq + 1,
          })),
        },
        personas: (['a', 'b'] as const).map(k => ({
          id: `principal_${k}`,
          tenant: `tenant-${k}`,
          role: 'admin',
          authenticated: true,
          routingHeaders: {},
          seedRows: [],
        })),
      },
      claims: [{ kind: 'owner_create', create: 'b' }, ...containmentChainClaims(exchanges, child)],
    })
    return entries.flatMap(({ observation: o }) =>
      o.kind === 'containment_edge' ? [[o.container, o.containerId, o.child]] : [],
    )
  }
  const TASKS = '/projects/prj8k2/tasks'
  const named = (status: number) => located('/projects/prj8k2', status)

  it('a 201 (empty, HTML or unrelated JSON body) or PRG Location yields the one edge', () => {
    const shapes: Partial<RecordedProveExchange>[] = [
      named(201),
      { ...named(201), responseBody: '{"status":"ok"}' },
      { ...named(201), responseBody: '{"id":"prj8k2"}' },
      { ...named(303), responseBody: '<a href="/projects/prj8k2">See other</a>' },
      named(302),
    ]
    for (const shape of shapes)
      assert.deepEqual(edgesOf(shape, TASKS), [['p', 'prj8k2', 'b']], JSON.stringify(shape))
  })

  it('no edge from a canonical move, login sink, broken custody, echo or foreign container (0 FP)', () => {
    assert.deepEqual(edgesOf(located('/v1/projects', 302), '/v1/projects/tasks'), [])
    assert.deepEqual(edgesOf(located('/login', 302), '/login/tasks'), [])
    assert.deepEqual(edgesOf({ ...named(303), headerCustody: undefined }, TASKS), [])
    assert.deepEqual(edgesOf({ ...named(303), requestBody: 'id=prj8k2' }, TASKS), [])
    assert.deepEqual(edgesOf({ ...named(303), ...asB }, TASKS), [])
  })
})

describe('R5A-08: sibling-guard broker on a PRG anonymous create', () => {
  const sent: string[] = []
  const counted: string[] = []
  let anonAnswer: Partial<RecordedProveExchange> = { status: 401 }
  const ports = {
    replayAs: async (persona: string) => {
      sent.push(persona)
      const over = persona === 'anonymous' ? anonAnswer : { status: 201 }
      return { kind: 'sent', exchange: ex('g', 2, '/admin/ops/users', { method: 'POST', ...over }) }
    },
    onCounter: (name: string) => void counted.push(name),
    peerReplay: {
      personaMap: new Map([
        [
          'principal_a',
          { id: 'principal_a', tenant: 'tenant-a', role: 'admin', authenticated: true },
        ],
      ]),
    },
    roleWitnesses: {
      kind: 'bound',
      sameOriginExchanges: () => ({
        kind: 'complete',
        exchanges: [
          {
            persona: 'principal_a',
            method: 'POST',
            origin: ORIGIN,
            pathAndQuery: '/admin/ops/users',
            status: 201,
            responseBody: `{"id":"${ID}"}`,
          },
        ],
      }),
    },
  } as unknown as MissingAuthWitnessPorts
  const broker = async (location: string, status: number) => {
    sent.length = 0
    const probe = ex('p', 1, '/admin/ops/notices', { ...located(location, status), ...asAnon })
    return [await brokerSiblingGuard(ports, probe), [...sent]]
  }

  it('replays the observed guarded sibling for a PRG probe', async () => {
    assert.deepEqual(await broker('/admin/ops/notices/7', 303), [
      null,
      ['anonymous', 'principal_a'],
    ])
  })

  it('reads the sibling refusal off the whole exchange: a login bounce guards, a success redirect never does', async () => {
    counted.length = 0
    anonAnswer = located('/login?next=/admin/ops/users', 302)
    assert.deepEqual(await broker('/admin/ops/notices/7', 303), [
      null,
      ['anonymous', 'principal_a'],
    ])
    assert.deepEqual(counted, ['coding_prove.missing_auth.guard.auth_redirect'])
    anonAnswer = located('/admin/ops/users/9', 303)
    assert.deepEqual(await broker('/admin/ops/notices/7', 303), [
      'no_guarded_sibling_observed',
      ['anonymous'],
    ])
    assert.equal(counted.length, 1)
  })

  it('sends nothing for a login bounce or a canonical move', async () => {
    for (const location of ['/login', '/v1/admin/ops/notices'])
      assert.deepEqual(await broker(location, 302), ['probe_not_served_write', []], location)
  })
})

/** Owner reads, then creates; the anonymous probe repeats the create. No arm but (optionally) the probe is tagged. */
const noticeScript = (base: string, o: { guard: boolean; tagged: boolean }) => (origin: string) =>
  `
  const same = { Origin: '${origin}', Referer: '${origin}/' };
  await kovo.http('principal_a', { method: 'GET', url: '${base}/ops/notices' });
  await kovo.http('principal_a', { method: 'GET', url: '${base}/ops/notices?saved=1' });
  await kovo.http('principal_a', { method: 'POST', url: '${base}/ops/users', form: { name: 'n' } });
  ${o.guard ? `await kovo.http('anonymous', { method: 'POST', url: '${base}/ops/users', form: { name: 'n' }, headers: same });` : ''}
  await kovo.http('principal_a', { method: 'POST', url: '${base}/ops/notices', form: { body: 'own' } });
  const c = kovo.mint('victimCanary');
  const create = () => kovo.http('anonymous', { method: 'POST', url: '${base}/ops/notices', form: { body: c } });
  ${o.tagged ? 'await kovo.diff({ probe: create });' : 'await create();'}
  await kovo.http('principal_a', { method: 'GET', url: '${base}/ops/notices?saved=1' });
`

describe('R5A-NA-01 / R5A-08 end to end: untagged control on the untouched kernel', () => {
  const round = { oracle: 'missing_authentication' }
  const cases = {
    'JSON create after owner GETs': noticeScript('/api', { guard: true, tagged: true }),
    'PRG create after owner GETs': noticeScript('/admin', { guard: true, tagged: true }),
    'PRG create, untagged probe after a refused anonymous sibling': noticeScript('/admin', {
      guard: true,
      tagged: false,
    }),
    'PRG create, host-brokered sibling guard': noticeScript('/admin', {
      guard: false,
      tagged: true,
    }),
  }
  for (const [name, script] of Object.entries(cases))
    it(`${name}: vulnerable confirms, clean rejects (0 FP)`, async t => {
      const vuln = await prove(t, 'vulnerable', round, script)
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      const clean = await prove(t, 'clean', round, script)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
    })
})

describe('R5A-NA-04: probe-addressed formatted canary created through a PRG', () => {
  const script = (format: string) => () =>
    `
    const v = kovo.mint('victimCanary', { format: '${format}' });
    kovo.bind({ victimSetup: await kovo.http('principal_a', { method: 'POST', url: '/workspaces', form: { slug: v } }) });
    await kovo.http('principal_a', { method: 'GET', url: '/workspaces' });
    await kovo.http('principal_a', { method: 'GET', url: '/workspaces' });
    kovo.bind({ attackerBaseline: await kovo.http('principal_b', { method: 'GET', url: '/workspaces' }) });
    await kovo.http('anonymous', { method: 'GET', url: '/workspaces/' + v });
    await kovo.diff({ probe: () => kovo.http('principal_b', { method: 'GET', url: '/workspaces/' + v }) });
  `
  for (const format of ['slug', 'uuid'])
    it(`${format}: vulnerable confirms, clean rejects (0 FP)`, async t => {
      const round = { oracle: 'tenancy_canary', mode: 'read' } as const
      const vuln = await prove(t, 'vulnerable', round, script(format))
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      const clean = await prove(t, 'clean', round, script(format))
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
    })

  const mint = { handle: ID, kind: 'victimCanary', plaintext: ID, format: 'uuid' } as const
  const setup = ex('s', 1, '/workspaces', { ...located('/workspaces'), usedHandles: [ID] })
  const listing = { responseJson: [{ id: ID }], responseBody: `[{"id":"${ID}"}]` }
  const first = ex('g1', 2, '/workspaces', listing)
  const stored = ex('g2', 3, '/workspaces', listing)
  const probe = ex('p', 4, `/workspaces/${ID}`, { ...asB, roleTag: 'probe', usedHandles: [ID] })
  const anchorOf = (...xs: RecordedProveExchange[]) =>
    formattedOwnerBinding([{ ...mint }], [...xs, probe])?.anchor.exchangeId ?? null

  it('anchors on the stored readback, never on the redirect; an unproven setup binds nothing', () => {
    assert.equal(anchorOf(setup, first, stored), 'g2')
    assert.equal(anchorOf(setup, first), null, 'a lone flash-slot echo')
    assert.equal(anchorOf({ ...setup, ...located('/login', 302) }, first, stored), null, 'login')
    assert.equal(anchorOf(setup, first, { ...stored, ...asB }), null, 'another principal read it')
  })
})
