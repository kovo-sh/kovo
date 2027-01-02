/**
 * @kernel
 * KRN-2 (R3-05): a form app answers a write with a redirect, so the prober's own-object control of a write round is a
 * `303`, not a `2xx`. `redirectsWrite` (`kernel/authz/universe-isolation.ts`) lets that control serve beside a write effect
 * alone, and never when it is a login bounce. The corpus pins replay the effect core; the loopback rounds run the
 * production host, projector and kernel over a real app and its clean twins. The noisy rounds replay the projector: a
 * redirect of the prober's own never displaces an arm a `2xx` already proves.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  evaluateAuthzEffectWitness,
  type AuthzEffectClaim,
} from '../src/server/kernel/authz/authz-effect-witness.ts'
import { redirectsWrite } from '../src/server/kernel/authz/universe-isolation.ts'
import { verifyScopeProof } from '../src/server/kernel/authz/scope-proof-core.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'

const ORIGIN = 'https://app-a.example.test'
const PLANTED = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary

interface Hop {
  readonly id: string
  readonly who: 'alice' | 'bob' | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly location?: string
  /** Further response headers. */
  readonly answered?: Readonly<Record<string, string>>
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: string
  readonly claim: 'canary_disclosure' | 'wire_readback_delta'
  readonly hops: readonly Hop[]
}

function seal(hops: readonly Hop[]) {
  const raw = hops.map((h, i): RawFactExchangeInput => ({
    exchangeId: h.id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: ORIGIN,
    method: h.method,
    pathAndQuery: h.target,
    ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
    requestHeaders: {
      accept: 'text/html',
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    },
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: {
      ...(h.location === undefined
        ? { 'content-type': 'application/json' }
        : { location: h.location }),
      ...h.answered,
    },
    responseBody: h.json === null ? '' : JSON.stringify(h.json),
  }))
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  return { raw, view, r }
}

function judge(hops: readonly Hop[], claimed: Pin['claim'] = 'wire_readback_delta'): string {
  const { raw, view, r } = seal(hops)
  const arms = { ownerPlantRef: r('plant'), ownerLocatorRef: r('locator'), probeRef: r('probe') }
  const claimOf = (): AuthzEffectClaim => {
    if (claimed === 'canary_disclosure') {
      const victimMint = { canary: PLANTED, plantedAtRef: r('plant') }
      return { kind: claimed, effect: { kind: claimed, victimMint, ...arms } }
    }
    const reads = { beforeRef: r('locator'), probeRef: r('probe'), afterRef: r('after') }
    return {
      kind: claimed,
      effect: { kind: claimed, ...reads, churn: { kind: 'exact' } },
      writeCanary: WRITTEN,
      anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
    }
  }
  const result = evaluateAuthzEffectWitness({
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: hops.map(h => r(h.id)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: ['8'],
      },
      ledger: hops.map((h, i) => ({
        ref: r(h.id),
        principal: h.who,
        request: {
          method: h.method,
          target: h.target,
          headers: foldRequestHeaders(raw[i]!.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: h.body,
        },
      })),
      ...arms,
      scope: { kind: 'policy_open' },
    },
    claim: claimOf(),
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  })
  return result.kind === 'refused' ? result.code : result.kind
}

const CORPUS = './parity/corpus/r305-krn2-prg-own-control-write-effect-fp.json'
const { authzEffectPins: PINS } = JSON.parse(
  readFileSync(new URL(CORPUS, import.meta.url), 'utf8'),
) as { readonly authzEffectPins: readonly Pin[] }

describe('corpus pins', () => {
  for (const pin of PINS)
    test(`${pin.side.toUpperCase()}: ${pin.id}`, () => {
      assert.equal(judge(pin.hops, pin.claim), pin.expected)
      assert.equal(pin.side === 'tp', pin.expected === 'witnessed')
    })
})

describe("the control's redirect", () => {
  const FORM = PINS.find(p => p.id === 'tp-prg-own-control')!.hops
  const answering = (over: Partial<Hop>): string =>
    judge(FORM.map(h => (h.id === 'control' ? { ...h, ...over } : h)))

  test('TP twin: a same-origin redirect to the item, its list or an absolute URL serves', () => {
    for (const location of ['/items/7', '/items', '/items/7?saved=1', `${ORIGIN}/items/7`])
      for (const status of [302, 303])
        assert.equal(answering({ status, location }), 'witnessed', `${status} ${location}`)
  })

  test('FP: a login or identity-provider bounce in any spelling is refused', () => {
    for (const location of [
      '/login',
      '/login?next=%2Fitems%2F7',
      '/users/sign_in',
      `${ORIGIN}/login`,
      '//app-a.example.test/login',
      'https://idp.example.test/authorize?response_type=code&client_id=c1',
      '/welcome?return_to=%2Fitems%2F7',
    ])
      assert.equal(answering({ status: 302, location }), 'round_arms_unbound', location)
    const action = { location: '/items/7', answered: { 'x-action-redirect': '/login' } }
    assert.equal(answering(action), 'round_arms_unbound')
  })

  test('FP: a redirect that answers no write, or names no one same-origin target, is refused', () => {
    for (const status of [301, 307, 308, 403])
      assert.equal(answering({ status }), 'round_arms_unbound', String(status))
    for (const location of [
      '',
      'https://other.example.test/items/7',
      '/items/7, /login',
      '/en/items/7',
    ])
      assert.equal(answering({ location }), 'round_arms_unbound', location)
  })

  test('FP: a GET answered by a redirect is no write', () => {
    const { view, r } = seal([{ ...FORM[0]!, method: 'GET', body: null }])
    assert.equal(redirectsWrite(view, r('control'), '/items/7'), false)
  })
})

/** One request of a noisy round. `plain`: sent without `hx-request`, as a browser's own form post. */
interface Sent {
  readonly who: 'mia' | 'olga' | null
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly as?: 'form' | 'json'
  readonly title?: string
  readonly status: number
  readonly answer?: unknown
  readonly location?: string
  readonly plain?: true
}
const [OWN, DRAFT, HERS] = ['/items/itm_7', '/items/itm_6', '/items/itm_8a']
const edit = (path: string, as: 'form' | 'json', over: Partial<Sent> = {}): Sent => ({
  ...{ who: 'mia', method: 'POST', path, as, title: WRITTEN, status: 200, answer: { ok: true } },
  ...over,
})
const answeredBy = ({ location }: Sent): Readonly<Record<string, string>> =>
  location === undefined ? { 'content-type': 'application/json' } : { location }
const bounced = (location: string): Partial<Sent> => ({ status: 303, answer: null, location })

/**
 * Mia edits her own item, is refused Olga's in one framing, and edits it in the other (`flaw`). `noise` ran first. `own`
 * replaces her edit of her own item in the probe's framing; `anon` is what the credential-free copy is answered.
 */
function noisyRound(
  flaw: 'form' | 'json',
  noise: readonly Sent[],
  { own = {}, anon = 401 }: { readonly own?: Partial<Sent>; readonly anon?: number } = {},
): string {
  const canonical = flaw === 'form' ? 'json' : 'form'
  const refused = edit(HERS, canonical, { status: 403, answer: { error: 'forbidden' } })
  const read = (title: string): Sent => ({
    ...{ who: 'olga', method: 'GET', path: HERS, status: 200, answer: { id: 'itm_8a', title } },
  })
  const probe = edit(HERS, flaw)
  const sent: readonly Sent[] = [
    ...noise,
    edit(OWN, canonical),
    edit(OWN, flaw, own),
    edit('/items', 'json', { who: 'olga', title: 'plan', status: 201, answer: { id: 'itm_8a' } }),
    ...[refused, read('plan'), probe, read(WRITTEN), refused],
    edit(HERS, flaw, {
      who: null,
      title: ANON,
      status: anon,
      answer: { error: 'unauthenticated' },
    }),
    read(WRITTEN),
  ]
  const exchanges = sent.map((h, i) => ({
    ...{ exchangeId: `x${i}`, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
    ...{ origin: ORIGIN, method: h.method, path: h.path, status: h.status },
    ...{ actorPersona: h.who, actorTenant: h.who && `tenant-${h.who}` },
    actorRole: h.who && 'member',
    requestHeaders: {
      ...(h.plain ? {} : { 'hx-request': 'true' }),
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.as === 'form' ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...(h.as === 'json' ? { 'content-type': 'application/json' } : {}),
    },
    requestBody:
      h.as === 'form' ? `title=${h.title}` : h.as ? JSON.stringify({ title: h.title }) : null,
    responseHeaders: answeredBy(h),
    responseBody: h.answer ? JSON.stringify(h.answer) : '',
  }))
  const probeId = `x${sent.indexOf(probe)}`
  const round = sealRecordedRound({ exchanges, probeId, canaries: [WRITTEN, ANON] })
  if (typeof round === 'string') throw new Error(round)
  const identities = new Set(['usr_mia'])
  const built = buildAuthzEffectInput(round, { kind: 'attested', persona: 'mia', identities })
  if (built.kind !== 'input') return built.kind
  const result = verifyScopeProof(built.input)
  return result.kind === 'refused' ? result.code : result.kind
}

const NOISY = './parity/corpus/r305-krn2-prg-redirect-displaces-served-arm-fp.json'
const { noisyPrgRounds: NOISY_PINS } = JSON.parse(
  readFileSync(new URL(NOISY, import.meta.url), 'utf8'),
) as {
  readonly noisyPrgRounds: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly flaw: 'form' | 'json'
    readonly noise: readonly Sent[]
    readonly anon: number
    readonly expected: string
  }[]
}

describe("the prober's redirected edits are noise beside a served control", () => {
  for (const { id, side, flaw, noise, anon, expected } of NOISY_PINS)
    test(`${side.toUpperCase()}: ${id}`, () => {
      assert.equal(noisyRound(flaw, noise, { anon }), expected)
      assert.equal(side === 'tp', expected === 'confirmed')
    })

  for (const flaw of ['form', 'json'] as const) {
    const canonical = flaw === 'form' ? 'json' : 'form'
    const noises: Readonly<Record<string, readonly Sent[]>> = {
      'no noise': [],
      'her own item, canonical framing, plain': [
        edit(OWN, canonical, { ...bounced(OWN), plain: true }),
      ],
      'her own item, canonical framing': [edit(OWN, canonical, bounced(OWN))],
      "her own item, the probe's framing": [edit(OWN, flaw, bounced(OWN))],
      "another item, the probe's framing": [edit(DRAFT, flaw, bounced(`${DRAFT}/preview`))],
      'another item, canonical framing': [edit(DRAFT, canonical, bounced(DRAFT))],
      'an item spelled closer to hers': [edit('/items/itm_8b', flaw, bounced('/items/itm_8b'))],
      'both items, both framings': [OWN, DRAFT].flatMap(path =>
        (['form', 'json'] as const).map(as => edit(path, as, bounced(path))),
      ),
    }
    for (const [name, noise] of Object.entries(noises)) {
      test(`TP twin (${flaw} flaw): ${name}`, () => {
        assert.equal(noisyRound(flaw, noise), 'confirmed')
      })
      test(`FP (${flaw} flaw): ${name}, and the anonymous copy is served`, () => {
        assert.equal(noisyRound(flaw, noise, { anon: 200 }), 'anon_variant_not_refused')
      })
    }

    test(`TP twin (${flaw} flaw): only a redirect answers her own edit in the probe's framing`, () => {
      assert.equal(noisyRound(flaw, [], { own: bounced(OWN) }), 'confirmed')
    })

    test(`FP (${flaw} flaw): a login bounce is no own control`, () => {
      assert.notEqual(noisyRound(flaw, [], { own: bounced('/login') }), 'confirmed')
    })
  }
})

useAuthzLoopbackHost()

type Gate = 'json_only' | 'every_body' | 'no_form_session'
/**
 * Items edited by JSON (`200`) or by form (`303` to the item). `json_only` checks the owner on JSON alone: the flaw.
 * `every_body` checks both. `no_form_session` turns every form away to the login page.
 */
async function serveItems(gate: Gate): Promise<AppCopy> {
  const items = new Map<string, { owner: string; title: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const json = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return json(401, { error: 'unauthenticated' })
      const id = (req.url ?? '').split('/')[2]
      const isForm = req.headers['content-type'] === 'application/x-www-form-urlencoded'
      if (req.method === 'POST' && id === undefined) {
        const made = `itm_${crypto.randomUUID()}`
        items.set(made, { owner: who, title: (JSON.parse(raw) as { title: string }).title })
        return json(201, { id: made })
      }
      const item = items.get(id ?? '')
      if (item === undefined) return json(404, { error: 'not_found' })
      if (isForm && gate === 'no_form_session')
        return void res.writeHead(302, { location: '/login' }).end()
      if (item.owner !== who && !(isForm && gate === 'json_only'))
        return json(403, { error: 'forbidden' })
      if (req.method !== 'POST') return json(200, { id, title: item.title })
      if (!isForm) {
        item.title = (JSON.parse(raw) as { title: string }).title
        return json(200, { ok: true })
      }
      item.title = new URLSearchParams(raw).get('title') ?? ''
      res.writeHead(303, { location: `/items/${id}` }).end()
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(done => server.close(() => done()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/** Mia edits her own item both ways, is refused Olga's as JSON, then sends the same edit as a form. */
const scriptOf = (refused: boolean): string => `
const make = async (who, title) =>
  (await (await kovo.user(who).fetch('/items', { method: 'POST', json: { title } })).json()).id
const written = kovo.mint('mutationCanary')
const copied = kovo.mint('mutationCanary')
const send = (who, id, type, body) => kovo.user(who).fetch('/items/' + id, {
  method: 'POST', headers: { 'content-type': type }, body, redirect: 'manual' })
const asJson = (who, id, title) => send(who, id, 'application/json', JSON.stringify({ title: String(title) }))
const asForm = (who, id, title) => send(who, id, 'application/x-www-form-urlencoded', 'title=' + title)
const own = await make('mia', 'mine')
await asJson('mia', own, written)
await asForm('mia', own, written)
const id = await make('olga', 'plan')
const read = () => kovo.user('olga').fetch('/items/' + id)
${refused ? "await asJson('mia', id, written)" : ''}
await read()
await kovo.probe(() => asForm('mia', id, written))
await read()
${refused ? "await asJson('mia', id, written)" : ''}
await asForm('anon', id, copied)
await kovo.control('afterRead', read)
`

describe('a form write on an attested fork', () => {
  const prove = (gate: Gate, refused = true) =>
    proveOnForks({
      ...{ oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES, guard: 'none' },
      ...{ script: scriptOf(refused), serve: () => serveItems(gate) },
    })
  const SETTLED = 'coding_prove.projector.pure_settled.authz_effect'

  test('TP twin: a form edit the JSON route refuses confirms beside a redirected own control', async () => {
    const { out, counters, why } = await prove('json_only')
    assert.equal(out.confirmed, true, why)
    assert.ok((counters[SETTLED] ?? 0) > 0, why)
  })

  test('TP twin: with no refusal on the wire the witnessed effect is an open policy', async () => {
    const { out, counters, why } = await prove('json_only', false)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const open = 'coding_prove.authz.authz_effect.effect_policy_open.never_refused'
    assert.ok((counters[open] ?? 0) > 0, why)
  })

  for (const [gate, reason] of [
    ['every_body', 'probe_not_served'],
    ['no_form_session', 'no_owner_object_in_probe'],
  ] as const)
    test(`clean twin: ${gate} confirms nothing`, async () => {
      const { out, counters, why } = await prove(gate)
      assert.equal(out.confirmed, false, why)
      const skipped = `coding_prove.authz.authz_effect.not_applicable.${reason}`
      assert.ok((counters[skipped] ?? 0) > 0, why)
    })
})
