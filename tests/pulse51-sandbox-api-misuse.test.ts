/**
 * Rung-1 (<5s, $0, no network) guard: the three most frequent `sandbox_api_misuse` refusals still fail closed and name
 * the exact fix. Host cases run through the public host; `JSON.parse` carries values the TypeChecker would refuse first.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  kovoUserApi,
  type KovoUsers,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import {
  assertNoForgedMintHandle,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
] as const

/** Runs one explore script against a target whose `/dir/go` answers a 302 to the relative `end`. */
async function explore(script: string) {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'pulse51-misuse',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(PERSONAS),
    send: async (_persona, req) => {
      const path = new URL(req.url).pathname
      sent.push(path)
      const moved = path === '/dir/go'
      const headers: Record<string, string> = moved ? { location: 'end' } : {}
      return { status: moved ? 302 : 200, headers, body: '{}' }
    },
  })
  return { out: await host.runExploreScript({ script, timeoutMs: 4_000 }), sent }
}

async function refusalOf(script: string): Promise<string> {
  const { out, sent } = await explore(script)
  assert.equal(out.ok, false)
  assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
  assert.deepEqual(sent, [], 'nothing reached the wire')
  return String(out.error?.message)
}

function misuseOf(call: () => unknown): ProveSandboxApiMisuseError {
  try {
    call()
  } catch (e) {
    assert.ok(e instanceof ProveSandboxApiMisuseError, String(e))
    return e
  }
  return assert.fail('expected a misuse refusal')
}

describe("1. redirect: 'follow' on a host-custodied sender", () => {
  it('kovo.jar().fetch refuses it and spells out the manual hop', async () => {
    const message = await refusalOf(
      `await kovo.jar().fetch('/dir/go', JSON.parse('{"redirect":"follow"}'))`,
    )
    assert.match(message, /fetch refuses redirect: 'follow'/)
    assert.match(message, /redirect: 'manual'/)
    assert.match(message, /res\.headers\.get\('location'\)/)
    const hop = /hop custody: (.*?)\. Usage: /.exec(message)?.[1]
    assert.ok(hop, message)
    const { out, sent } = await explore(`const jar = kovo.jar(); const url = '/dir/go'\n${hop}`)
    assert.equal(out.ok, true, `the advised hop runs as printed: ${JSON.stringify(out.error)}`)
    assert.deepEqual(sent, ['/dir/go', '/dir/end'])
  })

  it('a kovo.sync arm refuses it and defers the hop until after the barrier', async () => {
    const message = await refusalOf(`const { owner, outsider } = kovo.users
await kovo.sync([() => owner.fetch('/dir/go', { redirect: 'follow' }), () => outsider.fetch('/x')])`)
    assert.match(message, /redirect: 'follow' is not allowed in a barrier arm/)
    assert.match(message, /exactly one request/)
    assert.match(message, /pass redirect: 'manual'.*location.*after kovo\.sync resolves/)
  })
})

describe('2. kovo.user on an id or slot this run does not have', () => {
  it('names the value, the real ids, the filled slots and a usable example', async () => {
    const roster =
      /known ids: alice, bob, anonymous; filled slots: owner = "alice", outsider = "bob", anon = "anonymous"\. /
    for (const [ref, problem] of [
      ['"missing-id"', /unknown persona id "missing-id";/],
      ['""', /unknown persona id "";/],
      ['7', /unknown persona id number;/],
      ['"admin"', /no persona of this run fills slot admin \(got "admin"\);/],
    ] as const) {
      const message = await refusalOf(`kovo.user(JSON.parse('${ref}'))`)
      assert.match(message, problem)
      assert.match(message, roster)
      assert.match(message, /Usage: const user = kovo\.user\("alice"\);/)
    }
  })

  it('an empty roster reads (none) and offers no invented id', () => {
    const user = kovoUserApi({ all: [] } as unknown as KovoUsers, new Set(), () => {})
    for (const ref of ['missing-id', 'owner']) {
      const { message, reasonCode } = misuseOf(() => user(ref))
      assert.equal(reasonCode, 'sandbox_api_misuse')
      assert.match(message, /known ids: \(none\); filled slots: \(none\)\. /)
      assert.doesNotMatch(message, /kovo\.user\("/)
    }
  })

  it('a reserved persona keeps its own code and counter', () => {
    const counters: string[] = []
    const users = { all: [{ id: 'alice' }] } as unknown as KovoUsers
    const user = kovoUserApi(users, new Set(['shared_s1']), n => void counters.push(n))
    const refused = misuseOf(() => user('shared_s1'))
    assert.equal(refused.reasonCode, 'persona_reserved_for_prove')
    assert.match(refused.message, /use a sendable explore persona: alice\. /)
    assert.deepEqual(counters, ['coding_prove.explore.reserved_persona_refused'])
    misuseOf(() => user('missing-id'))
    assert.equal(counters.length, 1, 'an unknown id is not a reserved-persona refusal')
  })
})

describe('3. a forged or edited mint handle', () => {
  const ok = '__KOVO_MINT_0123456789abcdef__'

  it('accepts verbatim handles, embedded or repeated', () => {
    assert.doesNotThrow(() => assertNoForgedMintHandle(`/x?a=${ok}&b=pre-${ok}-post`, 'url'))
  })

  it('quotes the offending token and its field', () => {
    for (const [text, token] of [
      [`/x?a=${ok}&b=__KOVO_MINT_canary__&c=1`, '__KOVO_MINT_canary__'],
      [`note ${ok.slice(0, -2)} then a__b`, ok.slice(0, -2)],
      ['{"n":"__KOVO_MINT_0123","m":"a__b"}', '__KOVO_MINT_0123'],
      [`v=${ok.replace('abcdef', 'ABCDEF')}`, '__KOVO_MINT_0123456789ABCDEF__'],
      ['__KOVO_MINT_', '__KOVO_MINT_'],
    ] as const) {
      const { message, reasonCode } = misuseOf(() => assertNoForgedMintHandle(text, 'a header'))
      assert.equal(reasonCode, 'sandbox_api_misuse')
      assert.ok(message.startsWith(`a header carries "${token}", a __KOVO_MINT_`), message)
      assert.ok(message.includes('__KOVO_MINT_<16+ hex>__'), message)
      assert.ok(message.includes("kovo.mint('victimCanary', { format: 'slug' })"), message)
    }
  })
})
