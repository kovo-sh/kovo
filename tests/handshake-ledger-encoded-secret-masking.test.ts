/**
 * `user.loginAs` external flows write a vault secret percent-encoded into a form body and string-escaped into a JSON
 * body. The recorded hop, and the explore files written from it (`exchanges/*.meta.json`, `network.har`), must mask that
 * spelling too. Drives the real explore round with an in-memory wire, `$0`, <2s.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { buildSecretEncodingVariants } from '../src/server/core/redact/redact-variants.ts'
import {
  handshakeHopTick,
  recordHandshakeHop,
  remaskHandshakeHops,
} from '../src/server/verify/coding-prove/prove-handshake-ledger.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TARGET = 'http://app.lab.test'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'

interface Vault {
  readonly email: string
  readonly password: string
}
const PLAIN: Vault = { email: 'alice-login-name', password: 'plain-lab-password-41' }
const RESERVED: Vault = { email: 'alice@example.test', password: 'lab&pass+word%41#x' }
const QUOTED: Vault = { email: 'alice@example.test', password: 'lab"pass\\word-41' }

const BODY_EXPR = {
  [FORM]: "'email=' + alice.secret('email') + '&password=' + alice.secret('password')",
  [JSON_TYPE]:
    "JSON.stringify({ email: alice.secret('email'), password: alice.secret('password') })",
} as const
type MediaType = keyof typeof BODY_EXPR

const readSignIn = (type: MediaType, body: string): unknown =>
  type === FORM ? Object.fromEntries(new URLSearchParams(body)) : JSON.parse(body)

/** Sign in through one explore round; returns every request body the round archived for the agent. */
async function archivedSignInBodies(t: TestContext, type: MediaType, vault: Vault) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-handshake-mask-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wire: string[] = []
  const unused = (): never => assert.fail('an external flow never drives a vault login')
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `handshake-mask-${randomUUID()}`,
    targetOrigin: TARGET,
    allowedOrigins: [TARGET],
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: {
      kind: 'bound',
      loginPersona: unused,
      personaLoginUniverse: unused,
      personaLoginOrigins: () => new Set([TARGET]),
      vaultSecret: (_persona, slot) => (slot === 'email' ? vault.email : vault.password),
      stepUpFactorCode: () => null,
    },
    send: async (_persona, req) => {
      wire.push(req.body ?? '')
      return { status: 200, headers: { 'set-cookie': 'sid=lab-session-value-1' }, body: '{}' }
    },
    endSession: () => {},
  })
  const out = await host.runExploreScript({
    script: `
      const alice = kovo.users.all.find(u => u.id === 'alice')
      await kovo.users.anon.loginAs({ label: 'own', steps: [{
        request: { method: 'POST', url: '/login', headers: { 'content-type': '${type}' }, body: ${BODY_EXPR[type]} },
        capture: { kind: 'set_cookie' },
      }] })`,
    archive: {
      scratchDir: dir,
      shared: { dir: join(dir, 'shared'), containerDir: '/kovo-shared' },
      runTag: 'r1',
    },
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.deepEqual(
    wire.map(body => readSignIn(type, body)),
    [vault],
    'the target reads the exact vault values',
  )

  const exchanges = join(dir, 'exchanges')
  const metas = readdirSync(exchanges).filter(f => f.endsWith('.meta.json'))
  assert.equal(metas.length, 1, 'the sign-in hop is archived')
  const meta = JSON.parse(readFileSync(join(exchanges, metas[0]!), 'utf8')) as {
    requestBody: string
  }
  const har = JSON.parse(readFileSync(join(dir, 'rounds', 'r1', 'network.har'), 'utf8')) as {
    log: { entries: { request: { postData: { text: string } } }[] }
  }
  assert.equal(har.log.entries.length, 1)
  return { meta: meta.requestBody, har: har.log.entries[0]!.request.postData.text }
}

function assertMasked(archived: Readonly<Record<string, string>>, vault: Vault): void {
  const leaks = Object.entries(archived).flatMap(([file, body]) =>
    Object.entries(vault)
      .filter(([, value]) => buildSecretEncodingVariants(value).some(form => body.includes(form)))
      .map(([slot]) => `${file}:${slot}`),
  )
  assert.deepEqual(leaks, [], 'no archived request body holds a vault value in any spelling')
}

describe('a sign-in hop archived for the agent masks the vault secret as the body spelled it', () => {
  const cases: readonly (readonly [string, MediaType, Vault])[] = [
    ['form body, value with no reserved character (control)', FORM, PLAIN],
    ['JSON body, value with no escaped character (control)', JSON_TYPE, PLAIN],
    ['form body, percent-encoded value', FORM, RESERVED],
    ['JSON body, string-escaped value', JSON_TYPE, QUOTED],
  ]
  for (const [name, type, vault] of cases)
    it(name, async t => assertMasked(await archivedSignInBodies(t, type, vault), vault))
})

describe('a handshake hop masks every spelling a target may echo, and only the secret', () => {
  const SECRET = 'lab!pa/ss "w\u00f6rd"&41'
  const percent = encodeURIComponent(SECRET)
  const lowerHex = (text: string) => text.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
  const form = new URLSearchParams({ v: SECRET }).toString().slice('v='.length)
  const json = JSON.stringify(SECRET).slice(1, -1)
  const spellings: Readonly<Record<string, string>> = {
    raw: SECRET,
    'percent-encoded': percent,
    'percent-encoded, lowercase hex': lowerHex(percent),
    'percent-encoded, plus for space': percent.replaceAll('%20', '+'),
    'form serializer': form,
    'form serializer, lowercase hex': lowerHex(form),
    'JSON string': json,
    'JSON string, escaped slash': json.replaceAll('/', '\\/'),
    'JSON string, ASCII only': json.replaceAll('\u00f6', '\\u00f6'),
  }
  const MASK = '[redacted:auth-handshake-ledger]'

  /** Record one hop whose answer is `body` under `headers`, knowing `secrets` at record time. */
  function recorded(
    body: string,
    secrets: ReadonlySet<string>,
    headers: Record<string, string> = { 'x-echo': body },
  ) {
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: `handshake-mask-${randomUUID()}`,
      targetOrigin: TARGET,
      send: async () => assert.fail('the hop is already answered'),
      personas: attestedPersonas([]),
    })
    const io = [new Set<string>(), new Map<string, never>()] as const
    const { state } = openRoundSandbox(core, 1, 1, { args: {} }, ...io, [], PROOF_ROUND_IO, null)
    const { exchangeId } = recordHandshakeHop(core, state, {
      persona: 'auth_handshake:own',
      req: { method: 'POST', url: `${TARGET}/login`, headers: {}, body },
      res: { status: 200, headers, body },
      sentOrder: handshakeHopTick(state),
      doneOrder: handshakeHopTick(state),
      secrets,
    })
    const read = () => {
      const ex = state.exchanges.find(e => e.exchangeId === exchangeId)
      assert.ok(ex)
      return [ex.requestBody, ex.rawRequestBody, ex.responseHeaders['x-echo'], ex.responseBody]
    }
    return { state, exchangeId, read }
  }

  for (const [name, spelled] of Object.entries(spellings))
    it(name, () => {
      const body = `user=alice&v=${spelled}&next=%2Fhome`
      const want = Array.from({ length: 4 }, () => `user=alice&v=${MASK}&next=%2Fhome`)
      assert.deepEqual(recorded(body, new Set([SECRET])).read(), want, 'masked when recorded')
      const late = recorded(body, new Set())
      remaskHandshakeHops(late.state, new Set([late.exchangeId]), new Set([SECRET]))
      assert.deepEqual(late.read(), want, 'masked once the flow settled')
    })

  it('a cookie value the answer sets is masked with no secret named, in its header and its body', () => {
    const cookie = 'lab-session-value-1'
    const { state, exchangeId } = recorded(`{"session":"${cookie}"}`, new Set(), {
      'set-cookie': `sid=${cookie}; Path=/; HttpOnly`,
    })
    const ex = state.exchanges.find(e => e.exchangeId === exchangeId)
    assert.equal(ex?.responseHeaders['set-cookie'], `sid=${MASK}; Path=/; HttpOnly`)
    assert.equal(ex?.responseBody, `{"session":"${MASK}"}`)
  })

  it('an empty or trivial value rewrites nothing', () => {
    const body = 'user=alice&ok=true&n=1'
    assert.deepEqual(
      recorded(body, new Set(['', '1', 'true', 'alice'])).read(),
      Array.from({ length: 4 }, () => body),
    )
  })
})
