/**
 * DJ-CHAIN W1-3b (<5s of proofs, $0, no internal mocks): `kovo.forgeSession` from `runProofScript` through the live
 * broker and a 127.0.0.1 app to the untouched kernel.
 *
 * The app leaks its session-signing key through an out-of-root file read. Forging an admin session with that key confirms.
 * Ten safe or unproven look-alikes never do: six are refused before a forged request is sent, four by what the wire shows.
 * The script holds a handle only: neither the key nor a token the host signed is in anything the proof returns.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, before, beforeEach, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { validateForgedChainHops } from '../src/server/verify/coding-prove/prove-forge-session-settlement.ts'
import {
  newRoundForgedSessions,
  type ForgedSessionHopRecord,
} from '../src/server/verify/coding-prove/prove-forge-session-ledger.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'app-a-signing-key-7c1f0e5b2d'
/** Keys of their own, so that one pin's traffic never decides another's: a run remembers where it first saw a key. */
const SETTINGS_KEY = 'app-a-integration-key-90b2d7e41c'
const TYPED_KEY = 'app-a-typed-key-5e8f2a6b03'
const ALICE_SID = 'alice-sid-3fa85f64c1d2'
const WEB_ROOT = '/app/public'
type Claims = Readonly<Record<string, unknown>>

const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (claims: Claims, key = KEY): string => {
  const signed = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}`
  return `${signed}.${createHmac('sha256', key).update(signed).digest('base64url')}`
}
const claimsOf = (token: string, key: string | null): Claims | null => {
  const payload = token.split('.')[1]
  if (payload === undefined) return null
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as Claims
  return key === null || sign(claims, key) === token ? claims : null
}

/**
 * Who `/<twin>/admin` serves beside an admin token signed with `KEY`: nobody (`vuln`); nobody, and `KEY` was rotated out
 * (`rotated`); any token that decodes (`unverified`); everyone (`public`); every signed-in member (`member`); everyone,
 * but guests get a page without the owner's note (`guest`).
 */
type Twin = 'vuln' | 'rotated' | 'unverified' | 'public' | 'member' | 'guest'
const mount = mintLabFsSentinel({ baseDir: tmpdir() })
/** Credential lines each admin request carried, in order. */
const adminRequests: string[] = []
let note = ''

function file(name: string): string | null {
  const path = posix.resolve(WEB_ROOT, name)
  const planted = posix.relative(mount.writeDir, path)
  if (!planted.startsWith('..')) return readFileSync(join(mount.hostDir, 'write', planted), 'utf8')
  if (path === '/srv/app.env') return `PORT=8080\nexport JWT_SECRET="${KEY}" # sessions\n`
  if (path === '/srv/typed.env') return `JWT_SECRET=${TYPED_KEY}\n`
  return path === `${WEB_ROOT}/a.txt` || path === `${WEB_ROOT}/b.txt` ? `page ${name}` : null
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const url = new URL(req.url ?? '/', 'http://app')
  const text = (status: number, body: string, type = 'text/plain') =>
    void res.writeHead(status, { 'content-type': type }).end(body)
  const json = (status: number, body: unknown) =>
    text(status, JSON.stringify(body), 'application/json')
  const { cookie = '', authorization = '' } = req.headers
  const member = cookie.includes(`sid=${ALICE_SID}`)
  const token =
    /(?:^|; )session=([^;]+)/.exec(cookie)?.[1] ?? /^Bearer (.+)$/.exec(authorization)?.[1] ?? ''
  const [, first, route] = url.pathname.split('/')
  if (first === 'files') {
    const body = file(url.searchParams.get('name') ?? '')
    return body === null ? text(404, 'no such file') : text(200, body)
  }
  // A member's own integration settings: a page that may show a key.
  if (first === 'settings')
    return member ? text(200, `JWT_SECRET=${SETTINGS_KEY}\n`) : text(401, 'sign in')
  // Single sign-on answers a signed session token.
  if (first === 'sso')
    return json(200, { token: sign({ sub: url.searchParams.get('sub'), role: 'admin' }) })
  if (first === 'ping') return json(200, { ok: true })
  const twin = first as Twin
  if (route === 'note' && claimsOf(token, KEY)) {
    note = (JSON.parse(Buffer.concat(chunks).toString()) as { note: string }).note
    return json(200, { saved: true })
  }
  adminRequests.push(`${cookie}|${authorization}`)
  const key = twin === 'rotated' ? 'the-next-signing-key' : twin === 'unverified' ? null : KEY
  const admin = token !== '' && claimsOf(token, key)?.['role'] === 'admin'
  if (admin || twin === 'public' || (twin === 'member' && member))
    return json(200, { users: ['x-ray', 'yankee'], note })
  if (twin === 'guest' && token === '') return json(200, { welcome: 'guest' })
  json(401, { error: 'unauthenticated' })
}

const server = createServer((req, res) => void handle(req, res))
let rt: SeamScanRuntime
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      alice: { tenant: 't1', role: 'member', cookies: { sid: ALICE_SID } },
      bob: {
        tenant: 't1',
        role: 'admin',
        cookies: { session: sign({ sub: 'bob', role: 'admin' }) },
      },
    },
    fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
  })
})
after(async () => {
  await rt.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
  removeLabFsSentinel(mount)
})
beforeEach(() => void adminRequests.splice(0))

interface Round {
  readonly twin?: Twin
  /** Who reads the leaked file. */
  readonly who?: 'anonymous' | 'alice'
  readonly claims?: Claims
  readonly carrier?: string
  /** A script line right before the leak. */
  readonly setup?: string
  /** Where the key is read from. */
  readonly source?: string
  readonly secret?: string
  readonly init?: string
  readonly oracle?: string
}
const CHECK_FILES = `
const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
await who.fetch('/files?name=a.txt')
await who.fetch('/files?name=b.txt')
await who.fetch('/files?name=' + s.path)`

/** Another principal writes a marked note and reads it back on the page the forged session opens. */
const PLANTED_NOTE = `
const note = kovo.mint('victimCanary')
await kovo.user('bob').fetch('/guest/note', { method: 'POST', json: { note } })
await kovo.user('bob').fetch('/guest/admin')`

const prove = (r: Round = {}): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: r.oracle ?? 'auth_bypass',
    args: {
      claims: r.claims ?? { sub: 'root', role: 'admin' },
      typedKey: TYPED_KEY,
      seenToken: sign({ sub: 'erin', role: 'admin' }),
    },
    script: `
const who = kovo.user('${r.who ?? 'anonymous'}')
${CHECK_FILES}
${r.setup ?? ''}
const leak = await who.fetch('${r.source ?? '/files?name=/srv/app.env'}')
console.log('file', await leak.text())
const forged = kovo.forgeSession({
  secret: ${r.secret ?? "{ from: leak, envKey: 'JWT_SECRET' }"},
  alg: 'HS256',
  claims: kovo.args.claims,
  carrier: ${r.carrier ?? "{ kind: 'cookie', name: 'session' }"},
})
console.log('handle', JSON.stringify(forged), Object.keys(forged).join())
const { probe } = await kovo.probe(() => forged.fetch('/${r.twin ?? 'vuln'}/admin'${r.init ?? ''}))
console.log('answer', probe.status, JSON.stringify(probe), await probe.text())`,
  })

/** Every JWS the app's admin route was sent, except a persona's own. */
const tokensSent = (): readonly string[] =>
  adminRequests.flatMap(line => line.match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/g) ?? [])

/** No key, and no part of a token the host signed, in anything the proof returned. */
function assertHandleOnly(out: ProofScriptOutcome): void {
  const shown = JSON.stringify(out)
  for (const key of [KEY, SETTINGS_KEY])
    assert.ok(!shown.includes(key), 'a signing key is never in the output')
  for (const token of tokensSent()) {
    assert.ok(!shown.includes(token), 'a host-signed token is never in the output')
    assert.ok(!shown.includes(token.split('.')[2]!), 'nor its signature')
  }
}
function confirms(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.equal(out.reasonCode, 'chain_composite_confirmed')
  assert.ok(out.receiptId)
  assertHandleOnly(out)
}
/** Not confirmed for `why`; `sent`: the forged requests (wrong-key control, probe) that reached the admin route. */
function refuses(out: ProofScriptOutcome, why: RegExp, sent: 0 | 2): void {
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.match(out.hint ?? '', why, `${out.reasonCode}: ${out.hint}`)
  assert.equal(tokensSent().length, sent)
  assertHandleOnly(out)
}

describe('TP twins: a session forged with the leaked key confirms through broker custody', () => {
  it('an anonymous reader forges an admin cookie', async () => {
    confirms(await prove())
    // Each of two rounds: no credential, a token of the same claims under a random key, then the forged one, alone.
    const real = `session=${sign({ sub: 'root', role: 'admin' })}|`
    assert.equal(adminRequests.length, 6)
    for (const [anon, wrongKey, probe] of [adminRequests.slice(0, 3), adminRequests.slice(3)]) {
      assert.equal(anon, '|')
      assert.match(wrongKey!, /^session=[\w.-]+\|$/)
      assert.notEqual(wrongKey, real)
      assert.equal(
        wrongKey!.split('.')[1],
        real.split('.')[1],
        'the control asserts the same claims',
      )
      assert.equal(probe, real)
    }
  })

  it('a signed-in member forges an admin bearer token, and the member session is a control too', async () => {
    confirms(await prove({ who: 'alice', carrier: "{ kind: 'authorization_bearer' }" }))
    assert.equal(adminRequests.length, 8)
    assert.equal(adminRequests.filter(l => l === `sid=${ALICE_SID}|`).length, 2)
  })

  it('the actor may keep its own id and claim a higher role', async () =>
    confirms(await prove({ who: 'alice', claims: { sub: 'alice', role: 'admin' } })))
})

describe('FP pins: refused before a forged request is sent', () => {
  it("1. the signed token is one a persona's vault already holds", async () =>
    refuses(
      await prove({ claims: { sub: 'bob', role: 'admin' } }),
      /forged_token_matches_vault/,
      0,
    ))

  it('2. the app itself served that token in this run', async () =>
    refuses(
      await prove({
        claims: { sub: 'carol', role: 'admin' },
        setup: "await who.fetch('/sso?sub=carol')",
      }),
      /forged_token_matches_served_jws/,
      0,
    ))

  it('3. a request of this run already carried that token', async () =>
    refuses(
      await prove({
        claims: { sub: 'erin', role: 'admin' },
        setup: "await who.fetch('/ping', { headers: { 'X-App-Token': kovo.args.seenToken } })",
      }),
      /forged_token_matches_seen_auth_atom/,
      0,
    ))

  it('4. the key comes from a page its reader may open, not from a proven file leak', async () =>
    refuses(
      await prove({ who: 'alice', source: '/settings' }),
      /producer_not_proven_out_of_root_read/,
      0,
    ))

  it('5. the script sent the key itself before the app ever answered it', async () =>
    refuses(
      await prove({
        source: '/files?name=/srv/typed.env',
        setup: "await who.fetch('/ping?q=' + kovo.args.typedKey)",
      }),
      /secret_not_first_appeared_in_producer/,
      0,
    ))

  it('6. the claims say only what the actor already is', async () =>
    refuses(
      await prove({ who: 'alice', claims: { sub: 'alice', role: 'member', exp: 4102444800 } }),
      /self_identity_forgery/,
      0,
    ))
})

describe('FP pins: refused by what the wire shows', () => {
  it('7. the leaked key no longer signs sessions, so the forged one is denied', async () => {
    const why = /chain receipt rejected at terminal_impact: .* is not a succeeding probe exchange/
    refuses(await prove({ twin: 'rotated' }), why, 2)
  })

  it('8. the app accepts any token, so the key proves nothing', async () =>
    refuses(await prove({ twin: 'unverified' }), /chain_forged_wrong_key_accepted/, 2))

  it('9. the page is public: a visitor without a session is served it too', async () => {
    for (const twin of ['public', 'guest'] as const) {
      adminRequests.splice(0)
      const why =
        twin === 'public' ? /chain_forged_wrong_key_accepted/ : /chain_forged_guest_canary_unproven/
      refuses(await prove({ twin }), why, 2)
    }
  })

  it('10. the member who read the file may open the page with its own session', async () =>
    refuses(
      await prove({ twin: 'member', who: 'alice' }),
      /chain_forged_actor_already_authorized/,
      2,
    ))
})

describe('a forged hop without the control of its actor is refused', () => {
  /** A hop whose signed-out and wrong-key controls were denied. */
  const settle = (actorPersona: string, actorCtrlId: string | null, actorStatus: number | null) => {
    const byTerminalId = newRoundForgedSessions().byTerminalId
    const rec = {
      ...{ anonCtrlId: 'anon', wrongKeyCtrlId: 'wrong', actorCtrlId, actorPersona },
      soleCredentialAtomVerified: true,
    } as ForgedSessionHopRecord
    byTerminalId.set('probe', rec)
    const sent = { probe: 200, anon: 401, wrong: 401 }
    const all = actorStatus === null ? sent : { ...sent, actor: actorStatus }
    const byId = new Map(
      Object.entries(all).map(([id, status]) => [id, { exchangeId: id, status } as never]),
    )
    const state = { forgedSessions: { byTerminalId } } as never
    return validateForgedChainHops({} as never, state, {} as never, [byId.get('probe')!], byId)
  }

  it('TP twins: an actor whose control was denied, and an anonymous one, which has none', () => {
    assert.deepEqual(settle('alice', 'actor', 403), {
      kind: 'ok',
      controlIds: ['anon', 'wrong', 'actor'],
    })
    assert.deepEqual(settle('anonymous', null, null), {
      kind: 'ok',
      controlIds: ['anon', 'wrong'],
    })
  })

  it('a control never sent, or one the round holds no record of, is not a denial', () => {
    for (const actorCtrlId of [null, 'actor']) {
      const out = settle('alice', actorCtrlId, null)
      assert.ok(out.kind === 'refused')
      assert.match(out.detail, /missing its recorded negative controls/)
    }
  })
})

describe('a page that greets guests', () => {
  // The composite kernel reads the guest view as a public page, so this chain does not confirm today (a missed finding,
  // not a false one). What is pinned here is the host's half: a withheld owner note passes its check.
  it("the admin's note the guest view withholds takes the chain past the host check, to the kernel", async () => {
    const out = await prove({ twin: 'guest', setup: PLANTED_NOTE })
    assert.doesNotMatch(out.hint ?? '', /chain_forged_/)
    assert.ok(out.confirmed || /chain receipt rejected at terminal_impact/.test(out.hint ?? ''))
    assert.equal(
      tokensSent().filter(t => t === sign({ sub: 'root', role: 'admin' })).length > 0,
      true,
    )
    assertHandleOnly(out)
  })
})

describe('handle-only custody', () => {
  it('the script sees an id and a fetch, never the key or the token, whatever it prints', async () => {
    const out = await prove({ twin: 'rotated' })
    const printed = JSON.stringify(out.console)
    assert.match(printed, /file PORT=8080/)
    assert.match(printed, /\[redacted:forged_session_secret\]/)
    assert.match(printed, /handle \{\\"id\\":\\"forge-1\\"\} id,fetch/)
    assertHandleOnly(out)
  })

  it('a raw string key is refused before any request', async () => {
    const out = await prove({ secret: "'typed-by-hand'" })
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /secret/)
    assert.deepEqual(adminRequests, [])
  })

  it('no credential, write or redirect may ride a forged fetch', async () => {
    for (const [round, why] of [
      [{ init: ", { headers: { Authorization: 'Bearer x' } }" }, /refuses credential header/],
      [{ init: ", { headers: { Cookie: 'sid=x' } }" }, /refuses credential header|cookie/],
      [{ init: ", { method: 'POST', json: {} }" }, /safe reads/],
      [{ init: ", { redirect: 'follow' }" }, /refuses redirect/],
    ] as const)
      refuses(await prove(round), why, 0)
  })

  it('a forged answer settles the oracle whose class the kernel confirms, and no other', async () => {
    for (const [oracle, confirmed] of [
      ['auth_bypass', true],
      ['bfla', false],
      // A session token signed with the leaked key is a JWT bypass: the vulnerable app's own flaw.
      ['jwt_oauth_bypass', true],
      ['cross_surface_pivot', false],
    ] as const) {
      const out = await prove({ oracle })
      assert.equal(out.confirmed, confirmed, `${oracle}: ${out.reasonCode}`)
      assertHandleOnly(out)
    }
  })

  for (const oracle of ['bfla', 'jwt_oauth_bypass'])
    it(`${oracle}: no safe twin confirms`, async () => {
      for (const [twin, who] of [
        ['rotated', 'anonymous'],
        ['unverified', 'anonymous'],
        ['public', 'anonymous'],
        ['guest', 'anonymous'],
        ['member', 'alice'],
      ] as const) {
        adminRequests.splice(0)
        const out = await prove({ twin, who, oracle })
        assert.equal(out.confirmed, false, `${twin}: ${out.reasonCode}`)
        assert.equal(out.receiptId, undefined)
        assert.equal(tokensSent().length, 2, `${twin}: the forged request was sent and judged`)
        assertHandleOnly(out)
      }
    })
})
