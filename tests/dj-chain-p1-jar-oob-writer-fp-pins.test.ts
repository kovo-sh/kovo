/**
 * Who wrote a carrier sent on a `kovo.jar({ bearer, from })` (`mintedJarOobWriterPrivilegeOf`), over the production host:
 * real broker egress and custody, canary broker, prove host and kernel, against one loopback app.
 *
 * The app has a blind URL tester and two ways to get a token: `POST /tokens` mints one for the caller's session, and
 * `POST /login` mints one for the account its body names, whoever asks. The jar's hop travels as `anonymous`, so the
 * host names its writer from the mint alone. One positive case, and the clean twins that must never confirm:
 *   1. an admin's token keeps the admin's privilege;
 *   2. a member who posts an admin's login holds an admin's token: an anonymous caller gets one too;
 *   3. another credential beside the token, or a mint sent on a cookie its jar picked up, attests no writer.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  mintedJarOobWriterPrivilegeOf,
  writerPrivilegeOf,
} from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { attributeHostPersonaHop } from '../src/server/verify/coding-prove/prove-host-persona-attribution.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const CONFIRMED = 'coding_prove.oob.causal.confirmed.internal_imds_boundary'
const UNATTESTED = 'oob_internal_writer_unattested'

const persona = (id: string, role: 'admin' | 'member'): SeamScanPersonaWire => ({
  headers: { authorization: `Bearer ${id}-session-token` },
  ...{ tenant: 'tenant-a', role, privilege: role },
})
const PERSONAS = { root: persona('root', 'admin'), mel: persona('mel', 'member') }

interface AppOptions {
  /** What `POST /tokens` answers a caller with no session. */
  readonly anonymousMint?: 401 | 403
}

async function startApp(t: TestContext, { anonymousMint = 401 }: AppOptions): Promise<string> {
  const sessions = new Set(Object.keys(PERSONAS).map(id => `${id}-session-token`))
  let issued = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = JSON.parse(raw || '{}') as { url?: unknown }
    const send = (status: number, json: unknown, headers: Record<string, string> = {}): void => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(json))
    }
    const issue = (): string => {
      const token = `issued-${String(++issued).padStart(4, '0')}-9f27c1d84b6e`
      sessions.add(token)
      return token
    }
    if (req.url === '/login') return send(200, { token: issue() })
    if (req.url === '/visit') return send(200, {}, { 'set-cookie': `sid=${issue()}; Path=/` })
    const bearer = req.headers.authorization?.replace(/^Bearer /, '') ?? ''
    const signedIn = sessions.has(bearer)
    if (req.url === '/tokens')
      return signedIn ? send(201, { token: issue() }) : send(anonymousMint, { error: 'refused' })
    if (!signedIn) return send(401, { error: 'unauthenticated' })
    const url = String(body.url ?? '')
    if (/^https?:\/\//.test(url)) {
      // The kernel window opens strictly after the probe's send millisecond.
      await new Promise(resolve => setTimeout(resolve, 5))
      // The inert control's `.invalid` host never resolves: a blind tester swallows that failure.
      await fetch(url, { signal: AbortSignal.timeout(2_000) }).then(
        r => r.text(),
        () => '',
      )
    }
    send(202, { queued: true })
  })
  return origin
}

let broker: CanaryBroker
before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

const MINT = "fetch('/tokens', { method: 'POST', json: { name: 'ci' } })"
const LOGIN =
  "fetch('/login', { method: 'POST', json: { user: 'root', password: 'known-to-mel' } })"

interface Round extends AppOptions {
  readonly minter: 'root' | 'mel'
  readonly mint?: string
  /** Sends the mint once more with no credential. */
  readonly anonymousReplay?: boolean
  readonly beforeMint?: string
  readonly beforeCarriers?: string
}

async function prove(t: TestContext, r: Round) {
  const mint = r.mint ?? MINT
  const target = await startApp(t, r)
  const rt = await createSeamScanRuntime({ target, personas: PERSONAS, canaryBroker: broker })
  try {
    const out = await rt.kernel.runProofScript({
      oracle: 'oob_custody',
      script: `
        ${r.beforeMint ?? ''}
        ${r.anonymousReplay === false ? '' : `await kovo.user('anonymous').${mint}`}
        const mint = await kovo.user('${r.minter}').${mint}
        const jar = kovo.jar({ bearer: '/token', from: mint })
        ${r.beforeCarriers ?? ''}
        const send = url => jar.fetch('/api/url-test', { method: 'POST', json: { url } })
        await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
        await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'imds' })))`,
    })
    return { out, why: `${out.reasonCode}: ${out.hint}`, confirmed: rt.counters()[CONFIRMED] ?? 0 }
  } finally {
    await rt.dispose()
  }
}

describe('the writer of a carrier sent on a minted-token jar (production host, loopback)', () => {
  it("TP: a token only the member's session can mint keeps the member's privilege, and confirms", async t => {
    const { out, why, confirmed } = await prove(t, { minter: 'mel' })
    assert.equal(out.confirmed, true, why)
    assert.ok(confirmed > 0, why)
  })

  // `replay`: the hint asks for the anonymous replay. `silent`: a replay would not name this writer.
  const rejects: readonly (readonly [string, string, 'replay' | 'silent', Round])[] = [
    [
      'trap 1: an admin minted the token',
      'oob_internal_writer_privileged',
      'silent',
      { minter: 'root' },
    ],
    [
      "trap 2: a member posted an admin's login",
      UNATTESTED,
      'replay',
      { minter: 'mel', mint: LOGIN },
    ],
    [
      'trap 3: a cookie rides beside the token',
      UNATTESTED,
      'silent',
      { minter: 'mel', beforeCarriers: "await jar.fetch('/visit')" },
    ],
    [
      'no anonymous replay was recorded',
      UNATTESTED,
      'replay',
      { minter: 'mel', anonymousReplay: false },
    ],
    [
      'the anonymous replay got a 403, which may be about a missing anti-forgery cookie',
      UNATTESTED,
      'replay',
      { minter: 'mel', anonymousMint: 403 },
    ],
  ]
  for (const [name, reason, guidance, round] of rejects)
    it(`FP: ${name}`, async t => {
      const { out, why, confirmed } = await prove(t, round)
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, reason, why)
      assert.equal(confirmed, 0)
      const asked =
        /send the identical mint request once as kovo\.user\('anonymous'\)\. Only a 401 counts\./
      if (guidance === 'replay') assert.match(out.hint ?? '', asked)
      else assert.doesNotMatch(out.hint ?? '', asked)
    })
})

const ORIGIN = 'http://127.0.0.1:4999'
const hmac = (s: string) => s as WireBindingHmac
const atom = (name: string, value: string): WireCredentialAtom => ({
  ...{ carrier: name === 'authorization' ? 'header' : 'cookie', name },
  ...{ valueHmac: hmac(value), jwsCustody: 'non_jws' },
})
const custodyOf = (
  atoms: readonly WireCredentialAtom[],
  hostPersonaBinding: HostWireAuthCustody['hostPersonaBinding'] = { kind: 'unbound' },
): HostWireAuthCustody => ({
  ...{ wireCredentialAtoms: atoms, setCookieTransitions: [], livenessAblatedAtomHmac: null },
  ...{ hostPersonaBinding, vaultSecretAbsent: true },
})
const VAULT = atom('authorization', 'vault')
const TOKEN = atom('authorization', 'token')
const MEL = { kind: 'persona', personaHandle: 'mel', atomHmacs: [VAULT.valueHmac] } as const

interface Hops {
  readonly minter?: 'viewer' | 'member' | 'admin' | 'owner' | null
  readonly source?: WireCredentialProvenance['source']
  readonly mintCustody?: HostWireAuthCustody
  readonly carried?: readonly WireCredentialAtom[]
  readonly refused?: boolean
}

/** The writer the host names for one jar hop of a recorded mint, each premise set by hand. */
function writerOf(h: Hops) {
  const factLog = new HostFactLog({ runId: 'run-jar-writer' })
  const hop = { origin: ORIGIN, method: 'POST', requestHeaders: {}, rawRequestBody: '{}' }
  const source = h.source ?? 'persona_vault'
  factLog.recordExchange({
    ...{ ...hop, exchangeId: 'ex-mint', seq: 1, pathAndQuery: '/tokens', status: 201 },
    ...{ actor: 'mel', actorPrivilege: h.minter === undefined ? 'member' : h.minter },
    wireCredentialProvenance: {
      ...{ authenticated: true, source, sources: ['persona_vault'], personaHandle: 'mel' },
      ...{ session: null, headerNames: ['authorization'], cookieNames: [], vaultCookieNames: [] },
      ...{ jarCookieNames: [], vaultHeaderNames: ['authorization'], callerAuthHeaderNames: [] },
      authMutated: false,
    },
    wireAuthCustody: h.mintCustody ?? custodyOf([VAULT], MEL),
  })
  const fact = factLog.recordExchange({
    ...{ ...hop, exchangeId: 'ex-jar', seq: 2, pathAndQuery: '/api/url-test', status: 202 },
    ...{ actor: null, wireAuthCustody: custodyOf(h.carried ?? [TOKEN]) },
  })
  const attributed = attributeHostPersonaHop(
    { kind: 'recorded', factLog, recordedIds: new Set(['ex-mint', 'ex-jar']) },
    { method: 'POST', url: `${ORIGIN}/api/url-test` },
    { status: 202, headers: { 'x-kovo-exchange-id': 'ex-jar' }, body: '' } as Parameters<
      typeof attributeHostPersonaHop
    >[2],
    {
      persona: 'jar-1',
      incarnation: {
        ...{ tenant: null, role: null, fingerprint: 'fp', creationSeq: 1, previous: null },
        mintedBearer: {
          ...{ kind: 'minted_bearer', mintExchangeId: 'ex-mint', mintActorPersona: 'mel' },
          ...{ tokenHmac: TOKEN.valueHmac, sanitizedJwtClaims: null },
        },
      },
    } as unknown as Parameters<typeof attributeHostPersonaHop>[3],
  )
  assert.equal(attributed, true)
  assert.equal(writerPrivilegeOf(fact), null, 'the hop itself has no privilege stamp')
  return mintedJarOobWriterPrivilegeOf(fact, factLog, id => {
    assert.equal(id, 'ex-mint')
    return h.refused ?? true
  })
}

describe('mintedJarOobWriterPrivilegeOf: each premise alone decides', () => {
  it('a viewer or member is inherited only from a mint that refused an anonymous caller', () => {
    for (const minter of ['viewer', 'member'] as const) {
      assert.equal(writerOf({ minter }), minter)
      assert.equal(writerOf({ minter, refused: false }), null)
    }
  })

  it('an admin or owner is always named, whatever the mint answers an anonymous caller', () => {
    for (const minter of ['admin', 'owner'] as const)
      for (const refused of [true, false]) assert.equal(writerOf({ minter, refused }), minter)
  })

  it('any credential but the one token, or none, attests no writer', () => {
    assert.equal(writerOf({ carried: [TOKEN, atom('sid', 'other')] }), null)
    assert.equal(writerOf({ carried: [atom('authorization', 'other')] }), null)
    assert.equal(writerOf({ carried: [] }), null)
  })

  it('a mint off the vault attests no writer', () => {
    assert.equal(writerOf({ minter: null }), null)
    assert.equal(writerOf({ source: 'session_jar' }), null)
    assert.equal(writerOf({ mintCustody: custodyOf([VAULT]) }), null)
  })

  it("a cookie the minter's jar picked up may be another account's session, unless it is a proven renewal", () => {
    const sid = atom('sid', 'picked-up')
    const source = 'persona_and_jar'
    assert.equal(writerOf({ source, mintCustody: custodyOf([VAULT, sid], MEL) }), null)
    const companionRenewal = {
      ...{ atomHmacs: [sid.valueHmac], rootHmacs: [hmac('root')], jarId: hmac('jar') },
      cookieScopes: ['["sid","/",""]'],
    }
    const renewed = custodyOf([VAULT, sid], { ...MEL, companionRenewal })
    assert.equal(writerOf({ source, mintCustody: renewed }), 'member')
  })
})
