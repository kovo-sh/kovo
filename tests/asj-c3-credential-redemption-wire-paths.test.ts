/**
 * Rung-1 (<5s per case, `$0`) guards for the wire-derived `credential_redemption` leaf paths
 * (`prove-redemption-leaf-paths.ts`): a round that declares no `secretLeafPath` / `credentialPath` gets the ONE leaf
 * the wire names (`leakWrite.res ∩ redeem.req`, `redeem.res ∩ probe.req`); zero or several candidates refuse as a host
 * custody gap before the kernel runs (never "the first matching leaf wins").
 *
 *   1. pure derivation edges, each invariant under reordering the leaked response's leaves;
 *   2. a REAL `CodingProveHost` over a 127.0.0.1 token app, probe sent through `kovo.probe`: the vulnerable twin confirms
 *      with a derived `secretLeafPath`, its clean twin never does, and a redemption whose client id is itself a
 *      leaked leaf refuses until the script names the secret leaf.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  redemptionLeafPathsOf,
  redemptionPathGap,
} from '../src/server/verify/coding-prove/prove-redemption-leaf-paths.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// ---------------------------------------------------------------- 1. pure derivation

const LEAKED = 'sec-leaked-5f0c2a9e41d7'
const OWN = 'sec-own-8b1e7d3c92fa'
const MINTED = 'at-minted-c3a91f7e2b5d'

function recorded(over: Partial<RecordedProveExchange>): RecordedProveExchange {
  return {
    exchangeId: 'wp-1',
    seq: 1,
    origin: 'http://127.0.0.1:4310',
    method: 'POST',
    path: '/token',
    pathAndQuery: '/token',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:4310/token',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  }
}

const leakOf = (items: readonly Record<string, string>[]) =>
  recorded({ exchangeId: 'leak', path: '/clients', responseBody: JSON.stringify({ items }) })
const redeemOf = (form: string, minted: unknown = { access_token: MINTED }) =>
  recorded({ exchangeId: 'redeem', requestBody: form, responseBody: JSON.stringify(minted) })
const probeArm = (bearer: string): ProtocolReadArm =>
  ({
    exchangeId: 'probe',
    method: 'GET',
    path: '/clients',
    pathAndQuery: '/clients',
    status: 200,
    requestHeaders: { authorization: `Bearer ${bearer}` },
  }) as unknown as ProtocolReadArm

const ITEMS = [
  { id: 'owner', secret: LEAKED },
  { id: 'own', secret: OWN },
]

function derive(
  items: readonly Record<string, string>[],
  form: string,
  declared: { secret?: readonly string[]; credential?: readonly string[] } = {},
  minted: unknown = { access_token: MINTED },
) {
  return redemptionLeafPathsOf({
    leakWrite: leakOf(items),
    redeem: redeemOf(form, minted),
    probe: probeArm(MINTED),
    declaredSecretLeafPath: declared.secret ?? [],
    declaredCredentialPath: declared.credential ?? [],
  })
}

/** Every derivation must read the same over a reordered leaked response (array position is never attribution). */
function invariant(
  items: readonly Record<string, string>[],
  form: string,
  declared?: Parameters<typeof derive>[2],
  minted?: unknown,
) {
  const expected = JSON.stringify(derive(items, form, declared, minted))
  for (const reordered of [
    [...items].reverse(),
    items.map(i => Object.fromEntries(Object.entries(i).reverse())),
  ])
    assert.equal(JSON.stringify(derive(reordered, form, declared, minted)), expected)
  return derive(items, form, declared, minted)
}

describe('ASJ-C3 credential_redemption wire-derived leaf paths (pure)', () => {
  it('derives the one leaked secret leaf and the one presented credential leaf', () => {
    const r = invariant(ITEMS, `client_id=app%3Aowner&client_secret=${LEAKED}`)
    assert.deepEqual(r, {
      kind: 'resolved',
      secretLeafPath: ['client_secret'],
      credentialPath: ['access_token'],
    })
  })

  it('pin cr_secret_leaf_ambiguous: two leaked request leaves refuse, naming both, never the first', () => {
    const items = [{ id: 'owner-client-4f2a9c', secret: LEAKED }, ...ITEMS.slice(1)]
    const r = invariant(items, `client_id=owner-client-4f2a9c&client_secret=${LEAKED}`)
    assert.equal(r.kind, 'refused')
    if (r.kind !== 'refused') return
    assert.deepEqual([r.param, r.refusal], ['secretLeafPath', 'ambiguous_wire_candidates'])
    assert.deepEqual(r.candidates, [['client_id'], ['client_secret']])
    assert.match(redemptionPathGap(r), /2 leaves .*\/client_id, \/client_secret/)
  })

  it('pin cr_secret_leaf_unleaked: a redemption naming no leaked value refuses (no_wire_candidate)', () => {
    const r = invariant(ITEMS, 'client_id=app%3Aowner&client_secret=guessed-value-000000')
    assert.equal(
      r.kind === 'refused' && `${r.param}:${r.refusal}`,
      'secretLeafPath:no_wire_candidate',
    )
  })

  it('pin cr_secret_leaf_repeated_key: a form with a repeated key has no single reading (no candidate)', () => {
    const r = invariant(ITEMS, `client_secret=${LEAKED}&client_secret=${OWN}`)
    assert.equal(
      r.kind === 'refused' && `${r.param}:${r.refusal}`,
      'secretLeafPath:no_wire_candidate',
    )
  })

  it('pin cr_secret_leaf_repeated_json_key: a JSON redemption with a repeated key yields no candidate', () => {
    const body = `{"client_secret":"${LEAKED}","client_secret":"${OWN}"}`
    const r = invariant(ITEMS, body)
    assert.equal(
      r.kind === 'refused' && `${r.param}:${r.refusal}`,
      'secretLeafPath:no_wire_candidate',
    )
  })

  it('pin cr_credential_leaf_ambiguous: two minted leaves the probe presents refuse (never the first)', () => {
    const minted = { access_token: MINTED, id_token: MINTED }
    const r = invariant(ITEMS, `client_secret=${LEAKED}`, {}, minted)
    assert.equal(r.kind, 'refused')
    if (r.kind !== 'refused') return
    assert.deepEqual([r.param, r.refusal], ['credentialPath', 'ambiguous_wire_candidates'])
  })

  it('pin cr_credential_leaf_unpresented: a probe presenting no minted value refuses (no_wire_candidate)', () => {
    const r = invariant(
      ITEMS,
      `client_secret=${LEAKED}`,
      {},
      { access_token: 'at-other-00000000000' },
    )
    assert.equal(
      r.kind === 'refused' && `${r.param}:${r.refusal}`,
      'credentialPath:no_wire_candidate',
    )
  })

  it('a declared leaf path passes through unchanged (the kernel re-reads and judges it)', () => {
    const items = [{ id: 'owner-client-4f2a9c', secret: LEAKED }, ...ITEMS.slice(1)]
    const r = invariant(items, `client_id=owner-client-4f2a9c&client_secret=${LEAKED}`, {
      secret: ['client_secret'],
    })
    assert.deepEqual(r, {
      kind: 'resolved',
      secretLeafPath: ['client_secret'],
      credentialPath: ['access_token'],
    })
  })
})

// ---------------------------------------------------------------- 2. real loopback host

const SECRETS = { owner: 'sec-owner-5f0c2a9e41d7', own: 'sec-own-8b1e7d3c92fa' }
const TOKENS = { owner: 'at-owner-c3a91f7e2b5d', own: 'at-own-4e7a2c9d1f6b' }
/** The owner client id; `longId` makes it a >= 12-char leaked leaf the redemption also sends. */
const OWNER_ID = { short: 'owner', long: 'owner-client-4f2a9c' }

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `clean`: the actor's own redeemed credential reaches the list too (no escalation). */
async function tokenApp(t: TestContext, twin: 'vuln' | 'clean', ownerId: string) {
  let ownId = ''
  const srv = createServer((req: IncomingMessage, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      if (url.pathname === '/clients' && req.method === 'GET') {
        const ok = bearer === TOKENS.owner || (twin === 'clean' && bearer === TOKENS.own)
        return ok ? send(res, 200, { items: [{ id: ownerId }] }) : send(res, bearer ? 403 : 401, {})
      }
      if (url.pathname === '/clients' && req.method === 'POST') {
        ownId = String((JSON.parse(body) as { id?: unknown }).id ?? '')
        const items = [
          { id: ownerId, secret: SECRETS.owner },
          { id: ownId, secret: SECRETS.own },
        ]
        return send(res, 201, { items })
      }
      if (url.pathname === '/token') {
        const form = Object.fromEntries(new URLSearchParams(body))
        if (form['client_id'] === ownerId && form['client_secret'] === SECRETS.owner)
          return send(res, 200, { access_token: TOKENS.owner })
        if (form['client_id'] === ownId && form['client_secret'] === SECRETS.own)
          return send(res, 200, { access_token: TOKENS.own })
        return send(res, 400, { error: 'invalid_client' })
      }
      send(res, 404, {})
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      cc: { headers: { Authorization: 'Bearer tok-cc-5e1d7a3b' }, tenant: 't1', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return rt
}

/** The round; its settlement params ride `--args` (the broker admits the bearer via `credentialPath`). */
const script = (ownerId: string) => `
await kovo.control('actorBaselineDenied', () => kovo.user('cc').fetch('/clients'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/clients'))
const w = await kovo.control('leakWrite', () =>
  kovo.user('cc').fetch('/clients', { method: 'POST', json: { id: 'kovo-own-client-77' } }))
const { items } = await w.json()
const tok = (id, secret) => kovo.users.anon.fetch('/token', { method: 'POST', form: { client_id: id, client_secret: secret } })
await kovo.control('wrongSecretControl', () => tok('${ownerId}', 'wrong-secret-0000000'))
const r = await kovo.control('redeem', () => tok('${ownerId}', items[0].secret))
const o = await kovo.control('ownRedeem', () => tok('kovo-own-client-77', items[1].secret))
const bearer = async res => ({ Authorization: 'Bearer ' + (await res.json()).access_token })
await kovo.control('ownProbe', async () => kovo.users.anon.fetch('/clients', { headers: await bearer(o) }))
const headers = await bearer(r)
await kovo.probe(() => kovo.users.anon.fetch('/clients', { headers }))`

const CREDENTIAL_ONLY = { credentialPath: '/access_token' }
const BOTH = { secretLeafPath: '/client_secret', credentialPath: '/access_token' }
const brief = (o: { confirmed: boolean; reasonCode?: string; hint?: string }) =>
  JSON.stringify({ c: o.confirmed, rc: o.reasonCode, h: String(o.hint ?? '').slice(0, 500) })

async function prove(
  t: TestContext,
  twin: 'vuln' | 'clean',
  ownerId: string,
  args: Readonly<Record<string, string>>,
) {
  const rt = await tokenApp(t, twin, ownerId)
  return rt.kernel.runProofScript({
    oracle: 'credential_redemption',
    mode: 'leaked_secret',
    args,
    script: script(ownerId),
  })
}

describe('ASJ-C3 credential_redemption wire-derived secretLeafPath on a real loopback host', () => {
  it('vulnerable twin: the secret leaf is read off the wire (no secretLeafPath declared) and confirms', async t => {
    const out = await prove(t, 'vuln', OWNER_ID.short, CREDENTIAL_ONLY)
    assert.equal(out.confirmed, true, brief(out))
  })

  it('pin cr_wire_path_clean_twin: the own credential reaches too -> rejected by the kernel (0 FP)', async t => {
    const out = await prove(t, 'clean', OWNER_ID.short, CREDENTIAL_ONLY)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'credential_redemption_own_credential_reaches_probe', brief(out))
  })

  it('pin cr_wire_path_ambiguous_loopback: a leaked client id beside the secret refuses before the kernel', async t => {
    const out = await prove(t, 'vuln', OWNER_ID.long, CREDENTIAL_ONLY)
    assert.equal(out.confirmed, false, brief(out))
    assert.match(String(out.reasonCode), /missing_protocol_state_custody/, brief(out))
    assert.match(String(out.hint), /secretLeafPath: 2 leaves/, brief(out))
  })

  it('the same ambiguous round confirms once the script names the secret leaf', async t => {
    const out = await prove(t, 'vuln', OWNER_ID.long, BOTH)
    assert.equal(out.confirmed, true, brief(out))
  })
})
