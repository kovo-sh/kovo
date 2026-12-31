/**
 * Proof (rung 1, <5s, loopback only): who minted a token that a signed-in `kovo.jar()` asked for.
 *
 * A script signs a jar in with user `a`'s own password (`a.secret('secret')`), lets that jar create an API token, and opens a
 * second jar on the token. The token is `a`'s own, so the reviewer must never read that an anonymous party minted it.
 *
 *   CLEAN  a sound app: only `a` signs in as `a`, and the token does what `a` may do;
 *   TP     the vulnerable twin: a guest session, opened with no secret, mints a token that writes `a`'s item.
 *
 * Everything runs the production prove host, the broker, the sealed capsule and the review intake over a loopback app.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ITEM = '/api/v1/items/42'
const TOKENS = '/api/v1/tokens'
const VAULT = 'vault-credential-a-7f3a91'
const VAULT_B = 'vault-credential-b-2c8e55'

type Account = 'a' | 'b' | 'guest'
/** Who signs the jar in: `a` with its password, or a guest with no secret at all. */
type JarOwner = Exclude<Account, 'b'>

/** `a` owns item 42. Sessions and tokens act as the account that opened them; only the `missing` build skips the owner check. */
async function startApp(t: TestContext, ownerCheck: 'enforced' | 'missing'): Promise<string> {
  const accounts = new Map<string, Account>([
    [VAULT, 'a'],
    [VAULT_B, 'b'],
  ])
  let title = 'first'
  let issued = 0
  const issue = (kind: string, account: Account): string => {
    const value = `${kind}-value-${String(++issued).padStart(4, '0')}-9f27c1d8`
    accounts.set(value, account)
    return value
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const signIn = (account: Account): void =>
        send(200, { ok: true }, { 'set-cookie': `sid=${issue('session', account)}; Path=/` })
      const body = raw === '' ? {} : (JSON.parse(raw) as Record<string, unknown>)
      const route = `${req.method} ${req.url}`
      if (route === 'POST /login')
        return body['password'] === VAULT ? signIn('a') : send(401, { error: 'bad_password' })
      if (route === 'POST /guest') return signIn('guest')
      const bearer = req.headers.authorization?.replace(/^Bearer /, '')
      const session = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const account = accounts.get(bearer ?? session ?? '')
      if (account === undefined) return send(401, { error: 'unauthenticated' })
      if (route === `POST ${TOKENS}`) return send(201, { token: issue('token', account) })
      if (req.url !== ITEM) return send(404, { error: 'not_found' })
      if (ownerCheck === 'enforced' && account !== 'a') return send(403, { error: 'forbidden' })
      if (req.method === 'PATCH') {
        title = String(body['title'])
        return send(200, { ok: true })
      }
      return send(200, { id: 42, title })
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

const SIGN_IN = {
  a: "await j.fetch('/login', { method: 'POST', json: { password: a.secret('secret') } })",
  guest: "await j.fetch('/guest', { method: 'POST', json: {} })",
} satisfies Record<JarOwner, string>

/** One round: a jar signs in as `account`, mints a token, and a jar on that token writes `a`'s item. */
async function round(
  t: TestContext,
  ownerCheck: 'enforced' | 'missing',
  account: JarOwner,
  oracle = 'intra_tenant_rbac',
) {
  const target = await startApp(t, ownerCheck)
  const personaOf = (secret: string, tenant: string) => ({
    headers: { authorization: `Bearer ${secret}` },
    ...{ tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: { a: personaOf(VAULT, 'org-a'), b: personaOf(VAULT_B, 'org-b') } },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle,
    script: `const a = kovo.users.all.find(u => u.id === 'a')
const j = kovo.jar()
console.log('sign-in', (${SIGN_IN[account]}).status)
const mint = await j.fetch('${TOKENS}', { method: 'POST', json: {} })
console.log('mint', mint.status)
const open = () => {
  try { return kovo.jar({ bearer: '/token', from: mint }) }
  catch (err) { console.log('refused', err.message); throw err }
}
const api = open()
console.log('opened')
const title = kovo.mint('mutationCanary')
await kovo.probe(() => api.fetch('${ITEM}', { method: 'PATCH', json: { title } }), {
  observe: () => a.fetch('${ITEM}'),
})`,
  })
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const capsules = host.storage.listKernelInputSnapshots(runId).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'every sealed capsule reads back')
    return read.snapshot
  })
  reader.dispose()
  const lines = (out.console?.round1 ?? []).join('\n')
  return { out, lines, capsules, why: JSON.stringify({ lines, out: { ...out, timeline: [] } }) }
}

const probeOf = (s: KernelInputSnapshotV1) => s.facts.find(f => f.exchangeId === s.claims.probe)

/** What the review intake does with the lead the round left. */
function intakeOf(s: KernelInputSnapshotV1): ReviewIntake {
  const probe = probeOf(s)
  assert.ok(probe)
  const lead = {
    ...{ id: 'lead-1', origin: probe.origin, method: 'PATCH', pathTemplate: '/api/v1/items/{id}' },
    ...{ operationKey: 'PATCH /api/v1/items/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'effect_policy_open', admitClass: 'premise_gap', kisSnapshotId: 'kis-0' },
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}

/** The case files of every lead of the round that the intake hands to the reviewer. */
const caseFilesOf = (capsules: readonly KernelInputSnapshotV1[]): readonly string[] =>
  capsules.flatMap(s => {
    const entry = intakeOf(s)
    return entry.kind === 'review' ? [projectDefenseCaseFile(entry.case.doc)] : []
  })

const ANONYMOUS_MINT = /minted credential \(host-attested\): .* by persona=anonymous /

describe('a token minted on a jar that signed in earlier', () => {
  test("CLEAN: a's own token is never stated as minted by an anonymous party", async t => {
    const { lines, capsules, why } = await round(t, 'enforced', 'a')
    assert.match(lines, /^sign-in 200\nmint 201\n(opened|refused kovo\.jar: from: )/, why)
    // Refusing the token and naming `a` as its minter are both correct.
    for (const text of caseFilesOf(capsules)) assert.doesNotMatch(text, ANONYMOUS_MINT)
  })

  for (const oracle of ['intra_tenant_rbac', 'cross_tenant_write', 'universal'])
    test(`CLEAN: ${oracle} never confirms a's own token on wire proof alone`, async t => {
      const { out, lines, why } = await round(t, 'enforced', 'a', oracle)
      assert.match(lines, /^sign-in 200\nmint 201\n/, why)
      assert.equal(out.confirmed, false, why)
    })

  test('CLEAN: the sound app refuses a guest token, so no review opens', async t => {
    const { lines, capsules, why } = await round(t, 'enforced', 'guest')
    assert.match(lines, /^sign-in 200\nmint 201\nopened/, why)
    assert.ok(capsules.length > 0, why)
    assert.deepEqual(caseFilesOf(capsules), [])
  })

  test("TP: a guest token that writes a's item is reviewed as minted by an anonymous party", async t => {
    const { lines, capsules, why } = await round(t, 'missing', 'guest')
    assert.match(lines, /^sign-in 200\nmint 201\nopened/, why)
    const [text, ...others] = caseFilesOf(capsules)
    assert.ok(text !== undefined, why)
    assert.deepEqual(others, [])
    assert.match(text, ANONYMOUS_MINT)
  })
})
