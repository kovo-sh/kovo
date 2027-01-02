// The modules behind `packages/cli/src/lab-vendors.mjs`, each imported directly: the catalog and lab file parse, the
// reports and questions, and the `.kovo/.env` keys. Temp dirs only: no Docker, network or real home dir.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'

type Uses = 'fake' | 'test' | 'off'
interface Spec {
  hosts: string[]
  fakeKeys: { env: string; prefix: string }[]
}
interface Vendor {
  spec: Spec
  uses: string[]
  decision: { kind: string }
}
interface Question {
  question: string
  lacks: string[]
}
type Parsed = { kind: 'vendors'; vendors: Vendor[] } | { kind: 'invalid'; reason: string }
interface CatalogModule {
  vendorCatalog(): Promise<Map<string, Spec>>
  labVendorCatalog(repo: string): Promise<Map<string, Spec>>
  parseLabVendors(manifest: { vendors: object }, catalog: Map<string, Spec>): Parsed
}
interface AdviceModule {
  askVendors(questions: Question[]): { reason: string }
  lacking(spec: Spec, uses: string[]): string[]
  recommendedUse(v: Vendor): Uses
  settleVendor(
    v: Vendor,
  ): { kind: 'report' } | { kind: 'record_fake' } | { kind: 'ask'; question: Question }
  vendorOptions(v: Vendor, fakeText: string): { use: Uses }[]
}
interface KeysModule {
  classifyVendorKey(spec: Spec, key: string): { kind: 'test' | 'live' | 'not_test' }
  mintFakeKeys(repo: string, v: Vendor): void
  mintWebhookSecret(repo: string, v: Vendor): void
  saveLabSecret(repo: string, name: string, value: string): void
}

const { askVendors, lacking, recommendedUse, settleVendor, vendorOptions } = (await import(
  '../packages/cli/src/lab-vendor-advice.mjs' as string
)) as AdviceModule
const { labVendorCatalog, parseLabVendors, vendorCatalog } = (await import(
  '../packages/cli/src/lab-vendor-catalog.mjs' as string
)) as CatalogModule
const { classifyVendorKey, mintFakeKeys, mintWebhookSecret, saveLabSecret } = (await import(
  '../packages/cli/src/lab-vendor-keys.mjs' as string
)) as KeysModule
const entryModule = (await import('../packages/cli/src/lab-vendors.mjs' as string)) as Pick<
  CatalogModule,
  'vendorCatalog'
> &
  Pick<KeysModule, 'saveLabSecret'>

/** A made-up key body: never a real credential. */
const BODY = 'A1b2C3d4E5f6G7h8J9k0LmNoPq'
const catalog = await vendorCatalog()

function tempRepo(t: TestContext): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-vendor-modules-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  return repo
}
const envFile = (repo: string): string => join(repo, '.kovo', '.env')

function parsed(entries: object): Vendor[] {
  const read = parseLabVendors({ vendors: entries }, catalog)
  if (read.kind === 'invalid') assert.fail(read.reason)
  return read.vendors
}

test('lab-vendors.mjs re-exports the moved public functions themselves', () => {
  assert.equal(entryModule.vendorCatalog, vendorCatalog)
  assert.equal(entryModule.saveLabSecret, saveLabSecret)
})

test('the catalog reads the shipped service files, and a lab seed adds only its own hosts', async t => {
  assert.ok(catalog.has('stripe') && catalog.has('clerk'))
  const forLab = await labVendorCatalog(tempRepo(t))
  assert.deepEqual([...forLab.keys()], [...catalog.keys()])
  assert.deepEqual(forLab.get('stripe')?.hosts, catalog.get('stripe')?.hosts)
})

test('the lab file parse keeps a decision and refuses unknown vendors, features and half decisions', () => {
  const [undecided] = parsed({ stripe: { uses: ['customers'] } })
  assert.deepEqual(undecided.decision, { kind: 'undecided' })
  const user = { uses: ['customers'], use: 'fake', decidedBy: 'user' }
  assert.deepEqual(parsed({ stripe: user })[0].decision, {
    kind: 'decided',
    use: 'fake',
    decidedBy: 'user',
    accepted: [],
  })
  for (const [entries, reason] of [
    [{ nobody: { uses: ['x'] } }, /Kovo has no fake for "nobody"/],
    [{ stripe: { uses: [] } }, /vendors\.stripe\.uses must list the Stripe features/],
    [{ stripe: { uses: ['nope'] } }, /vendors\.stripe\.uses has "nope"/],
    [{ stripe: { uses: ['customers'], use: 'fake' } }, /needs both `use`/],
    [
      { stripe: { uses: ['webhooks'], webhookSecretEnv: 'not a name' } },
      /webhookSecretEnv must be/,
    ],
  ] as [object, RegExp][]) {
    const read = parseLabVendors({ vendors: entries }, catalog)
    assert.ok(read.kind === 'invalid')
    assert.match(read.reason, reason)
  }
})

test('a covered vendor settles to the fake; uncovered or unnamed uses ask with a recommendation', () => {
  const [covered] = parsed({ stripe: { uses: ['customers'] } })
  assert.deepEqual(lacking(covered.spec, covered.uses), [])
  assert.equal(recommendedUse(covered), 'fake')
  assert.equal(settleVendor(covered).kind, 'record_fake')

  const [unnamed] = parsed({ stripe: { uses: ['other'] } })
  assert.equal(recommendedUse(unnamed), 'test')
  const settled = settleVendor(unnamed)
  assert.ok(settled.kind === 'ask')
  assert.deepEqual(settled.question.lacks, ['other'])
  assert.deepEqual(
    vendorOptions(unnamed, 'the fake').map(o => o.use),
    ['fake', 'test', 'off'],
  )
  const asked = askVendors([settled.question])
  assert.ok(asked.reason.includes(settled.question.question))

  const accepted = { uses: ['other'], use: 'fake', decidedBy: 'user', accepted: ['other'] }
  assert.equal(settleVendor(parsed({ stripe: accepted })[0]).kind, 'report')
  assert.equal(settleVendor(parsed({ stripe: { ...accepted, accepted: [] } })[0]).kind, 'ask')
})

test('a typed key is a test key, a live key or neither', () => {
  const stripe = catalog.get('stripe')
  assert.ok(stripe)
  assert.deepEqual(classifyVendorKey(stripe, `sk_test_${BODY}`), { kind: 'test' })
  assert.equal(classifyVendorKey(stripe, `sk_live_${BODY}`).kind, 'live')
  assert.deepEqual(classifyVendorKey(stripe, 'sk_test_short'), { kind: 'not_test' })
  assert.deepEqual(classifyVendorKey(stripe, BODY), { kind: 'not_test' })
})

test('secrets are minted once into .kovo/.env, mode 0600, and saving one replaces only its own line', t => {
  const repo = tempRepo(t)
  writeFileSync(envFile(repo), 'KEEP=1\nexport MINE=old\n', { mode: 0o644 })
  saveLabSecret(repo, 'MINE', 'new')
  assert.equal(readFileSync(envFile(repo), 'utf8'), 'KEEP=1\nMINE=new\n')
  assert.equal(statSync(envFile(repo)).mode & 0o777, 0o600)

  const [stripe, resend] = parsed({
    stripe: { uses: ['webhooks'], webhookSecretEnv: 'HOOK_SECRET' },
    resend: { uses: ['other'] },
  })
  const mint = () => {
    mintWebhookSecret(repo, stripe)
    mintFakeKeys(repo, resend)
    return readFileSync(envFile(repo), 'utf8')
  }
  const first = mint()
  assert.match(first, /^HOOK_SECRET=whsec_[0-9a-f]{48}$/m)
  assert.ok(resend.spec.fakeKeys.length > 0)
  for (const { env, prefix } of resend.spec.fakeKeys)
    assert.match(first, new RegExp(`^${env}=${prefix}[0-9a-f]{40}$`, 'm'))
  assert.equal(mint(), first, 'a second boot keeps the same secrets')
})
