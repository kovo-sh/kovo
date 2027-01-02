/**
 * Kernel confirmed-verdict witness + HostFactLog exchange custody (Council #31 K2, R3-05 kernel stream).
 *
 * 1. `HostFactLog` keys exchanges on a validated `ExchangeId` and fails closed on invalid ids.
 * 2. `mintKernelConfirmedVerdict` rejects unconfirmed / thenable verdicts and returns a frozen witness; the
 *    brand-cast gate rejects minting or casting the witness from outside `scripts/kernel-manifest.json`.
 * 3. The unchecked provenance identity casts are no longer exported from `evidence-provenance.ts`.
 * 4. The kernel broker/sanitizer ports stay structural subsets of the boundary implementations (type-level pins).
 * 5. The brand-cast gate protects every type with a property keyed by a `unique symbol` outside the file of the symbol;
 *    the registry only says what that declaration cannot.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { checkBrandCasts } from '../scripts/check-brand-casts.ts'
import type { EgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
} from '../src/server/boundary/transport/broker.ts'
import { mintExchangeId, parseExchangeId } from '../src/server/core/ids/custody-ids.ts'
import type {
  EgressSanitizerPort,
  KernelBrokerExchangePort,
  KernelBrokerRequestPort,
} from '../src/server/core/ports/kernel-host-ports.ts'
import * as evidenceProvenance from '../src/server/evidence-provenance.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel, mintKernelConfirmedVerdict } from '../src/server/kernel/index.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// --- Type-level fit pins: the boundary implementations must keep satisfying the kernel ports. ---
const sanitizerFitsPort: EgressSanitizer extends EgressSanitizerPort ? true : false = true
const brokerRequestFitsPort: Pick<
  BrokerHttpRequest,
  'origin' | 'method' | 'pathAndQuery' | 'headers' | 'body' | 'persona' | 'session'
> extends KernelBrokerRequestPort
  ? true
  : false = true
// The sent headers are no plain record: `sentHeaderFields` is how they are handed to the kernel.
const brokerExchangeFitsPort: ReturnType<
  typeof kernelExchangeOf<BrokerExchangeResult>
> extends KernelBrokerExchangePort
  ? true
  : false = true

test('HostFactLog keys exchanges on a validated ExchangeId and fails closed on invalid ids', () => {
  assert.equal(parseExchangeId('ex-bh3-fam-/api/items'), 'ex-bh3-fam-/api/items')
  for (const bad of ['', '  ', ' ex_9 ', 'ex\u0000a', 'ex\na', 42, null, undefined]) {
    assert.equal(parseExchangeId(bad), null, `rejects ${JSON.stringify(bad)}`)
  }
  assert.throws(() => mintExchangeId(' ex_9 '), TypeError)

  const log = new HostFactLog()
  assert.throws(() =>
    log.recordExchange({
      exchangeId: ' ',
      method: 'GET',
      origin: 'http://a',
      pathAndQuery: '/',
      status: 200,
    }),
  )
  const fact = log.recordExchange({
    exchangeId: 'ex_1',
    method: 'GET',
    origin: 'http://a',
    pathAndQuery: '/',
    status: 200,
  })
  assert.equal(log.getExchange('ex_1'), fact)
  assert.equal(log.getExchange(' ex_1 '), undefined)
  assert.equal(log.getExchange(''), undefined)
})

test('mintKernelConfirmedVerdict rejects unconfirmed and thenable verdicts and freezes the witness', () => {
  assert.throws(() => mintKernelConfirmedVerdict({ confirmed: false, reason: 'no' }), TypeError)
  const thenable = { confirmed: true, reason: 'x', then: () => undefined }
  assert.throws(() => mintKernelConfirmedVerdict(thenable), /thenable/)

  const source = { confirmed: true, reason: 'host-observed differential', evidence: { k: 1 } }
  const witness = mintKernelConfirmedVerdict(source)
  assert.equal(witness.confirmed, true)
  assert.equal(Object.isFrozen(witness), true)
  assert.notEqual(witness, source, 'the witness is a fresh envelope, never the caller-owned object')
  assert.throws(() => {
    ;(witness as { confirmed: boolean }).confirmed = false
  }, TypeError)
  source.confirmed = false
  assert.equal(witness.confirmed, true, 'mutating the source after minting cannot flip the witness')

  const kernel = createKernel()
  assert.equal(typeof kernel.evaluateTerminalOracle, 'function')
})

test('brand-cast gate rejects minting or casting KernelConfirmedVerdict outside the kernel manifest', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kcv-gate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // Every registered brand ownerFile must exist in the fixture tree, so derive them from the registry.
  const registry = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts/brand-registry.json'), 'utf8'),
  ) as { brands: Record<string, { ownerFile: string }> }
  // The fixture tree holds the brands file only, so it takes the entries of that file's brands.
  const brandsText = readFileSync(join(REPO_ROOT, 'src/shared/brands.ts'), 'utf8')
  const brands = Object.fromEntries(
    Object.entries(registry.brands).filter(([name]) =>
      new RegExp(String.raw`^export type ${name}\b`, 'm').test(brandsText),
    ),
  )
  assert.ok('KernelConfirmedVerdict' in brands)
  const ownerFiles = Object.values(brands).map(entry => entry.ownerFile)
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, 'scripts/brand-registry.json'), JSON.stringify({ ...registry, brands }))
  for (const rel of new Set([
    'scripts/kernel-manifest.json',
    'src/shared/brands.ts',
    ...ownerFiles,
    'src/server/kernel/index.ts',
  ])) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO_ROOT, rel), join(root, rel))
  }
  const rogue = (rel: string, source: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), source)
  }
  rogue(
    'src/server/engine/forged-verdict-call.ts',
    "import { mintKernelConfirmedVerdict } from '../kernel/spi.ts'\n" +
      "export const forged = mintKernelConfirmedVerdict({ confirmed: true, reason: 'worker' })\n",
  )
  rogue(
    'src/server/engine/forged-verdict-cast.ts',
    "import type { KernelConfirmedVerdict } from '../../shared/brands.ts'\n" +
      'type V = { readonly confirmed: boolean; readonly reason: string }\n' +
      "export const forged = { confirmed: true, reason: 'worker' } as KernelConfirmedVerdict<V>\n",
  )
  const report = checkBrandCasts(root, { version: 1, escapeCasts: {}, legacyRedeclarations: [] })
  const byFile = (file: string) => report.violations.filter(v => v.file === file).map(v => v.vector)
  assert.ok(byFile('src/server/engine/forged-verdict-call.ts').includes('kernel-minter-ref'))
  assert.ok(byFile('src/server/engine/forged-verdict-cast.ts').includes('as-cast'))
  assert.deepEqual(
    byFile('src/server/kernel/index.ts'),
    [],
    'the in-manifest kernel facade caller is legitimate',
  )
  assert.deepEqual(
    byFile('src/server/kernel/spi.ts'),
    [],
    'the owner minter validates before branding',
  )
})

test('evidence-provenance no longer exports the unchecked provenance identity casts', () => {
  const exported = new Set(Object.keys(evidenceProvenance))
  for (const name of ['asHostObserved', 'asHostMinted', 'asWorkerSelected', 'asWorkerAsserted']) {
    assert.equal(exported.has(name), false, `${name} must stay module-private`)
  }

  assert.throws(() => evidenceProvenance.sealHostMintedMacStamp({ mac: 'not-a-mac' }), TypeError)
  const sealed = evidenceProvenance.sealHostMintedMacStamp({ id: 's1', mac: 'a'.repeat(64) })
  assert.equal(Object.isFrozen(sealed), true)
})

test('boundary implementations keep satisfying the kernel host ports', () => {
  assert.deepEqual(
    [sanitizerFitsPort, brokerRequestFitsPort, brokerExchangeFitsPort],
    [true, true, true],
  )
})

// --- Sealed types the gate finds in the code: a type with a property keyed by a `unique symbol` is on no list. ---
const SCRIPT = join(REPO_ROOT, 'scripts/check-brand-casts.ts')
const BASELINE = { version: 1, escapeCasts: {}, legacyRedeclarations: [] } as const
const ID = 'src/server/verify/ticket-id.ts'
const USER = 'src/server/engine/user.ts'
const IMPORT = "import type { TicketId } from '../verify/ticket-id.ts'\n"
const TICKET_ID = [
  'declare const ticketTag: unique symbol',
  'export type TicketId = string & { readonly [ticketTag]: true }',
  'export const ticketIdOf = (text: string): TicketId | null =>',
  "  text.startsWith('t-') ? (text as TicketId) : null",
  '',
].join('\n')

type Files = Readonly<Record<string, string>>

function tree(t: TestContext, files: Files, brands: object = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sealed-types-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const all: Files = {
    'scripts/brand-registry.json': JSON.stringify({ brandsFile: 'src/shared/brands.ts', brands }),
    'scripts/brand-casts-baseline.json': JSON.stringify(BASELINE),
    'src/shared/brands.ts': 'export {}\n',
    ...files,
  }
  for (const [rel, text] of Object.entries(all)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** `vector file:line` of each refused cast; the escape-cast count is another rule. */
const refused = (t: TestContext, files: Files, brands?: object): string[] =>
  checkBrandCasts(tree(t, files, brands), BASELINE)
    .violations.filter(v => v.vector !== 'escape-cast-ratchet')
    .map(v => `${v.vector} ${v.file}:${v.line}`)

test('real process: a forced cast to a sealed type on no list fails, its owner file passes', t => {
  const run = (files: Files) =>
    spawnSync(process.execPath, [SCRIPT, '--root', tree(t, files)], { encoding: 'utf8' })
  const bad = run({
    [ID]: TICKET_ID,
    [USER]: `${IMPORT}export const id = (text: string) => text as unknown as TicketId\n`,
  })
  assert.equal(bad.status, 1, bad.stderr)
  assert.match(bad.stderr, /\[as-cast\] src\/server\/engine\/user\.ts:2 produces TicketId outside/)
  const clean = run({ [ID]: TICKET_ID, [USER]: `${IMPORT}export type Ids = readonly TicketId[]\n` })
  assert.equal(clean.status, 0, clean.stderr)
})

test('each way to make a value outside the owner file is refused', t => {
  const cases: readonly (readonly [string, string])[] = [
    [`${IMPORT}export const a = (x: string) => x as TicketId\n`, 'as-cast'],
    [`${IMPORT}export const a = (x: string) => <TicketId>x\n`, 'angle-cast'],
    [`${IMPORT}export const a = (x: string): x is TicketId => x !== ''\n`, 'type-predicate'],
    [
      `${IMPORT}declare const f: <T>(x: string) => T\nexport const a = f<TicketId>('')\n`,
      'call-type-arg',
    ],
    [`${IMPORT}type Ids = TicketId[]\nexport const a = (x: string[]) => x as Ids\n`, 'as-cast'],
    [
      "import type { TicketId as T } from '../verify/ticket-id.ts'\nexport const a = '' as T\n",
      'as-cast',
    ],
    [
      "import type * as ids from '../verify/ticket-id.ts'\nexport const a = '' as ids.TicketId\n",
      'as-cast',
    ],
    ["export const a = '' as import('../verify/ticket-id.ts').TicketId\n", 'as-cast'],
  ]
  for (const [source, vector] of cases) {
    const hits = refused(t, { [ID]: TICKET_ID, [USER]: source })
    assert.equal(hits.length, 1, source)
    assert.ok(hits[0]!.startsWith(`${vector} ${USER}:`), `${source} -> ${hits[0]}`)
  }
})

test('every shape of a sealed declaration is found', t => {
  const shapes = [
    'declare const tag: unique symbol\nexport interface TicketId { readonly [tag]: true }',
    'declare const tag: unique symbol\nexport declare class TicketId { private readonly [tag]: true }',
    "const tag = Symbol('ticket')\nexport type TicketId = { readonly [tag]: true }",
    "declare const tag: unique symbol\ntype Tagged<K> = string & { readonly [tag]: K }\nexport type TicketId = Tagged<'t'>",
    'declare const tag: unique symbol\ninterface Seal { readonly [tag]: true }\nexport interface TicketId extends Seal { readonly n: 1 }',
    "declare const tag: unique symbol\nexport type TicketId = { readonly kind: 'a'; readonly [tag]: true } | { readonly kind: 'b' }",
  ]
  const use = `${IMPORT}export const a = (x: never) => x as TicketId\n`
  for (const shape of shapes)
    assert.deepEqual(refused(t, { [ID]: `${shape}\n`, [USER]: use }), [`as-cast ${USER}:2`], shape)
})

test('a name passed on by another file stays sealed; another type of the same name is free', t => {
  const use = (from: string) =>
    `import type { TicketId } from '${from}'\nexport const a = (x: string) => x as TicketId\n`
  const passedOn = "export type { TicketId } from '../verify/ticket-id.ts'\n"
  assert.deepEqual(
    refused(t, { [ID]: TICKET_ID, 'src/server/engine/ids.ts': passedOn, [USER]: use('./ids.ts') }),
    [`as-cast ${USER}:2`],
  )
  const plain = 'export type TicketId = string\n'
  assert.deepEqual(
    refused(t, { [ID]: TICKET_ID, 'src/server/engine/ids.ts': plain, [USER]: use('./ids.ts') }),
    [],
  )
})

test('a registry entry moves the owner away from the tag, and is refused when it says nothing new', t => {
  const maker = `${IMPORT}export const make = (n: number) => \`t-\${n}\` as TicketId\n`
  const tag = TICKET_ID.split('\n').slice(0, 2).join('\n')
  const owned = { TicketId: { ownerFile: USER } }
  assert.deepEqual(refused(t, { [ID]: tag, [USER]: maker }, owned), [])
  assert.deepEqual(refused(t, { [ID]: TICKET_ID, [USER]: maker }, owned), [`as-cast ${ID}:4`])
  assert.throws(
    () => refused(t, { [ID]: TICKET_ID }, { TicketId: { ownerFile: ID } }),
    /says what its declaration says: delete the entry/,
  )
  assert.throws(
    () => refused(t, { [ID]: 'export type TicketId = string\n' }, { TicketId: { ownerFile: ID } }),
    /is not exported by src\/shared\/brands\.ts or sealed in another file/,
  )
})

test('real process: no folder is left out, a cast to a type under core/ids fails as well', t => {
  const declared = 'src/server/core/ids/ticket-id.ts'
  const use = `import type { TicketId } from '../core/ids/ticket-id.ts'\nexport const a = '' as TicketId\n`
  const root = tree(t, { [declared]: TICKET_ID, [USER]: use })
  const run = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' })
  assert.equal(run.status, 1, run.stderr)
  assert.match(run.stderr, /\[as-cast\] src\/server\/engine\/user\.ts:2 produces TicketId outside/)
  assert.doesNotMatch(run.stdout, /NOTE/)
})

test('a maker that only casts its parameter: refused for a brand of the brands file, free for other ids', t => {
  const owner = 'src/server/core/ids/job-id.ts'
  const brandsFile = {
    'src/shared/brands.ts':
      'declare const jobTag: unique symbol\nexport type JobId = string & { readonly [jobTag]: true }\n',
  }
  const maker = (body: string) =>
    `import type { JobId } from '../../../shared/brands.ts'\nexport const jobIdOf = (x: string): JobId | null => ${body}\n`
  const brands = { JobId: { ownerFile: owner } }
  const hits = (body: string) => refused(t, { ...brandsFile, [owner]: maker(body) }, brands)
  assert.deepEqual(hits('x as JobId'), [`bare-cast-minter ${owner}:2`])
  assert.deepEqual(hits("x === '' ? null : (x as JobId)"), [])
  const anyText = `${TICKET_ID}export const anyTicket = (x: string) => x as TicketId\n`
  assert.deepEqual(refused(t, { [ID]: anyText }), [])
})

test('the brands file alone declares its names and tags, and a hidden type error is refused', t => {
  const brandsFile = {
    'src/shared/brands.ts':
      'declare const jobTag: unique symbol\nexport type JobId = string & { readonly [jobTag]: true }\n',
    'src/server/job.ts': 'export {}\n',
  }
  const brands = { JobId: { ownerFile: 'src/server/job.ts' } }
  const hits = (source: string) => refused(t, { ...brandsFile, [USER]: source }, brands)
  assert.deepEqual(hits('export type JobId = string\n'), [`redeclaration ${USER}:1`])
  assert.deepEqual(hits('declare const jobTag: unique symbol\n'), [`redeclaration ${USER}:1`])
  assert.deepEqual(
    hits('export type OtherId = string\ndeclare const otherTag: unique symbol\n'),
    [],
  )
  const directive = ['@ts', 'ignore'].join('-')
  assert.deepEqual(hits(`// ${directive}\nexport const a = 1\n`), [`ts-directive ${USER}:1`])
  assert.deepEqual(hits(`export const a = '// ${directive}'\n`), [])
})

test('a file may hold no more escape casts than its baseline says', t => {
  const root = tree(t, { [USER]: 'export const a = (x: string) => x as unknown as number\n' })
  const hits = (allowed: number) =>
    checkBrandCasts(root, { ...BASELINE, escapeCasts: { [USER]: allowed } }).violations
  assert.deepEqual(
    hits(0).map(v => v.vector),
    ['escape-cast-ratchet'],
  )
  assert.deepEqual(hits(1), [])
})
