/**
 * Kernel confirmed-verdict witness + HostFactLog exchange custody (Council #31 K2, R3-05 kernel stream).
 *
 * 1. `HostFactLog` keys exchanges on a validated `ExchangeId` and fails closed on invalid ids.
 * 2. `mintKernelConfirmedVerdict` rejects unconfirmed / thenable verdicts and returns a frozen witness; the
 *    brand-cast gate rejects minting or casting the witness from outside `scripts/kernel-manifest.json`.
 * 3. The unchecked provenance identity casts are no longer exported from `evidence-provenance.ts`.
 * 4. The kernel broker/sanitizer ports stay structural subsets of the boundary implementations (type-level pins).
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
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
  writeFileSync(
    join(root, 'scripts/brand-registry.json'),
    JSON.stringify({ ...registry, brands }),
  )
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
