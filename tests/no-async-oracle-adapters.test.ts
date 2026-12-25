/**
 * `no-async-oracle-adapters` (<1s, pure, fresh temp trees): every sub-rule fires on its own violation. The shared fixture
 * runner only needs one violation per rule, so a dead sub-rule would pass there.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'

const LAYER_MAP = readFileSync(new URL('../scripts/layer-map.json', import.meta.url), 'utf8')
const PROVE = 'src/server/verify/coding-prove'
const SHIM = {
  [`${PROVE}/retest-prove-script.ts`]: 'export const retestProveScript = () => null\n',
}
const trees: string[] = []
after(() => trees.forEach(t => rmSync(t, { recursive: true, force: true })))

function violations(files: Readonly<Record<string, string>>): readonly string[] {
  const root = mkdtempSync(join(tmpdir(), 'no-async-adapters-'))
  trees.push(root)
  for (const [rel, text] of Object.entries({ 'scripts/layer-map.json': LAYER_MAP, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

const cases: readonly (readonly [string, Readonly<Record<string, string>>, RegExp])[] = [
  [
    'a new .settle.ts',
    { [`${PROVE}/oracles/fresh.settle.ts`]: 'export const settle = 1\n' },
    /is an async oracle settlement adapter/,
  ],
  [
    'an adapter under another file name',
    { [`${PROVE}/oracles/fresh.adapter.ts`]: 'export const settle = c => c\n' },
    /is an async oracle settlement adapter/,
  ],
  [
    'an exported settle function under another file name',
    { [`${PROVE}/oracles/fresh.adapter.ts`]: 'export async function settle() {}\n' },
    /is an async oracle settlement adapter/,
  ],
  [
    'an await in a projector',
    { [`${PROVE}/projector/builders/x.ts`]: 'export const p = async () => await 1\n' },
    /builders\/x\.ts:1 await in a projector/,
  ],
  [
    'a Promise in the shared projector code',
    { [`${PROVE}/projector/x.ts`]: 'export const p = () => Promise.resolve(1)\n' },
    /projector\/x\.ts:1 Promise in a projector/,
  ],
  [
    'a sending import in a projector',
    {
      [`${PROVE}/projector/builders/x.ts`]:
        "import { dispatchExchange } from '../../prove-host-dispatch.ts'\nexport const p = dispatchExchange\n",
    },
    /imports the sending host module/,
  ],
  [
    'a live importer of the retest shim',
    {
      ...SHIM,
      [`${PROVE}/live.ts`]: "import { retestProveScript } from './retest-prove-script.ts'\n",
    },
    /live\.ts imports the legacy replay shim/,
  ],
  ...['tenancy.settle.ts', 'intra-tenant-rbac.settle.ts'].map(
    file =>
      [
        `the retired ${file}`,
        { [`${PROVE}/oracles/${file}`]: 'export const settle = async c => c\n' },
        /is an async oracle settlement adapter/,
      ] as const,
  ),
]
for (const [name, files, expected] of cases)
  test(`rejects ${name}`, () => assert.match(violations(files).join('\n'), expected))

test('this repo holds no async settlement adapter', () =>
  assert.deepEqual(
    invariant.check(createRepoContext(fileURLToPath(new URL('..', import.meta.url)))),
    [],
  ))

test('accepts a type-only host import in a projector and the customer retest caller', () => {
  const clean = {
    ...SHIM,
    [`${PROVE}/projector/builders/x.ts`]:
      "import type { A } from '../../prove-host-core.ts'\nexport const p = (a: A) => a\n",
    'src/server/verify/replay/r.ts':
      "import { retestProveScript } from '../coding-prove/retest-prove-script.ts'\n",
  }
  assert.deepEqual(violations(clean), [])
})
