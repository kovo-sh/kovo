/**
 * `production_caller` on a type export (interface / type alias): under `verbatimModuleSyntax` a type can only be
 * imported type-only, so `import type { T }` / `import { type T }` bind it and type-position references count. A value
 * export keeps rejecting type-only imports, and a type used only from a test file still fails.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

type DeliverableCheckModule = typeof import('../scripts/lib/cutover-manifest-check.mts')
const { evaluateDeliverableCheck, parseDeliverableCheck } = (await import(
  new URL('../scripts/lib/cutover-manifest-check.mts', import.meta.url).href
)) as DeliverableCheckModule

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

const WITNESS =
  'export interface VerifiedWitness {\n  readonly id: string\n}\n' +
  'export type WitnessId = VerifiedWitness["id"]\n' +
  'export function sealWitness(id: string): VerifiedWitness {\n  return { id }\n}\n' +
  'export type { VerifiedWitness as SealedWitness }\n'

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'prod-caller-type-import-'))
  dirs.push(dir)
  for (const [rel, body] of Object.entries({ 'src/kernel/witness.ts': WITNESS, ...files })) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  return dir
}

async function check(exportName: string, files: Record<string, string>) {
  const rule = { kind: 'production_caller', file: 'src/kernel/witness.ts', export: exportName }
  const text = [
    '## Deliverable Check',
    '',
    '```json',
    JSON.stringify({ must_exist: [rule] }),
    '```',
  ]
  const parsed = parseDeliverableCheck(text.join('\n'))
  if (parsed.kind !== 'present') throw new Error(JSON.stringify(parsed))
  return evaluateDeliverableCheck(parsed.manifest, tree(files))
}

const NOOP = { 'src/other.ts': 'export const other = 1\n' }

describe('production_caller counts type-only imports of type exports', () => {
  it('passes: interface imported via `import type { T }` and used in a signature', async () => {
    const failures = await check('VerifiedWitness', {
      'src/verify/premise-query.ts':
        "import type { VerifiedWitness } from '../kernel/witness.js'\n" +
        'export const premise = (w: VerifiedWitness): string => w.id\n',
    })
    assert.deepEqual(failures, [])
  })

  it('passes: interface imported via `import { type T }`', async () => {
    const failures = await check('VerifiedWitness', {
      'src/verify/premise-query.ts':
        "import { type VerifiedWitness } from '../kernel/witness.js'\n" +
        'export const premise = (w: VerifiedWitness): string => w.id\n',
    })
    assert.deepEqual(failures, [])
  })

  it('passes: type alias, namespace `ns.T`, `import("./f").T` and type-only re-export alias', async () => {
    const cases: Array<[string, string]> = [
      [
        'WitnessId',
        "import type { WitnessId } from '../kernel/witness.ts'\nexport let id: WitnessId | null = null\n",
      ],
      [
        'VerifiedWitness',
        "import type * as w from '../kernel/witness.ts'\nexport let x: w.VerifiedWitness | null = null\n",
      ],
      [
        'VerifiedWitness',
        "export let x: import('../kernel/witness.ts').VerifiedWitness | null = null\n",
      ],
      [
        'SealedWitness',
        "import type { SealedWitness } from '../kernel/witness.ts'\nexport let x: SealedWitness[] = []\n",
      ],
    ]
    for (const [name, body] of cases)
      assert.deepEqual(await check(name, { 'src/verify/use.ts': body }), [], `${name}: ${body}`)
  })

  it('fails: a function export imported only via `import type` still has no production caller', async () => {
    for (const body of [
      "import type { sealWitness } from '../kernel/witness.js'\nexport let f: typeof sealWitness | null = null\n",
      "import { type sealWitness } from '../kernel/witness.js'\nexport let f: typeof sealWitness | null = null\n",
    ]) {
      const [f] = await check('sealWitness', { 'src/verify/premise-query.ts': body })
      assert.equal(f?.code, 'DELIVERABLE_MISSING', body)
      assert.match(f!.detail, /no production caller/)
    }
  })

  it('fails: a type export imported only from a test file', async () => {
    const [f] = await check('VerifiedWitness', {
      ...NOOP,
      'src/verify/premise-query.test.ts':
        "import type { VerifiedWitness } from '../kernel/witness.js'\n" +
        'export const premise = (w: VerifiedWitness): string => w.id\n',
    })
    assert.equal(f?.code, 'DELIVERABLE_MISSING')
    assert.match(
      f!.detail,
      /no production caller.*only test callers: src\/verify\/premise-query\.test\.ts:2/,
    )
  })

  it('fails: a type-only import of a type export with no reference', async () => {
    const [f] = await check('VerifiedWitness', {
      'src/verify/premise-query.ts':
        "import type { VerifiedWitness } from '../kernel/witness.js'\nexport const x = 1\n",
    })
    assert.equal(f?.code, 'DELIVERABLE_MISSING')
  })
})
