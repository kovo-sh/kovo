/**
 * `production_caller` never counts a barrel that only forwards the binding (`export { x }`, `export { x as y }`,
 * `export default x`) or a reference that lexically resolves to a shadowing parameter / local: neither is a
 * production call site. A real call next to them (including through a dynamic-import destructure) still counts.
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

const SEAL = 'export function sealWitness(id: string): string {\n  return id\n}\n'
const IMPORT = "import { sealWitness } from '../kernel/witness.ts'\n"

async function check(body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'prod-caller-reexport-'))
  dirs.push(dir)
  for (const [rel, text] of Object.entries({
    'src/kernel/witness.ts': SEAL,
    'src/verify/use.ts': body,
  })) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const rule = { kind: 'production_caller', file: 'src/kernel/witness.ts', export: 'sealWitness' }
  const parsed = parseDeliverableCheck(
    ['## Deliverable Check', '', '```json', JSON.stringify({ must_exist: [rule] }), '```'].join(
      '\n',
    ),
  )
  if (parsed.kind !== 'present') throw new Error(JSON.stringify(parsed))
  return evaluateDeliverableCheck(parsed.manifest, dir)
}

describe('production_caller rejects re-exports and shadowed references', () => {
  it('fails: a barrel that only re-exports, default-exports, or uses a shadowing name', async () => {
    for (const body of [
      `${IMPORT}export { sealWitness }\n`,
      `${IMPORT}export { sealWitness as seal }\n`,
      `${IMPORT}export default sealWitness\n`,
      `${IMPORT}export const run = (sealWitness: (s: string) => string) => sealWitness('a')\n`,
      `${IMPORT}export function run(): string {\n  const sealWitness = (s: string) => s\n  return sealWitness('a')\n}\n`,
      "import * as w from '../kernel/witness.ts'\nexport const run = (w: { sealWitness(): void }) => w.sealWitness()\n",
    ]) {
      const [f] = await check(body)
      assert.equal(f?.code, 'DELIVERABLE_MISSING', body)
      assert.match(f!.detail, /no production caller/, body)
    }
  })

  it('passes: a real call beside a re-export, via namespace, or via a dynamic-import destructure', async () => {
    for (const body of [
      `${IMPORT}export { sealWitness }\nexport const id = sealWitness('a')\n`,
      "import * as w from '../kernel/witness.ts'\nexport const id = w.sealWitness('a')\n",
      "export async function run(): Promise<string> {\n  const { sealWitness } = await import('../kernel/witness.ts')\n" +
        "  return sealWitness('a')\n}\n",
    ])
      assert.deepEqual(await check(body), [], body)
  })
})
