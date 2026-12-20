/**
 * `member_caller` binds to the declared receiver: a read of `Port.dispose` counts only when the receiver resolves (via
 * the import binding) to `Port` imported from the rule's file. An unrelated `subscription.dispose()` or an
 * unresolvable receiver never satisfies the rule (fail closed).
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

const PORT =
  'export interface Port {\n  dispose(): void\n  open(): void\n}\n' +
  'export const Registry = { dispose: () => undefined }\n'

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'member-caller-binding-'))
  dirs.push(dir)
  for (const [rel, body] of Object.entries({ 'src/port.ts': PORT, ...files })) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  return dir
}

async function check(files: Record<string, string>, container = 'Port', name = 'dispose') {
  const rule = { kind: 'member_caller', file: 'src/port.ts', container, name }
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

const UNRELATED =
  'type Subscription = { dispose(): void }\n' +
  'export const stop = (subscription: Subscription) => subscription.dispose()\n'

describe('member_caller receiver binding', () => {
  it('violating: an unrelated x.dispose() never satisfies Port.dispose', async () => {
    const [f] = await check({ 'src/sub.ts': UNRELATED })
    assert.equal(f?.code, 'DELIVERABLE_MISSING')
    assert.match(f!.detail, /no production caller: 0 of 1 non-test src\/\*\*\/\*\.ts files/)
  })

  it('violating: unresolvable / differently bound receivers fail closed', async () => {
    const cases: Record<string, string> = {
      untyped: 'export const stop = (port: any) => port.dispose()\n',
      unannotated:
        'declare const get: () => unknown\nexport const s = () => (get() as any).dispose()\n',
      'local-shadow':
        'interface Port { dispose(): void }\nexport const s = (p: Port) => p.dispose()\n',
      'wrong-module':
        "import type { Port } from './other.ts'\nexport const s = (p: Port) => p.dispose()\n",
      'shadowed-param':
        "import type { Port } from './port.ts'\nexport const s = (p: Port) => [1].map(p => p.dispose())\n",
      'destructure-unrelated':
        "import type { Port } from './port.ts'\ndeclare const sub: { dispose(): void }\n" +
        'export const p: Port | null = null\nexport const { dispose } = sub\n',
      'union-unrelated':
        "import type { Port } from './port.ts'\ntype S = { dispose(): void }\n" +
        'export const s = (p: Port | S) => p.dispose()\n',
    }
    for (const [label, body] of Object.entries(cases)) {
      const failures = await check({ 'src/use.ts': body })
      assert.equal(failures[0]?.code, 'DELIVERABLE_MISSING', label)
    }
  })

  it('clean: a real port.dispose() on the declared Port passes', async () => {
    assert.deepEqual(
      await check({
        'src/sub.ts': UNRELATED,
        'src/use.ts':
          "import type { Port } from './port.ts'\nexport const close = (port: Port) => port.dispose()\n",
      }),
      [],
    )
  })

  it('clean: binding shapes resolved through the import binding', async () => {
    const cases: Record<string, string> = {
      optional:
        "import type { Port } from './port.ts'\nexport const c = (p?: Port) => p?.dispose()\n",
      nullable:
        "import type { Port } from './port.ts'\nexport const c = (p: Port | undefined) => p?.dispose()\n",
      aliased:
        "import type { Port as P } from './port.ts'\nexport const c = (p: P) => p['dispose']()\n",
      namespace:
        "import type * as m from './port.ts'\nexport const c = (p: m.Port) => p.dispose()\n",
      'import-type': "export const c = (p: import('./port.ts').Port) => p.dispose()\n",
      cast: "import type { Port } from './port.ts'\nexport const c = (x: unknown) => (x as Port).dispose()\n",
      'var-alias':
        "import type { Port } from './port.ts'\nexport const c = (p: Port) => {\n  const q = p\n  q.dispose()\n}\n",
      destructure:
        "import type { Port } from './port.ts'\nexport const c = ({ dispose }: Port) => dispose()\n",
      'deps-chain':
        "import type { Port } from './port.ts'\ntype Deps = { readonly port: Port }\n" +
        'export const c = (deps: Deps) => deps.port.dispose()\n',
      'deps-destructure':
        "import type { Port } from './port.ts'\nexport const c = ({ port }: { port: Port }) => port.dispose()\n",
      'this-member':
        "import type { Port } from './port.ts'\nexport class C {\n  constructor(private readonly port: Port) {}\n" +
        '  close = () => this.port.dispose()\n}\n',
      'local-return':
        "import type { Port } from './port.ts'\ndeclare function make(): Port\nexport const c = () => make().dispose()\n",
      awaited:
        "import type { Port } from './port.ts'\nexport const c = async (p: Promise<Port>) => (await p).dispose()\n",
    }
    for (const [label, body] of Object.entries(cases))
      assert.deepEqual(await check({ 'src/use.ts': body }), [], label)
  })

  it('clean: the imported container value itself (object-literal const)', async () => {
    const body = "import { Registry } from './port.ts'\nexport const c = () => Registry.dispose()\n"
    assert.deepEqual(await check({ 'src/use.ts': body }, 'Registry'), [])
    const ns = "import * as m from './port.ts'\nexport const c = () => m.Registry.dispose()\n"
    assert.deepEqual(await check({ 'src/use.ts': ns }, 'Registry'), [])
  })
})
