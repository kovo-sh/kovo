/**
 * Rung-1 (<5s, `$0`, no network) contract of the topic docs (`/kovo-shared/docs/*.md`): every mint kind and
 * `kovo.crossSite` render from `SDK_SURFACE_SPEC`, and the `twins` phase rules state what `twinProveOptionsOf` enforces.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  renderProveSdkDocs,
  type ProveSdkDocFile,
} from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { PROVE_TWIN_KINDS } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { twinProveOptionsOf } from '../src/server/verify/coding-prove/prove-twin-race.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

const docOf = (file: ProveSdkDocFile): string => {
  const doc = renderProveSdkDocs().find(d => d.file === file)
  assert.ok(doc, file)
  return doc.markdown
}

describe('topic docs cover the implemented SDK primitives', () => {
  it('renders deterministically', () => {
    assert.deepEqual(renderProveSdkDocs(), renderProveSdkDocs())
  })

  it('03-mint-and-handles.md renders every mint kind from SDK_SURFACE_SPEC.mints', () => {
    const md = docOf('03-mint-and-handles.md')
    for (const kind of [
      'fsSentinel',
      'fsSnapshot',
      'archiveEntryCanary',
      'blindExecChallenge',
      'booleanPair',
    ])
      assert.ok(md.includes(`### \`${kind}\``), kind)
    const headings = [...md.matchAll(/^### `(\w+)`$/gm)].map(m => m[1])
    assert.deepEqual(headings, Object.keys(SDK_SURFACE_SPEC.mints))
    for (const [kind, spec] of Object.entries(SDK_SURFACE_SPEC.mints)) {
      const entry = md.split(`### \`${kind}\`\n`)[1]?.split('\n### ')[0] ?? ''
      assert.ok(entry.includes(spec.doc), `${kind} doc`)
      assert.ok(entry.includes(`- Returns: \`${spec.returns}\`\n`), `${kind} returns`)
      const call =
        spec.opts === 'Record<string, never>'
          ? `kovo.mint('${kind}')`
          : `kovo.mint('${kind}', opts${spec.optsRequired ? '' : '?'}: ${spec.opts})`
      assert.ok(entry.includes(`- Call: \`${call}\`\n`), `${kind} call`)
    }
  })

  it('07-browser-playwright.md renders kovo.crossSite from the spec with an example', () => {
    const section = docOf('07-browser-playwright.md').split('## Cross-site pages')[1] ?? ''
    const { type, doc } = SDK_SURFACE_SPEC.members['crossSite']!
    for (const text of [`Type: \`${type}\``, ...doc]) assert.ok(section.includes(text), text)
    assert.ok(section.includes('const xs = await kovo.crossSite({'))
  })
})

describe('05-sync-and-concurrency.md states the twins phase rules the host enforces', () => {
  const md = docOf('05-sync-and-concurrency.md')
  const rules = md.slice(md.indexOf('Phase rules of `twins`'))
  const thunk = (): null => null
  const race = { twins: 'race', setup: thunk, before: thunk, probe: thunk, after: thunk }
  const prerequisite = { ...race, twins: 'prerequisite', control: thunk, prerequisite: thunk }
  const refuses = (opts: Readonly<Record<string, unknown>>, why: RegExp): void =>
    assert.throws(() => twinProveOptionsOf(opts), why)

  it('names every twin kind', () => {
    assert.ok(rules.startsWith('Phase rules'))
    for (const kind of PROVE_TWIN_KINDS) assert.ok(rules.includes(`\`'${kind}'\``), kind)
  })

  it('required thunks: setup, probe and the state reads', () => {
    assert.ok(rules.includes('Every phase is a thunk, never a recorded response'))
    assert.ok(rules.includes('`setup` and `probe` are required'))
    assert.ok(rules.includes('pass both `before` and `after`, or one `observe` thunk'))
    twinProveOptionsOf(race)
    twinProveOptionsOf({ twins: 'race', setup: thunk, observe: thunk, probe: thunk })
    refuses({ ...race, setup: undefined }, /setup is required/)
    refuses({ ...race, probe: undefined }, /probe is required/)
    refuses({ ...race, before: undefined }, /before and after \(or observe\) are required/)
    refuses({ ...race, after: undefined }, /before and after \(or observe\) are required/)
    refuses({ ...race, probe: { status: 200 } }, /probe must be a thunk/)
  })

  it('observe excludes before / after', () => {
    assert.ok(rules.includes('`observe` together with `before` or `after` is refused'))
    refuses({ ...race, observe: thunk, after: undefined }, /pass one of them/)
    refuses({ ...race, observe: thunk, before: undefined }, /pass one of them/)
  })

  it('only prerequisite takes control and prerequisite, and it needs both', () => {
    assert.ok(rules.includes("`twins: 'prerequisite'` also requires `control`"))
    assert.ok(rules.includes('Every other kind refuses `control` and `prerequisite`'))
    twinProveOptionsOf(prerequisite)
    refuses({ ...prerequisite, control: undefined }, /needs control/)
    refuses({ ...prerequisite, prerequisite: undefined }, /needs control/)
    for (const twins of PROVE_TWIN_KINDS.filter(k => k !== 'prerequisite'))
      for (const key of ['control', 'prerequisite'])
        refuses({ ...race, twins, [key]: thunk }, /takes no control \/ prerequisite/)
  })
})
