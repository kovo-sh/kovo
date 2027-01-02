/**
 * The first 25 lines of both generated `kovo.d.ts` files (`head -25`, what a worker reads first) name the calls a proof is
 * written with (Rung 1, <1s, `$0`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  renderKovoSdkDts,
  renderSlimKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'

const HEAD = [
  'kovo.probe(',
  'kovo.control(',
  'kovo.crossSite.submitForm(',
  'kovo.crossSite.ws(',
  'KovoAuthJarOptions',
]

describe('kovo.d.ts head', () => {
  const files = { 'the full file': renderKovoSdkDts(), 'the slim index': renderSlimKovoSdkDts() }
  for (const [name, text] of Object.entries(files))
    it(`${name} surfaces the universal members in its first 25 lines`, () => {
      const head = text.split('\n').slice(0, 25).join('\n')
      for (const call of HEAD) assert.ok(head.includes(call), `${call} missing from:\n${head}`)
    })

  it('the sandbox interface comes before the oracle unions and the mint catalog', () => {
    const full = files['the full file']
    const at = (text: string) => full.indexOf(text)
    assert.ok(at('interface KovoSandbox {') > 0)
    assert.ok(at('interface KovoSandbox {') < at('type KovoCanonicalOracle ='))
    assert.ok(at('  readonly probe: ') < at('  readonly round: '))
  })

  it('the named option keys exist on the declared types', () => {
    const full = files['the full file']
    const jar = /interface KovoAuthJarOptions \{[\s\S]*?\n\}/.exec(full)?.[0] ?? ''
    for (const key of ['bearer', 'from', 'header', 'scheme'])
      assert.match(jar, new RegExp(`readonly ${key}\\??: `))
    const crossSite = /interface KovoCrossSiteApi \{[\s\S]*?\n\}/.exec(full)?.[0] ?? ''
    assert.match(crossSite, /\n  submitForm\(/)
    assert.match(crossSite, /\n  ws\(/)
  })
})
