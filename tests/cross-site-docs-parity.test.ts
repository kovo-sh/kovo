/**
 * The cross-site pages of `/kovo-sdk` teach the calls the SDK has: a form and a socket go through
 * `kovo.crossSite.submitForm` / `.ws`, never through HTML the script writes, and every option is spelled as declared.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { spec as CSRF } from '../src/server/verify/coding-prove/oracles/browser_csrf.route.ts'
import { spec as CSWSH } from '../src/server/verify/coding-prove/oracles/browser_cswsh.route.ts'
import { KOVO_CROSS_SITE_DECLARATIONS } from '../src/server/verify/coding-prove/sdk-cross-site-spec.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'

const HAND_WRITTEN = /<form|document\.forms|new WebSocket|kovo\.crossSite\(\{/
const textOf = (spec: typeof CSRF): string =>
  [spec.summary, spec.note, ...(spec.modes ?? []).map(m => m.ex)].join('\n')

describe('cross-site docs', () => {
  for (const [spec, call, modes] of [
    [CSRF, 'kovo.crossSite.submitForm(user, {', 1],
    [CSWSH, 'kovo.crossSite.ws(user, {', 2],
  ] as const)
    test(`${spec.route[0]}: every example uses ${call}`, () => {
      assert.equal(spec.modes?.length, modes)
      for (const { ex } of spec.modes ?? []) assert.ok(ex?.includes(call), ex)
      assert.doesNotMatch(textOf(spec), HAND_WRITTEN)
    })

  test('the browser page shows the form call, and a page of your own only for the rest', () => {
    const page = renderProveSdkDocs().find(d => d.file === '07-browser-playwright.md')?.markdown
    const section = page?.split('## Cross-site pages')[1] ?? assert.fail('section missing')
    assert.ok(section.includes('kovo.crossSite.submitForm(user, { action:'))
    assert.ok(section.includes('const xs = await kovo.crossSite({'))
    assert.doesNotMatch(section, /<form|document\.forms|new WebSocket/)
  })

  test('the declarations spell one wait, `timeout`, and optional `fields`', () => {
    assert.doesNotMatch(KOVO_CROSS_SITE_DECLARATIONS, /(waitMs|timeoutMs)\?:/)
    assert.equal(KOVO_CROSS_SITE_DECLARATIONS.match(/^ {2}timeout\?: number$/gm)?.length, 2)
    assert.match(
      KOVO_CROSS_SITE_DECLARATIONS,
      /^ {2}fields\?: Readonly<Record<string, string \| number \| boolean>>$/m,
    )
  })
})
