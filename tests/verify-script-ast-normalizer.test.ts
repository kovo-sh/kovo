/**
 * The inline `kovo_verify` normalizer and alias detector read ONE TypeScript AST pass
 * (`core/ports/runtime-execution-ports.ts`), so code shapes inside strings and comments never drive the
 * rewrite; and the late-binding ports share one fail-closed `defineLatePort` primitive.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { defineLatePort } from '../src/server/core/ports/late-port.ts'
import { prepareVerifyScript } from '../src/server/core/ports/runtime-execution-ports.ts'
import { detectKovoVerifyScriptAliases } from '../src/server/verify/script/verify-runner.ts'

const SDK = "import { runEntrypoint as __kovo_run } from './kovo_verify.ts'\n"

function prepared(code: string): string {
  const out = prepareVerifyScript(code, 'ts', 'T')
  assert.equal(prepareVerifyScript(out, 'ts', 'T'), out, 'normalization must be idempotent')
  return out
}

describe('AST verify-script normalizer', () => {
  test('`export default` inside a template literal is not rewritten', () => {
    const code = 'const s = `\nexport default 1`\nconsole.log(s)'
    assert.equal(prepared(code), code)
    assert.deepEqual(detectKovoVerifyScriptAliases(code), [])
  })

  test('`ctx` only in a comment or string runs verbatim (no fabricated entrypoint)', () => {
    const code = "// uses ctx later\nconsole.log('ctx')"
    assert.equal(prepared(code), code)
  })

  test('runner names in strings do not suppress wrapping', () => {
    const out = prepared("await ctx.log('runEntrypoint(')")
    assert.equal(
      out,
      `${SDK}await __kovo_run(async (ctx) => {\nawait ctx.log('runEntrypoint(')\n}, "T")\n`,
    )
  })

  test('export default function declarations bind as a function expression', () => {
    const out = prepared('export default async function verify(ctx) { return ctx.result({}) }')
    assert.equal(
      out,
      `${SDK}const __kovo_default_export = async function verify(ctx) { return ctx.result({}) }\n;\n` +
        'await __kovo_run(__kovo_default_export, "T")\n',
    )
  })

  test('named hooks, SDK specifiers, and a lone entrypoint expression', () => {
    assert.match(
      prepared('async function verify(ctx) {}\nconst cleanup = () => {}'),
      /await __kovo_run\(\{ verify, cleanup \}, "T"\)\n$/,
    )
    const entry = prepared(
      'import a from \'kovo_verify.js\'\nasync function (ctx) { await import("./kovo_verify") }',
    )
    assert.equal(
      entry,
      `${SDK}import a from './kovo_verify.ts'\nawait __kovo_run((\nasync function (ctx) { await import('./kovo_verify.ts') }\n), "T")\n`,
    )
  })

  test('SDK-argument alias keys come from object literals only', () => {
    assert.deepEqual(
      detectKovoVerifyScriptAliases("await ctx.http_send({ route: '/a' }) // { persona: 'x' }"),
      [],
    )
    assert.deepEqual(detectKovoVerifyScriptAliases("await ctx.http_send({ persona: 'x' })"), [
      'sdk_arg:persona',
    ])
    assert.deepEqual(detectKovoVerifyScriptAliases('const verify = async (ctx) => {}'), [
      'script:named_verify_fn',
    ])
  })
})

describe('defineLatePort', () => {
  test('fails closed with the owner named until registered, then serves the latest value', () => {
    const port = defineLatePort<number>(
      'The demo port',
      'demo.ts',
      message => new RangeError(message),
    )
    assert.throws(
      () => port.get(),
      (err: unknown) => err instanceof RangeError && /demo\.ts/.test(err.message),
    )
    port.register(1)
    port.register(2)
    assert.equal(port.get(), 2)
  })
})
