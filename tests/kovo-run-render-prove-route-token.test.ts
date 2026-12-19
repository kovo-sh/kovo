// pmr-1f8fa533d468: every settled `--prove` verdict leads with the `<oracle>[/<mode>]` header token, and
// `formatProveHeader` throws on a route that does not round-trip. An argv route outside that grammar (`--prove a/b`,
// whitespace in the oracle or mode) must fail closed as a usage error at the parser, never reach the renderer and
// crash the worker lane.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseKovoRunArgv } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { formatProveHeader } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'

const REJECTED: readonly (readonly string[])[] = [
  ['--prove', 'intra_tenant_rbac/role_swap'],
  ['--prove=a/b'],
  ['--oracle', 'a/b'],
  ['--prove', 'a b'],
  ['--prove', ' padded'],
  ['--prove', 'a\tb'],
  ['--prove', 'a', '--mode', 'm n'],
  ['--prove', 'a/b', '--mode', 'm'],
]

describe('kovo-run --prove route token', () => {
  for (const argv of REJECTED) {
    it(`rejects ${JSON.stringify(argv)} as a usage error`, () => {
      const parsed = parseKovoRunArgv(argv)
      assert.equal(typeof parsed, 'string', `parsed: ${JSON.stringify(parsed)}`)
      const doc = JSON.parse(parsed as string) as Record<string, unknown>
      assert.equal(doc['confirmed'], false)
      assert.equal(doc['error'], 'usage_error')
      assert.match(String(doc['usageError']), /--prove/)
    })
  }

  it('names the --mode spelling for an <oracle>/<mode> route', () => {
    const doc = JSON.parse(parseKovoRunArgv(['--prove', 'x_oracle/y_mode']) as string)
    assert.match(String(doc.usageError), /kovo-run --prove x_oracle --mode y_mode/)
  })

  it('every accepted route renders a round-tripping header', () => {
    for (const argv of [
      ['--prove', 'a'],
      ['--prove', 'a', '--mode', 'm'],
      ['--prove', 'a', '--mode', 'm/n'],
    ]) {
      const parsed = parseKovoRunArgv(argv)
      assert.equal(typeof parsed, 'object', String(parsed))
      const { prove, mode } = parsed as Exclude<typeof parsed, string>
      const h = { kind: 'confirmed', oracle: prove!, mode: mode ?? null, round: 1 } as const
      assert.doesNotThrow(() => formatProveHeader(h))
    }
  })
})
