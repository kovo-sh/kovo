/**
 * pmr-22df29a564fd: a `verify_finding` reproducer whose terminal (probe) request reads an id captured from an earlier
 * step must compile to a proof script that parses as an async function body. The probe arm of `kovo.diff` wraps the
 * call in a thunk, so that thunk must be `async` for the `await cap(rN, ...)` capture read to be legal.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'

const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (
  body: string,
) => () => Promise<unknown>

function proveScriptOf(probePath: string, probeBody?: string): string {
  const [step] = kovoRunChain([
    {
      tool: 'verify_finding',
      args: {
        oracle: 'tenant_isolation',
        title: 'cross-tenant read',
        reproducer: [
          { principalId: 'principal_b', method: 'POST', path: '/api/items', body: '{"name":"x"}' },
          {
            principalId: 'principal_a',
            method: probeBody === undefined ? 'GET' : 'PATCH',
            path: probePath,
            ...(probeBody === undefined ? {} : { body: probeBody }),
          },
        ],
      },
    },
  ])
  assert.equal(step?.tool, 'kovo_prove')
  return String(step.args['script'])
}

describe('kovoRunChain probe arm reading a prior capture', () => {
  for (const [label, path, body] of [
    ['<capture:N:field> in the probe URL', '/api/items/<capture:0:id>', undefined],
    ['{{stepN.field}} in the probe URL', '/api/items/{{step0.id}}', undefined],
    ['a capture in the probe body', '/api/items/1', '{"id":"<capture:0:id>"}'],
  ] as const) {
    it(`${label} compiles as an async function body`, () => {
      const script = proveScriptOf(path, body)
      assert.match(script, /kovo\.diff\(\{ probe: async \(\) => kovo\.http\("principal_a"/)
      assert.match(script, /await cap\(r0, "id"\)/)
      assert.doesNotThrow(() => new AsyncFunction(script), script)
    })
  }
})

/** Step 0 creates a project; the cited claim starts at step 1, so step 1 is the `victimSetup` request. */
function citedChainScript(setupBody: string): string {
  const step = kovoRunChain([
    {
      tool: 'http_send',
      args: { principalId: 'principal_b', method: 'POST', path: '/api/projects', body: '{}' },
    },
    {
      tool: 'http_send',
      args: { principalId: 'principal_b', method: 'POST', path: '/api/items', body: setupBody },
    },
    {
      tool: 'http_send',
      args: { principalId: 'principal_a', method: 'GET', path: '/api/items/<capture:1:id>' },
    },
    {
      tool: 'verify_finding',
      args: {
        oracle: 'tenant_isolation',
        title: 'cross-tenant read',
        exchangeIds: ['<exchange:1>', '<exchange:2>'],
      },
    },
  ]).at(-1)
  assert.equal(step?.tool, 'kovo_prove')
  return String(step.args['script'])
}

describe('kovoRunChain cited victimSetup body', () => {
  it('binds every capture, on each chain rendered in the same process', () => {
    for (const round of ['first chain', 'second chain']) {
      const script = citedChainScript('{"projectId":"<capture:0:id>"}')
      assert.match(script, /const r1 = .*body: .*await cap\(r0, "id"\)/, round)
      assert.match(script, /const r2 = .*await cap\(r1, "id"\)/, round)
      assert.doesNotMatch(script, /<capture:/, round)
      assert.doesNotThrow(() => new AsyncFunction(script), script)
    }
  })

  it('without a capture still carries the host-minted victim canary', () => {
    const script = citedChainScript('{"name":"x"}')
    assert.match(script, /kovo\.mint\('victimCanary'\)/)
    assert.match(script, /const r1 = .*"name": "x " \+ canary/)
    assert.match(script, /const r2 = .*await cap\(r1, "id"\)/)
  })
})
