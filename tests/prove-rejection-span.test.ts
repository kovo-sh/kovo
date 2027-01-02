/**
 * A rejection's script position (`rejectionSpanOf`, the verdict's `frame:` caret) and the one privacy boundary
 * (`diagTextSanitizerOf`): the thrown line (no column), else the probe's `kovo.*` call site, else the last script call
 * site; a script line the boundary rewrote keeps its line but drops its column. The boundary scrubs exact mints, masks
 * opaque tokens, redacts, and clips with explicit truncation state.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script, createContext } from 'node:vm'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import {
  diagTextSanitizerOf,
  rejectionSpanOf,
  type RejectionSpanInput,
} from '../src/server/verify/coding-prove/unsat-diagnostic-ir.ts'

const base: RecordedProveExchange = {
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/notes/7',
  pathAndQuery: '/notes/7',
  query: {},
  rawRequestUrl: '/notes/7',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '{"id":7}',
  responseJson: { id: 7 },
  actorPersona: 'alice',
  actorTenant: 't1',
  actorRole: 'user',
  credentialFingerprint: 'fa',
  usedHandles: [],
}

/** Run `script` in a realm whose `user.fetch(over)` records (and stamps) one exchange per call. */
function recordScript(
  script: string,
  rows: readonly Partial<RecordedProveExchange>[],
): RecordedProveExchange[] {
  const out: RecordedProveExchange[] = []
  const file = proveScriptFilenameOf(1)
  function get(): void {
    const id = { exchangeId: `x${out.length + 1}`, seq: out.length + 1 }
    const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
    const ex = withHostHop({ ...base, ...id, ...rows[out.length] }, hop)
    stampScriptCall(ex, captureScriptCall(get, file, 'user.fetch'))
    out.push(ex)
  }
  new Script(`"use strict";\n${script}`, { filename: file }).runInContext(
    createContext({ user: { fetch: get } }),
  )
  return out
}

const inputOf = (over: Partial<RejectionSpanInput>): RejectionSpanInput => ({
  script: '',
  errorLine: undefined,
  exchanges: [],
  probe: undefined,
  sanitizer: diagTextSanitizerOf([], undefined),
  ...over,
})

describe('rejectionSpanOf', () => {
  it("points at the probe's call site, not the host-brokered exchange after it", () => {
    const script = 'user.fetch()\nuser.fetch()'
    const scripted = recordScript(script, [
      { roleTag: 'victimSetup' },
      { actorPersona: 'bob', status: 403, roleTag: 'probe' },
    ])
    const anon = { ...base, exchangeId: 'x3', seq: 3, actorPersona: 'anon', status: 401 }
    const exchanges = [...scripted, anon]
    assert.deepEqual(rejectionSpanOf(inputOf({ script, exchanges, probe: scripted[1] })), {
      line: 2,
      col: 6,
    })
  })

  it('falls back to the last script call site without a probe; null without any call site', () => {
    const script = 'for (let i = 0; i < 3; i++) user.fetch()\n  user.fetch()'
    const exchanges = recordScript(script, [{}, {}, {}, {}])
    assert.deepEqual(rejectionSpanOf(inputOf({ script, exchanges })), { line: 2, col: 8 })
    assert.equal(rejectionSpanOf(inputOf({ script, exchanges: [base] })), null)
  })

  it('a thrown line is a line-only span', () => {
    const script = "user.fetch()\nthrow new Error('boom')"
    const exchanges = recordScript('user.fetch()', [{}])
    assert.deepEqual(rejectionSpanOf(inputOf({ script, exchanges, errorLine: 2 })), {
      line: 2,
      col: null,
    })
  })

  it('drops the column of a script line the privacy boundary rewrote (no caret under the wrong token)', () => {
    const secret = 'plaintext-canary-value'
    const script = `user.fetch('${secret}')`
    const exchanges = recordScript(script, [{ roleTag: 'probe' }])
    const sanitizer = diagTextSanitizerOf([t => t.replaceAll(secret, '__KOVO_MINT_x__')], undefined)
    const input = inputOf({ script, exchanges, probe: exchanges[0], sanitizer })
    assert.deepEqual(rejectionSpanOf(input), { line: 1, col: null })
    assert.deepEqual(rejectionSpanOf({ ...input, sanitizer: diagTextSanitizerOf([], undefined) }), {
      line: 1,
      col: 6,
    })
  })
})

describe('diagTextSanitizerOf', () => {
  it('privacy boundary: exact mint scrub, opaque-token mask, line ceiling with truncation state', () => {
    const counters: string[] = []
    const secret = 'plaintext-canary-value'
    const s = diagTextSanitizerOf([t => t.replaceAll(secret, '__KOVO_MINT_x__')], n =>
      counters.push(n),
    )
    const token = 'a1'.repeat(24)
    assert.equal(s.text(`send ${secret} then ${token}`), 'send __KOVO_MINT_x__ then ‹opaque 48B›')
    assert.equal(
      s.text('id 550e8400-e29b-41d4-a716-446655440000'),
      'id 550e8400-e29b-41d4-a716-446655440000',
    )
    assert.deepEqual(s.truncation(), { kind: 'whole' })
    const long = s.text('x '.repeat(PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes))
    assert.ok(long.endsWith(` [+${PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes} bytes]`))
    assert.deepEqual(s.truncation(), {
      kind: 'clipped',
      ceiling: 'PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes',
      bytes: PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes,
    })
    assert.deepEqual(counters, ['coding_prove.diagnostics_line_clipped'])
  })
})
