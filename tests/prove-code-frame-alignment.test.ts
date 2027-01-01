/**
 * PROVE-DX W1-format pins:
 *   (1) the rejection span (`rejectionSpanOf`) indexes the script line UNTRIMMED, so `scriptCodeFrameOf` places a
 *       token-wide caret at the exact column of a space- or tab-indented call; a line the sanitizer rewrote drops its
 *       column (no caret);
 *   (2) `formatProveHeader` -> `parseProveHeader` round-trips exactly for every `ProveDispositionKind`, and an
 *       ambiguous header fails closed;
 *   (3) the plain-text verdict stays below `DEFAULT_SHELL_INLINE_BYTES` (a 30 KB hint clipped at the registered line
 *       ceiling), leads with `[<kind>]` from `proveDispositionOf`, carries the raw `kernel:` fields, the unified
 *       `timeline:` and no error-card `docs:` pointer, and `--json` prints v2;
 *   (4) `prove-rejection-disposition.ts` forwards no `diagnosticClass`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script, createContext } from 'node:vm'
import { DEFAULT_SHELL_INLINE_BYTES } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildProveJsonV2,
  formatProveHeader,
  parseProveHeader,
  renderProveRunPlainText,
  renderProveRunText,
  type ProveHeader,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  proveDispositionOf,
  type ProveDispositionKind,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { scriptCodeFrameOf } from '../src/server/verify/coding-prove/prove-ts-typecheck.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import {
  diagTextSanitizerOf,
  rejectionSpanOf,
} from '../src/server/verify/coding-prove/unsat-diagnostic-ir.ts'

const exchange = (i: number, status: number): RecordedProveExchange => ({
  exchangeId: `x${i}`,
  seq: i,
  origin: 'http://o',
  method: 'PATCH',
  path: '/notes/7',
  pathAndQuery: '/notes/7',
  query: {},
  rawRequestUrl: '/notes/7',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: {},
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'alice',
  actorTenant: 't1',
  actorRole: 'user',
  credentialFingerprint: 'fa',
  usedHandles: [],
})

/** Run `script` in a realm whose `user.fetch()` records one stamped exchange per call. */
function recordScript(script: string): RecordedProveExchange[] {
  const out: RecordedProveExchange[] = []
  const file = proveScriptFilenameOf(1)
  function send(): void {
    const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 })
    const ex = withHostHop(exchange(out.length + 1, 403), hop)
    stampScriptCall(ex, captureScriptCall(send, file, 'user.fetch'))
    out.push(ex)
  }
  new Script(`"use strict";\n${script}`, { filename: file }).runInContext(
    createContext({ user: { fetch: send } }),
  )
  return out
}

function focusOf(script: string, scrub: (t: string) => string = t => t) {
  const exchanges = recordScript(script)
  const span = rejectionSpanOf({
    script,
    errorLine: undefined,
    exchanges,
    probe: exchanges.at(-1),
    sanitizer: diagTextSanitizerOf([scrub], undefined),
  })
  assert.ok(span !== null)
  return span
}

const id = (s: string): string => s

describe('(1) untrimmed, token-wide caret code frame', () => {
  for (const indent of ['    ', '\t\t', ' \t ']) {
    it(`aligns the caret under the call token of a ${JSON.stringify(indent)}-indented line`, () => {
      const script = `const a = 1\n${indent}user.fetch()`
      const f = focusOf(script)
      assert.equal(f.line, 2)
      assert.ok(f.col !== null)
      const frame = scriptCodeFrameOf(script, { line: f.line, column: f.col }, id)
      assert.equal(frame[0], `2 | ${indent}user.fetch()`)
      const caretLine = frame[1]!.slice('  | '.length)
      const pad = caretLine.slice(0, caretLine.indexOf('^'))
      assert.equal(pad.length, f.col - 1, 'caret sits at the exact column')
      assert.deepEqual(
        [...pad].map((c, i) => (c === '\t') === (`${indent}user.fetch()`[i] === '\t')),
        [...pad].map(() => true),
        'every tab of the prefix is copied (aligned in any tab width)',
      )
      const width = caretLine.length - pad.length
      const token = `${indent}user.fetch()`.slice(f.col - 1, f.col - 1 + width)
      assert.ok(
        width >= 1 && /^[A-Za-z_$][\w$]*$/.test(token),
        `caret spans one token, got ${token}`,
      )
    })
  }

  it('a line the sanitizer rewrote keeps its text but drops its column (no caret, fail closed)', () => {
    const script = '  user.fetch() // SECRETVALUE'
    const f = focusOf(script, t => t.replaceAll('SECRETVALUE', '<minted>'))
    assert.deepEqual(f, { line: 1, col: null })
    const sanitize = (t: string): string => t.replaceAll('SECRETVALUE', '<minted>')
    const frame = scriptCodeFrameOf(script, { line: 1, column: 3 }, sanitize)
    assert.deepEqual(frame, ['1 |   user.fetch() // <minted>'])
  })
})

const KINDS: Readonly<Record<ProveDispositionKind, true>> = {
  confirmed: true,
  policy_sealed: true,
  not_applicable: true,
  no_round: true,
  host_unarmed: true,
  kernel_open: true,
  transient: true,
}

describe('(2) header grammar round trip', () => {
  const headersOf = (kind: ProveDispositionKind): ProveHeader[] =>
    [null, 'role_write'].flatMap(mode =>
      ([1, 2] as const).flatMap((round): ProveHeader[] =>
        kind === 'confirmed'
          ? [{ kind, oracle: 'intra_tenant_rbac', mode, round }]
          : [null, 'no_isolated_id'].map(reasonCode => ({
              kind,
              reasonCode,
              oracle: 'intra_tenant_rbac',
              mode,
              round,
            })),
      ),
    )
  it('parse(format(h)) === h for every ProveDispositionKind', () => {
    for (const kind of Object.keys(KINDS) as ProveDispositionKind[]) {
      for (const h of headersOf(kind)) {
        const line = formatProveHeader(h)
        assert.deepEqual(parseProveHeader(line), h, line)
        assert.equal(formatProveHeader(parseProveHeader(line)!), line)
      }
    }
    assert.equal(
      formatProveHeader({
        kind: 'host_unarmed',
        reasonCode: 'script_error',
        oracle: 'intra_tenant_rbac',
        mode: 'role_write',
        round: 2,
      }),
      'REJECTED [host_unarmed] script_error intra_tenant_rbac/role_write r2',
    )
    assert.equal(
      formatProveHeader({ kind: 'confirmed', oracle: 'idor', mode: null, round: 2 }),
      'CONFIRMED idor r2',
    )
  })
  it('fails closed on lines outside the grammar and on headers that cannot round-trip', () => {
    for (const bad of [
      '',
      'CONFIRMED idor',
      'CONFIRMED idor r3',
      'REJECTED [confirmed] x idor r1',
      'REJECTED [CLEAN_TWIN_ENFORCED] x idor r1',
      'REJECTED kernel_open x idor r1',
      'REJECTED [kernel_open] x idor/ r1',
      'REJECTED [kernel_open]  idor r1',
    ])
      assert.equal(parseProveHeader(bad), null, bad)
    const route = { oracle: 'idor', mode: null, round: 1 } as const
    assert.throws(() => formatProveHeader({ kind: 'transient', reasonCode: 'a b', ...route }))
    assert.throws(() => formatProveHeader({ kind: 'transient', reasonCode: 'no_reason', ...route }))
    assert.throws(() =>
      formatProveHeader({ kind: 'confirmed', oracle: 'a/b', mode: null, round: 1 }),
    )
  })
})

describe('(3) compact plain text + --json v2', () => {
  const script = 'const r = user.fetch()\n\tuser.fetch()'
  const outcome: ProofScriptOutcome = {
    confirmed: false,
    oracle: 'intra_tenant_rbac',
    round: 2,
    reasonCode: 'probe_denied',
    failedStage: 'settlement',
    roundDiff: {
      step: 2,
      persona: 'bob',
      method: 'PATCH',
      path: '/notes/7',
      r1Status: 200,
      r2Status: 403,
    },
    unsatDiagnostic: { span: { line: 2, col: 2 } },
    hint: 'y'.repeat(30_000),
    rejectionFacts: {
      witness: {
        kind: 'obligation',
        code: 'OBL_PROBE_EFFECT',
        cause: { kind: 'probe_denied' },
        unmet: ['probe_effect', 'readback_changed'],
      } as { readonly kind: string },
      contractGaps: [{ slot: 'anon_control' }],
      truncation: { truncated: false },
    },
  }
  const input = { oracle: 'intra_tenant_rbac', opId: 'PATCH /notes/7' }
  const view: ProveTextView = {
    disposition: proveDispositionOf(input, outcome),
    outcome,
    mode: 'role_write',
    script,
    exchanges: [
      {
        exchangeId: 'x2-e1',
        persona: 'alice',
        method: 'GET',
        path: '/notes/7',
        wireRoute: '/notes/7',
        status: 200,
      },
      {
        exchangeId: 'x2-e2',
        persona: 'alice',
        method: 'PATCH',
        path: '/notes/7',
        wireRoute: '/notes/7',
        status: 403,
      },
    ],
    savedSeq: 4,
    recipe: null,
    example: null,
    repeatCount: null,
  }

  it('renders the header, raw kernel fields, timeline, aligned frame and saved pointer below the inline cap', () => {
    const text = renderProveRunPlainText(view)
    const kind = view.disposition.kind
    assert.notEqual(kind, 'confirmed')
    assert.ok(
      Buffer.byteLength(text) < DEFAULT_SHELL_INLINE_BYTES / 4,
      `${Buffer.byteLength(text)}B`,
    )
    const lines = text.split('\n')
    assert.equal(lines[0], `REJECTED [${kind}] probe_denied intra_tenant_rbac/role_write r2`)
    assert.deepEqual(parseProveHeader(lines[0]!), {
      kind,
      reasonCode: 'probe_denied',
      oracle: 'intra_tenant_rbac',
      mode: 'role_write',
      round: 2,
    })
    assert.ok(
      lines.includes(
        'kernel: witness=obligation code=OBL_PROBE_EFFECT cause=probe_denied unmet=probe_effect,readback_changed gaps=anon_control',
      ),
    )
    assert.ok(lines.includes('timeline:'))
    assert.ok(lines.includes('  #1 x2-e1 200 GET /notes/7'))
    assert.ok(lines.includes('  #2 x2-e2 403 PATCH /notes/7 diverged r1=200 r2=403'))
    assert.ok(lines.includes('  2 | \tuser.fetch()'))
    assert.ok(lines.includes('    | \t^^^^'))
    assert.equal(
      lines.some(l => l.startsWith('docs: ')),
      false,
      'no error card pointer: the facts speak',
    )
    assert.equal(lines.at(-1), 'saved: /kovo-scratch/exchanges/p4.{js,out,json}')
    const hint = lines.find(l => l.startsWith('hint: ')) ?? ''
    assert.ok(
      hint.endsWith(` [+${30_000 - 2048} bytes]`),
      'the hint is clipped at the registered line ceiling',
    )
    assert.ok(
      lines.includes(
        `truncated: ${30_000 - 2048} bytes past PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes`,
      ),
    )
  })

  it('--json prints the v2 document the plain text is projected from', () => {
    const doc = JSON.parse(renderProveRunText(view, 'json')) as Record<string, unknown>
    assert.deepEqual(doc, JSON.parse(JSON.stringify(buildProveJsonV2(view))))
    assert.equal(doc['version'], 2)
    assert.equal(doc['disposition'], view.disposition.kind)
    assert.equal(renderProveRunText(view, 'text'), renderProveRunPlainText(view))
  })

  it('a confirmed verdict is the CONFIRMED header, the receipt and the saved pointer only', () => {
    const ok: ProofScriptOutcome = {
      confirmed: true,
      oracle: 'idor',
      round: 2,
      receiptId: 'run:e1,e2',
    }
    const text = renderProveRunPlainText({
      ...view,
      outcome: ok,
      mode: null,
      exchanges: [],
      disposition: proveDispositionOf({ oracle: 'idor' }, ok),
    })
    assert.equal(
      text,
      'CONFIRMED idor r2\nreceipt: run:e1,e2\nsaved: /kovo-scratch/exchanges/p4.{js,out,json}',
    )
  })
})

describe('(4) one disposition source', () => {
  it('proveDispositionOf forwards no diagnosticClass beside kind, whatever script span the host attached', () => {
    const tagged: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'intra_tenant_rbac',
      round: 2,
      reasonCode: 'not_applicable',
      unsatDiagnostic: { span: null },
    }
    const d = proveDispositionOf({ oracle: 'intra_tenant_rbac', opId: 'PATCH /notes/7' }, tagged)
    assert.deepEqual(Object.keys(d).sort(), [
      'kind',
      'operation',
      'oracle',
      'origin',
      'reasonCode',
      'scope',
      'targetPath',
      'tier1Reach',
    ])
    // @ts-expect-error `diagnosticClass` is deleted from `ProveDisposition`
    assert.equal(d.diagnosticClass, undefined)
  })
})
