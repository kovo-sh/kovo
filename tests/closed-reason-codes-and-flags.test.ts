import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  classifyProveOutcome,
  classifyProveSettlement,
  REASON_CLASS,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  isRejectReasonCode,
  REJECT_REASON_CODES,
} from '../src/server/core/ports/reject-reason-codes.ts'
import {
  parseKovoRunCommand,
  renderKovoRunUsage,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  KOVO_RUN_FLAG_SPEC,
  KOVO_RUN_ORACLE_FLAG,
} from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  CODING_SWARM_BASH_PI_TOOL,
  CODING_SWARM_TOOLS,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { machineCode } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'

describe('closed RejectReasonCode union', () => {
  test('every code has an explicit REASON_CLASS entry and the table has no extra keys', () => {
    assert.equal(
      new Set(REJECT_REASON_CODES).size,
      REJECT_REASON_CODES.length,
      'no duplicate codes',
    )
    for (const code of REJECT_REASON_CODES) {
      assert.ok(Object.hasOwn(REASON_CLASS, code), `REASON_CLASS misses ${code}`)
    }
    assert.deepEqual(Object.keys(REASON_CLASS).sort(), [...REJECT_REASON_CODES].sort())
  })

  test('isRejectReasonCode accepts exactly the closed set', () => {
    for (const code of REJECT_REASON_CODES) assert.equal(isRejectReasonCode(code), true)
    for (const v of [
      '',
      'Enforced_Control',
      'enforced_control ',
      'toString',
      '__proto__',
      'v8:auth',
    ]) {
      assert.equal(isRejectReasonCode(v), false, v)
    }
  })

  test("'open'-classified host codes never settle an obligation; settled codes still do", () => {
    for (const code of REJECT_REASON_CODES) {
      const got = classifyProveOutcome({ confirmed: false, reasonCode: code })
      const cls = REASON_CLASS[code]
      // `host_unarmed` only splits the gap telemetry: its obligation outcome stays `open`.
      // `probe_refusal` settles as the denial unless the host saw the probe's answer decide no access.
      // A bare role-premise miss attaches no checked restriction evidence, so it stays `open`.
      const unattached = code === 'missing_role_restriction_premise'
      const want =
        unattached || cls === 'host_unarmed'
          ? 'open'
          : cls === 'probe_refusal'
            ? 'enforced_control'
            : cls
      assert.equal(got, want, code)
      if (cls !== 'probe_refusal') continue
      const decisive = { probe: { accessDecision: 'unobserved' } } as const
      assert.equal(
        classifyProveOutcome({ confirmed: false, reasonCode: code, decisive }),
        'open',
        code,
      )
    }
    assert.equal(classifyProveOutcome({ confirmed: false, reasonCode: 'not_a_known_code' }), 'open')
  })

  test('classifyProveSettlement keeps the reasonCode > failedStage > errorClass precedence', () => {
    const a = classifyProveSettlement({
      confirmed: false,
      reasonCode: 'probe_not_ok',
      failedStage: 'terminal_oracle',
      errorClass: 'http_error',
    })
    assert.equal(a.reasonCode, 'probe_not_ok')
    assert.equal(a.receiptId, null)
    const b = classifyProveSettlement({ confirmed: false, failedStage: 'oracle_not_routable' })
    assert.deepEqual(b, {
      outcome: 'not_applicable',
      reasonCode: 'oracle_not_routable',
      receiptId: null,
    })
    const c = classifyProveSettlement({ confirmed: false, errorClass: 'sandbox_timeout' })
    assert.deepEqual(c, {
      outcome: 'transient_error',
      reasonCode: 'sandbox_timeout',
      receiptId: null,
    })
    const d = classifyProveSettlement({
      confirmed: true,
      receiptId: 'rcpt-1',
      reasonCode: 'kernel_confirmed',
    })
    assert.deepEqual(d, {
      outcome: 'confirmed',
      reasonCode: 'kernel_confirmed',
      receiptId: 'rcpt-1',
    })
    assert.deepEqual(classifyProveSettlement({ confirmed: false }), {
      outcome: 'open',
      reasonCode: null,
      receiptId: null,
    })
  })

  test('machineCode preserves exact wire strings for closed codes, kernel tokens and fallbacks', () => {
    assert.equal(machineCode('terminal_oracle_rejected', 'probe_not_2xx'), 'probe_not_2xx')
    assert.equal(machineCode('terminal_oracle_rejected', 'v8:auth'), 'v8:auth')
    assert.equal(
      machineCode('terminal_oracle_rejected', 'Prose sentence.'),
      'terminal_oracle_rejected',
    )
  })
})

/** Every `--<flag>` token following a `kovo-run ` mention on one source line (no regex: a plain token walk). */
function kovoRunFlagMentions(line: string): readonly string[] {
  const at = line.indexOf('kovo-run ')
  if (at < 0) return []
  const out: string[] = []
  for (const raw of line.slice(at).split(' ')) {
    if (!raw.startsWith('--')) continue
    let name = ''
    for (const c of raw.slice(2)) {
      if ((c >= 'a' && c <= 'z') || (c === '-' && name !== '')) name += c
      else break
    }
    if (name !== '') out.push(name)
  }
  return out
}

describe('single-source KOVO_RUN_FLAG_SPEC', () => {
  test('every `kovo-run --<flag>` the production source renders or documents is a flag the parser accepts', () => {
    // A host-published plane doc (or a comment) must never instruct a command the grammar rejects: a retired flag
    // (e.g. the guard-anchor pair) is retired together with every doc that still prints it.
    // `--oracle <o>` is the parser's `--prove <o>` alias (`KOVO_RUN_ORACLE_FLAG`), the unified command's family flag.
    const oracleAlias = KOVO_RUN_ORACLE_FLAG.slice('--'.length)
    const accepted = new Set<string>([...Object.keys(KOVO_RUN_FLAG_SPEC), 'help', oracleAlias])
    const stale: string[] = []
    for (const root of ['src', 'worker']) {
      for (const rel of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
        if (!rel.endsWith('.ts') || rel.split('/').includes('node_modules')) continue
        const lines = readFileSync(join(root, rel), 'utf8').split('\n')
        lines.forEach((line, i) => {
          for (const flag of kovoRunFlagMentions(line))
            if (!accepted.has(flag)) stale.push(`${root}/${rel}:${i + 1} --${flag}`)
        })
      }
    }
    assert.deepEqual(stale, [])
  })

  const flags = Object.keys(KOVO_RUN_FLAG_SPEC) as (keyof typeof KOVO_RUN_FLAG_SPEC)[]
  // A switch (`arg: null`) takes no value; `--args` takes one JSON object.
  const sampleOf = (f: keyof typeof KOVO_RUN_FLAG_SPEC): string[] =>
    KOVO_RUN_FLAG_SPEC[f].arg === null
      ? []
      : [f === 'args' ? '{}' : f === 'timeout-ms' ? '60000' : 'v']
  const tokenOf = (f: keyof typeof KOVO_RUN_FLAG_SPEC): string => {
    const { arg } = KOVO_RUN_FLAG_SPEC[f]
    return arg === null ? `--${f}` : `--${f} ${arg}`
  }
  const bashDescription = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function
    .description

  test('every spec flag is a flag the parser accepts (and includes --hypothesis)', () => {
    assert.ok(flags.includes('hypothesis'))
    for (const f of flags) {
      const flagArgv = f === 'prove' ? [] : [`--${f}`, ...sampleOf(f)]
      // A flag is accepted in prove mode, explore mode, or the zero-send `--premise` query mode.
      const prove = parseKovoRunCommand(['--prove', 'x', ...flagArgv])
      const explore = f === 'prove' ? prove : parseKovoRunCommand(flagArgv)
      const premiseArgv = f === 'premise' ? flagArgv : ['--premise', 'GET /x', ...flagArgv]
      const premise = parseKovoRunCommand(premiseArgv)
      const ok = [prove, explore, premise].some(p => typeof p === 'object')
      assert.ok(ok, `--${f} rejected: ${String(prove)} / ${String(explore)} / ${String(premise)}`)
    }
    assert.equal(typeof parseKovoRunCommand(['--prove', 'x', '--not-a-flag', 'v']), 'string')
  })

  test('--json: the explore JSON switch, and a no-op alias on --prove (never a refusal)', () => {
    assert.equal(typeof parseKovoRunCommand(['--json']), 'object')
    const prove = parseKovoRunCommand(['--prove', 'x', '--json'])
    assert.equal(typeof prove, 'object')
    assert.equal((prove as { json: boolean }).json, true)
  })

  test('every flag appears in renderKovoRunUsage() and the offered bash tool description', () => {
    const usage = renderKovoRunUsage()
    for (const f of flags) {
      const token = tokenOf(f)
      assert.ok(usage.includes(token), `usage misses ${token}`)
      assert.ok(bashDescription.includes(token), `bash description misses ${token}`)
      assert.ok(CODING_SWARM_BASH_PI_TOOL.description.includes(token), `pi tool misses ${token}`)
    }
    assert.ok(bashDescription.includes('kovo-run --prove'))
  })

  test('parse errors are one actionable line pointing at kovo-run --help', () => {
    const err = parseKovoRunCommand(['--bogus', 'x'])
    assert.equal(typeof err, 'string')
    assert.ok(!(err as string).includes('\n'))
    assert.ok((err as string).endsWith('Run: kovo-run --help'))
  })
})
