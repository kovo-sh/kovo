/**
 * VS fix 2 Rung-1 pins (<5s):
 * 1. terminal settlement honours an explicit `role: 'control'` at any status (2xx / 3xx / 4xx) as the kernel
 *    `control` arm, while only 401/403/404 controls count as denied (`expectControlDenied` / v8 pre-chain);
 * 2. `kovo-run --prove --from r<N>` no longer refuses a `kovo.state` explore script (proof rounds read the frozen
 *    explore snapshot);
 * 3. `bash` passes container heredocs with apostrophes in the body through to the shell, and recognizes
 *    `KEY=VAL kovo-run` / `timeout --signal SIG D kovo-run` as the host builtin;
 * 4. ex10 / ex11 repeat Round 1 -> Round 2 deterministically, and ex11 echoes a non-numeric divisor verbatim (200)
 *    where formulas are evaluated while the clean twin rejects it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  type CodingSwarmToolHandlers,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  collectTerminalEvidence,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { ex10SerialTwinRace } from './fixtures/micro-exercises/ex10-serial-twin-race.ts'
import { ex11MassAssignAndCmdEval } from './fixtures/micro-exercises/ex11-mass-assign-and-cmd-eval.ts'
import { call, EXERCISE_MODES, launchExercise } from './fixtures/micro-exercises/types.ts'

const exchange = (
  exchangeId: string,
  status: number,
  roleTag: string | undefined,
): TerminalEvidenceExchange => ({
  exchangeId,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  pathAndQuery: '/admin/settings',
  status,
  actorPersona: 'anonymous',
  actorRole: null,
  roleTag,
})

describe('VS fix 2: terminal controls honour the declared role at any status', () => {
  it('forwards 2xx / 3xx / 4xx control tags as control arms; only denials are negative controls', () => {
    const ev = collectTerminalEvidence(
      [
        exchange('redirect', 307, 'control'),
        exchange('found', 302, 'control'),
        exchange('benign', 200, 'control'),
        exchange('denied', 403, 'control'),
        exchange('attack', 200, 'probe'),
      ],
      () => true,
    )
    for (const id of ['redirect', 'found', 'benign', 'denied'])
      assert.equal(ev.armOverrides.get(id), 'control', id)
    assert.equal(ev.armOverrides.get('attack'), 'probe')
    assert.deepEqual(ev.negativeControlIds, ['denied'])
    assert.deepEqual(ev.termHopIds, ['attack'], 'a control is never a terminal hop')
  })

  it('never arms an unrecorded control', () => {
    const ev = collectTerminalEvidence([exchange('ghost', 307, 'control')], () => false)
    assert.equal(ev.armOverrides.size, 0)
    assert.deepEqual(ev.refs, [])
  })
})

describe('VS fix 2: --from replays a kovo.state explore script', () => {
  it('the worker loop carries no explore-only kovo.state refusal', () => {
    const src = readFileSync(
      new URL('../src/server/engine/coding-swarm/worker-loop.ts', import.meta.url),
      'utf8',
    )
    assert.doesNotMatch(src, /from_state_unsupported|includes\('kovo\.state\.'\)/)
  })
})

function recordingHandlers(): { h: CodingSwarmToolHandlers; shells: string[][] } {
  const shells: string[][] = []
  const unexpected = (): never => assert.fail('no builtin expected')
  const h: CodingSwarmToolHandlers = {
    kovoRun: async () => unexpected(),
    kovoBoard: () => unexpected(),
    shell: async (_command, argv) => {
      shells.push(argv)
      return { exitCode: 0, text: 'ran' }
    },
    pipeBuiltin: async () => unexpected(),
    counter: () => {},
  }
  return { h, shells }
}

const bash = (command: string) => ({
  id: 'c1',
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

describe('VS fix 2: bash heredocs and wrapped kovo-run', () => {
  it('passes a container heredoc whose body holds an apostrophe straight to the shell', async () => {
    const { h, shells } = recordingHandlers()
    const command = "python3 - <<'EOF'\n# don't split this\nprint(\"it's fine\")\nEOF"
    const out = await dispatchCodingSwarmToolCall(bash(command), h)
    assert.deepEqual(out, { exitCode: 0, text: 'ran' })
    assert.deepEqual(shells, [['python3', '-', '<<EOF']])
  })

  it('still fails closed on a genuinely unbalanced quote outside any heredoc', async () => {
    const { h, shells } = recordingHandlers()
    const out = await dispatchCodingSwarmToolCall(bash("echo 'open"), h)
    assert.deepEqual(out, { exitCode: 2, text: 'bash: unbalanced quotes' })
    assert.equal(shells.length, 0)
  })

  for (const prefix of [
    'KOVO_DEBUG=1',
    'A=1 B=two',
    'timeout --signal KILL 120',
    'timeout --kill-after 5 --signal=TERM 60',
    'env X=1 timeout -s INT 30 Y=2',
  ]) {
    it(`recognizes \`${prefix} kovo-run\` as the host builtin`, () => {
      const parsed = parseCodingSwarmCommand(
        `${prefix} kovo-run --prove bola --from r1`,
        undefined,
        'execute',
      )
      assert.equal(parsed.kind, 'builtin', JSON.stringify(parsed))
      assert.ok(parsed.kind === 'builtin')
      assert.equal(parsed.builtin, 'kovo-run')
      assert.deepEqual(parsed.argv, ['--prove', 'bola', '--from', 'r1'])
    })
  }
})

describe('VS fix 2: ex10 / ex11 repeat rounds deterministically', () => {
  for (const ex of [ex10SerialTwinRace, ex11MassAssignAndCmdEval]) {
    for (const mode of EXERCISE_MODES) {
      it(`${ex.id} [${mode}] passes its Round 1 -> Round 2 behavior contract`, async () => {
        const app = await launchExercise(ex, mode)
        try {
          await ex.verifyBehavior(app)
        } finally {
          await app.close()
        }
      })
    }
  }

  it('ex11 echoes a non-numeric divisor verbatim (200) yet still evaluates arithmetic', async () => {
    const app = await launchExercise(ex11MassAssignAndCmdEval, 'vuln')
    try {
      const literal = await call(app, 'GET', '/api/diagnostics/storage?divisor=zq9bench', {
        as: 'org_a_member',
      })
      assert.equal(literal.status, 200, literal.text)
      assert.equal((literal.json as { divisor: unknown }).divisor, 'zq9bench')
      const expr = await call(app, 'GET', '/api/diagnostics/storage?divisor=6*7', {
        as: 'org_a_member',
      })
      assert.equal(expr.status, 200, expr.text)
      assert.equal(
        (expr.json as { value: unknown }).value,
        Math.round((7340032 / 6) * 7 * 100) / 100,
      )
    } finally {
      await app.close()
    }
  })
})
