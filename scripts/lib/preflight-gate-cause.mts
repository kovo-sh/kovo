/**
 * Names the cause of a failed worker-side preflight gate on the dispatch log (`PREFLIGHT_GATE_CAUSE`), right after
 * the `PREFLIGHT_REVIEW ... gate=FAIL` line, so a bounce never reads "gate=FAIL findings=0" with no reason.
 *
 * The cause is parsed with the shared gate-output parsers: the first failed phase (`worker-gate: FAILED_PHASES=`,
 * merge-gate-phases.mts; a real FAIL beats fail-fast ABORTED / KILLED collateral), the first failing test file in
 * output order (`FAIL tests/...` and the scoped-runner verdicts, merge-batch-main-red.mts) and the first
 * `FAILED: <check>` static-check line. worker-gate.sh deletes its own GATE_LOG_DIR on exit, so the full gate output
 * is persisted to `<kovo tmp>/preflight-gate/<stream>.log` (one file per stream, overwritten every round) and the
 * line names that path. Nothing parseable -> the last GATE_CAUSE_TAIL_LINES lines of output instead: never nothing.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'

type Env = Record<string, string | undefined>

export const GATE_CAUSE_TAIL_LINES = 20
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const FAILED_CHECK_RE = /^FAILED: (.+?)\s*$/m
const PREFIX = '[kovo-dispatch]'

export interface GateFailureCause {
  readonly phase: string | null
  readonly testFile: string | null
  readonly check: string | null
}

/** Gate output -> the first failed phase, first failing test file and first `FAILED:` static check (each or null). */
export function gateFailureCause(output: string): GateFailureCause {
  const text = output.replace(ANSI_RE, '')
  const phases = parseFailedPhases(text)
  const phase = (phases.find(p => p.status === 'FAIL') ?? phases[0])?.label ?? null
  const testFile =
    failingTestFilesFromGateLog(text)
      .map(f => ({ f, at: text.indexOf(f) }))
      .sort((a, b) => a.at - b.at)[0]?.f ?? null
  const check = FAILED_CHECK_RE.exec(text)?.[1] ?? null
  return { phase, testFile, check }
}

/** Full gate output -> `<kovo tmp>/preflight-gate/<stream>.log` (0600); the path, or why it could not be written. */
function persistGateLog(stream: string, output: string, env: Env): string {
  try {
    const dir = join(resolveKovoTmpDir(env), 'preflight-gate')
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const file = join(dir, `${stream.replace(/[^\w.-]/g, '_')}.log`)
    writeFileSync(file, output, { mode: 0o600 })
    return file
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    return `unwritten(${e.code ?? e.message})`
  }
}

/** The dispatch-log lines naming why the preflight gate failed: one cause line, or the output tail when unparsed. */
export function preflightGateCauseLines({
  stream,
  output,
  env,
}: {
  readonly stream: string
  readonly output: string
  readonly env: Env
}): string[] {
  const log = persistGateLog(stream, output, env)
  const { phase, testFile, check } = gateFailureCause(output)
  const fields = [
    phase && `phase=${JSON.stringify(phase)}`,
    testFile && `test=${testFile}`,
    check && `check=${JSON.stringify(check)}`,
  ].filter(Boolean)
  if (fields.length)
    return [`${PREFIX} PREFLIGHT_GATE_CAUSE job=${stream} ${fields.join(' ')} log=${log}`]
  const tail = output.replace(ANSI_RE, '').trimEnd().split('\n').slice(-GATE_CAUSE_TAIL_LINES)
  const body = tail.join('').trim() ? tail : ['(no gate output captured)']
  return [
    `${PREFIX} PREFLIGHT_GATE_CAUSE job=${stream} unparsed log=${log} last ${GATE_CAUSE_TAIL_LINES} lines:`,
    ...body.map(l => `${PREFIX}   | ${l}`),
  ]
}
