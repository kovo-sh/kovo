#!/usr/bin/env node
// @coord-callable: read-only delegated probe
/**
 * delegate-probe.mts — 1-command read-only delegation wrapper around `scripts/kovo-dispatch.mjs`.
 *
 *   node scripts/delegate-probe.mts --ask "<question>" [--mode research|ops] [--files a.ts,b.ts] [--out <path>]
 *     [--model opus|sol] [--effort low|medium|high] [--timeout-sec <n>] [--dry-run]
 *
 * Writes a neutral prompt (question + optional focus files + a <= 10-line structural-summary contract) under
 * `~/.cache/kovo/delegate-probes/`, runs kovo-dispatch as a single read-only job, and prints the out path, the
 * dispatch exit status, and the head of the result. `--dry-run` prints the resolved argv/paths as JSON and exits 0
 * without spawning. `KOVO_DELEGATE_PROBE_DISPATCH` overrides the dispatcher path (loopback tests only).
 *
 * Exit: the dispatcher's exit status; 2 on usage errors.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH_SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const USAGE_EXIT = 2
const MODES = ['research', 'ops'] as const
const MODELS = ['opus', 'sol'] as const
const EFFORTS = ['low', 'medium', 'high'] as const
const OUT_PREVIEW_LINES = 12
const SUMMARY_LINES = 10

type Mode = (typeof MODES)[number]
type Model = (typeof MODELS)[number]
type Effort = (typeof EFFORTS)[number]

interface ProbeOptions {
  readonly ask: string
  readonly mode: Mode
  readonly files: readonly string[]
  readonly out: string
  readonly model: Model | null
  readonly effort: Effort
  readonly timeoutSec: number
  readonly dryRun: boolean
}

class UsageError extends Error {}

const USAGE = `Usage: node scripts/delegate-probe.mts --ask "<question>" [--mode research|ops] [--files a.ts,b.ts]
  [--out <path>] [--model opus|sol] [--effort low|medium|high] [--timeout-sec <n>] [--dry-run]`

function pick<T extends string>(
  flag: string,
  value: string | undefined,
  choices: readonly T[],
  fallback: T,
): T {
  if (value === undefined) return fallback
  const hit = choices.find(c => c === value)
  if (hit === undefined)
    throw new UsageError(
      `${flag} must be one of ${choices.join('|')} (got ${JSON.stringify(value)})`,
    )
  return hit
}

function slugOf(ask: string): string {
  const slug = ask
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return slug.slice(0, 40).replace(/-+$/, '') || 'probe'
}

function probeDir(): string {
  return join(homedir(), '.cache', 'kovo', 'delegate-probes')
}

function parseProbeArgs(
  argv: readonly string[],
  stamp: string,
): ProbeOptions & { readonly slug: string } {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    strict: true,
    options: {
      ask: { type: 'string' },
      mode: { type: 'string' },
      files: { type: 'string' },
      out: { type: 'string' },
      model: { type: 'string' },
      effort: { type: 'string' },
      'timeout-sec': { type: 'string' },
      'dry-run': { type: 'boolean', default: false },
    },
  })
  if (positionals.length)
    throw new UsageError(`unexpected argument ${JSON.stringify(positionals[0])}`)
  const ask = values.ask?.trim() ?? ''
  if (!ask) throw new UsageError('--ask "<question>" is required')
  const timeoutRaw = values['timeout-sec'] ?? '900'
  if (!/^[1-9][0-9]*$/.test(timeoutRaw))
    throw new UsageError(
      `--timeout-sec must be a positive integer (got ${JSON.stringify(timeoutRaw)})`,
    )
  const files = (values.files ?? '')
    .split(',')
    .map(f => f.trim())
    .filter(Boolean)
  const badFile = files.find(f => isAbsolute(f) || f.split(/[\\/]/).includes('..'))
  if (badFile !== undefined)
    throw new UsageError(`--files entries must be repo-relative (got ${JSON.stringify(badFile)})`)
  const slug = slugOf(ask)
  const out =
    values.out === undefined ? join(probeDir(), `${stamp}-${slug}.md`) : resolve(values.out)
  return {
    ask,
    slug,
    mode: pick('--mode', values.mode, MODES, 'research'),
    files,
    out,
    model: values.model === undefined ? null : pick('--model', values.model, MODELS, 'opus'),
    effort: pick('--effort', values.effort, EFFORTS, 'medium'),
    timeoutSec: Number(timeoutRaw),
    dryRun: values['dry-run'] === true,
  }
}

function buildProbePrompt(o: Pick<ProbeOptions, 'ask' | 'files' | 'mode'>): string {
  const focus = o.files.length
    ? ['', 'Focus files (repo-relative):', ...o.files.map(f => `- ${f}`)]
    : []
  return [
    `# Delegated ${o.mode} probe`,
    '',
    'Question:',
    o.ask,
    ...focus,
    '',
    '## Output contract',
    '- Read-only: make zero repo edits, zero commits, and zero branch changes.',
    `- Return a structural summary of <= ${SUMMARY_LINES} lines; each line names \`file:line\`, the failure class,`,
    '  and the concrete fix lease (files a follow-up worker must own).',
    '- Zero raw dumps: no pasted file bodies, logs, or command output; cite locations instead.',
    '- If the evidence is ambiguous, say so on one line instead of guessing.',
    '',
  ].join('\n')
}

function buildDispatchArgv(o: ProbeOptions, stream: string, promptFile: string): string[] {
  const argv = ['--stream', stream, '--prompt-file', promptFile, '--mode', o.mode, '--out', o.out]
  argv.push('--timeout-sec', String(o.timeoutSec))
  // kovo-dispatch rejects --effort on codex (sol) jobs; Claude jobs forward it to dispatch-worker.
  if (o.model !== 'sol') argv.push('--effort', o.effort)
  if (o.model !== null) argv.push('--model', o.model)
  return argv
}

function main(argv: readonly string[]): number {
  const stamp = new Date()
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, 'Z')
  let o: ProbeOptions & { readonly slug: string }
  try {
    o = parseProbeArgs(argv, stamp)
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    process.stderr.write(`delegate-probe: ${msg}\n${USAGE}\n`)
    return USAGE_EXIT
  }
  const dir = probeDir()
  mkdirSync(dir, { recursive: true })
  const promptFile = join(dir, `${stamp}-${o.slug}.prompt.md`)
  writeGeneratedBrief(promptFile, buildProbePrompt(o))
  const stream = `probe-${o.slug.slice(0, 32).replace(/-+$/, '')}-${stamp.toLowerCase()}`
  const dispatchArgv = buildDispatchArgv(o, stream, promptFile)
  const dispatchScript = process.env.KOVO_DELEGATE_PROBE_DISPATCH ?? DISPATCH_SCRIPT
  const nodeArgv = [dispatchScript, ...dispatchArgv]
  if (o.dryRun) {
    process.stdout.write(
      `${JSON.stringify({ argv: [process.execPath, ...nodeArgv], dispatchArgv, promptFile, out: o.out }, null, 2)}\n`,
    )
    return 0
  }
  mkdirSync(dirname(o.out), { recursive: true })
  const res = spawnSync(process.execPath, nodeArgv, {
    cwd: REPO_ROOT,
    stdio: ['ignore', 'inherit', 'inherit'],
  })
  if (res.error) process.stderr.write(`delegate-probe: spawn failed: ${res.error.message}\n`)
  const status = res.status ?? (res.signal ? `signal:${res.signal}` : 'spawn-error')
  const lines = [`delegate-probe: out=${o.out}`, `delegate-probe: status=${status}`]
  if (existsSync(o.out)) {
    lines.push(`delegate-probe: head (${OUT_PREVIEW_LINES} lines):`)
    lines.push(...readFileSync(o.out, 'utf8').split('\n').slice(0, OUT_PREVIEW_LINES))
  } else {
    lines.push('delegate-probe: out not written')
  }
  process.stdout.write(`${lines.join('\n')}\n`)
  return typeof res.status === 'number' ? res.status : 1
}

process.exitCode = main(process.argv.slice(2))
