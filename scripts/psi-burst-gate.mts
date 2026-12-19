/**
 * psi-burst-gate CLI: run one heavy burst (`tsc`, `node --test`, ...) behind the host-local Linux PSI +
 * run-queue gate (`scripts/lib/psi-burst-gate.mts`). The child inherits stdio and its exit code is
 * propagated exactly (`128 + signo` when signalled).
 *
 *   node scripts/psi-burst-gate.mts [--label tsc] [--priority burst|gate] [--max-wait-ms 180000] [--poll-ms 2000] \
 *     -- <cmd> [args...]
 *   node scripts/psi-burst-gate.mts --status [--json]
 *
 * `--priority gate` (merge gates) is admitted at once and never parked behind worker pressure;
 * `KOVO_PSI_BURST_GATE=0` runs the command ungated (hermetic tests). Gate state lives under `${KOVO_CACHE_DIR:-~/.cache/kovo}/burst-gate/`. Exit 2 = usage error.
 */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  BURST_GATE_MAX_WAIT_MS,
  BURST_GATE_POLL_MS,
  BURST_PRIORITIES,
  readBurstGateStatus,
  resolveBurstPriority,
  type BurstPriority,
  runWithPsiBurstGate,
} from './lib/psi-burst-gate.mts'

const USAGE =
  'usage: node scripts/psi-burst-gate.mts [--label <name>] [--priority burst|gate] [--max-wait-ms <ms>] [--poll-ms <ms>] -- <cmd> [args...]\n' +
  '       node scripts/psi-burst-gate.mts --status [--json]'

class UsageError extends Error {}

type ParsedArgs =
  | { mode: 'status'; json: boolean }
  | {
      mode: 'run'
      label: string | null
      priority: BurstPriority
      maxWaitMs: number
      pollMs: number
      command: string
      args: string[]
    }

function parseMs(flag: string, value: string | undefined): number {
  if (value === undefined || !/^\d+$/.test(value))
    throw new UsageError(`${flag} needs a non-negative integer (ms)`)
  return Number(value)
}

export function parsePsiBurstGateArgs(argv: readonly string[]): ParsedArgs {
  let status = false
  let json = false
  let label: string | null = null
  let priority: BurstPriority = 'burst'
  let maxWaitMs = BURST_GATE_MAX_WAIT_MS
  let pollMs = BURST_GATE_POLL_MS
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--') {
      const [command, ...args] = argv.slice(i + 1)
      if (status) throw new UsageError('--status does not take a command')
      if (command === undefined) throw new UsageError('missing command after --')
      return { mode: 'run', label, priority, maxWaitMs, pollMs, command, args }
    }
    if (arg === '--status') status = true
    else if (arg === '--json') json = true
    else if (arg === '--label') {
      const v = argv[++i]
      if (!v) throw new UsageError('--label needs a value')
      label = v
    } else if (arg === '--priority') {
      const v = argv[++i]
      const known = BURST_PRIORITIES.find(p => p !== 'off' && p === v)
      if (!known) throw new UsageError('--priority needs burst|gate')
      priority = known
    } else if (arg === '--max-wait-ms') maxWaitMs = parseMs(arg, argv[++i])
    else if (arg === '--poll-ms') pollMs = parseMs(arg, argv[++i])
    else throw new UsageError(`unknown argument: ${arg}`)
  }
  if (status) return { mode: 'status', json }
  throw new UsageError('missing -- <cmd> [args...]')
}

export async function main(argv: readonly string[]): Promise<number> {
  let parsed: ParsedArgs
  try {
    parsed = parsePsiBurstGateArgs(argv)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`psi-burst-gate: ${err.message}\n${USAGE}\n`)
    return 2
  }
  if (parsed.mode === 'status') {
    const status = readBurstGateStatus()
    if (parsed.json) {
      process.stdout.write(JSON.stringify(status, null, 2) + '\n')
    } else {
      const s = status.signals
      process.stdout.write(
        `gate_dir=${status.gateDir} nproc=${status.nproc}\n` +
          `procs_running=${s.procsRunning} procs_blocked=${s.procsBlocked} ` +
          `cpu_psi_avg10=${s.cpuPsiAvg10} io_psi_avg10=${s.ioPsiAvg10}\n` +
          (s.unavailable.length ? `unavailable: ${s.unavailable.join('; ')}\n` : '') +
          `active_bursts=${status.activeBursts.length} waiters=${status.waiters.length} ` +
          `next=${status.nextAdmission.admit ? 'admit' : 'wait'}:${status.nextAdmission.reason}\n`,
      )
    }
    return 0
  }
  const result = await runWithPsiBurstGate({
    command: parsed.command,
    args: parsed.args,
    label: parsed.label ?? parsed.command,
    priority: resolveBurstPriority(parsed.priority),
    maxWaitMs: parsed.maxWaitMs,
    pollMs: parsed.pollMs,
  })
  return result.exitCode
}

// realpath: Node resolves a symlinked entry before setting import.meta.url.
const entry = process.argv[1]
if (entry !== undefined && realpathSync(resolve(entry)) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2))
}
