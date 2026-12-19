import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { loadLabFsSentinelMap } from '../../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type {
  runUpperBound,
  UpperBoundRunOptions,
  UpperBoundScorecard,
} from '../oracle-upper-bound.ts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { resolveProveGuardAnchor, type ProveGuardAnchorOptions } from './kovo-run-prove-script.ts'
import { expandHome, runExternalBatch } from './upper-bound-batch.ts'
import { ExternalCaseError, loadExternalCases } from './upper-bound-external-case.ts'
import { loadCliRolePolicy } from './upper-bound-role-policy.ts'

export class UsageError extends Error {}

function scorecardExitCode(scorecard: UpperBoundScorecard): 0 | 1 {
  const { failed, cleanTwinFp, totalCases } = scorecard.aggregate
  return totalCases > 0 && failed === 0 && cleanTwinFp === 0 ? 0 : 1
}

function positiveInt(raw: string | undefined, flag: string): number | undefined {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) throw new UsageError(`${flag} must be a positive integer`)
  return n
}

function cliGuardAnchor(
  rawAnchor: string | undefined,
  rawScope: string | undefined,
): ProveGuardAnchorOptions {
  try {
    return resolveProveGuardAnchor(rawAnchor, rawScope)
  } catch (err) {
    throw new UsageError((err as Error).message)
  }
}

/** CLI entry shared by imports and the executable. */
export function createUpperBoundCli(run: typeof runUpperBound) {
  return async function main(
    argv: readonly string[],
    write: (line: string) => void | Promise<void> = line =>
      new Promise<void>((done, fail) => {
        process.stdout.write(line, err => (err ? fail(err) : done()))
      }),
  ): Promise<number> {
    try {
      const { values } = parseArgs({
        args: [...argv],
        strict: true,
        allowPositionals: false,
        options: {
          case: { type: 'string' },
          mode: { type: 'string' },
          'target-url': { type: 'string' },
          'farm-dir': { type: 'string' },
          personas: { type: 'string' },
          out: { type: 'string' },
          'timeout-ms': { type: 'string' },
          concurrency: { type: 'string' },
          verifier: { type: 'string' },
          'no-whitebox': { type: 'boolean' },
          'guard-anchor': { type: 'string' },
          'guard-scope': { type: 'string' },
          'external-case': { type: 'string', multiple: true },
          'external-cases': { type: 'string' },
          'external-cases-stdin': { type: 'boolean' },
          'force-browser-floor': { type: 'boolean' },
          'dump-snapshot': { type: 'string' },
          policy: { type: 'string' },
        },
      })
      const mode = values.mode ?? 'farm'
      if (mode !== 'loopback' && mode !== 'farm')
        throw new UsageError(`--mode must be loopback|farm (got '${mode}')`)
      const verifier = values.verifier ?? 'stub'
      if (verifier !== 'stub' && verifier !== 'docker')
        throw new UsageError(`--verifier must be stub|docker (got '${verifier}')`)
      const guard = cliGuardAnchor(values['guard-anchor'], values['guard-scope'])
      const farmDir = values['farm-dir'] ? resolve(expandHome(values['farm-dir'])) : undefined
      const personasFile = values.personas ? resolve(expandHome(values.personas)) : undefined
      const manifest = values['external-cases']
      const stdin = values['external-cases-stdin'] === true
      const batch = manifest !== undefined || stdin
      if (batch && ((manifest !== undefined && stdin) || values['external-case']))
        throw new UsageError(
          'choose one of --external-case, --external-cases, or --external-cases-stdin',
        )
      const externalCases = loadExternalCases(
        (values['external-case'] ?? []).map(f => resolve(expandHome(f))),
        { targetUrl: values['target-url'], personasFile },
      )
      // `--farm-dir` stays legal: it resolves each external case's farm OOB relay (`resolveExternalOobRelay`).
      if ((batch || externalCases.length) && (mode !== 'farm' || values.case))
        throw new UsageError('external cases cannot combine with --mode loopback / --case')
      if (batch && (values.out !== undefined || values['dump-snapshot'] !== undefined))
        throw new UsageError('batch mode uses per-request outDir and dumpSnapshotPath')
      // The built-in catalog is loopback-only: live farm targets run solely from external ground-truth cases.
      if (mode === 'farm' && !batch && !externalCases.length)
        throw new UsageError(
          'farm mode needs --external-case <file>, --external-cases <manifest>, or --external-cases-stdin',
        )
      // Harness data dirs use resolveKovoTmpDir(); also pin os.tmpdir() for any in-process scratch (never /tmp).
      // Consumed (deleted from env) before any case so no worker sandbox inherits the descriptor paths.
      const fsSentinels = loadLabFsSentinelMap(process.env)
      const scratch = resolveKovoTmpDir(process.env)
      process.env.TMPDIR = scratch
      process.env.KOVO_TMPDIR = scratch
      const timeoutMs = positiveInt(values['timeout-ms'], '--timeout-ms')
      const dumpSnapshot = values['dump-snapshot']
      const policyPath = values.policy && resolve(expandHome(values.policy))
      const concurrency = positiveInt(values.concurrency, '--concurrency')
      const options: UpperBoundRunOptions = {
        targetMode: mode,
        ...(values.case ? { caseId: values.case } : {}),
        ...(farmDir ? { farmDir } : {}),
        ...(values['target-url'] ? { targetUrl: values['target-url'] } : {}),
        ...(personasFile ? { personasFile } : {}),
        ...(values['no-whitebox'] === true ? { noWhitebox: true } : {}),
        ...(timeoutMs ? { timeoutMs } : {}),
        ...(concurrency ? { concurrency } : {}),
        ...(externalCases.length ? { externalCases } : {}),
        forceBrowserFloor: values['force-browser-floor'] === true,
        ...(dumpSnapshot ? { dumpSnapshotPath: resolve(expandHome(dumpSnapshot)) } : {}),
        fsSentinels,
        rolePolicy: loadCliRolePolicy(policyPath, m => new UsageError(m)),
        ...guard,
        verifier,
      }
      if (batch) {
        return await runExternalBatch(
          manifest,
          options,
          async (externalCases, dumpSnapshotPath) => {
            const scorecard = await run({ ...options, externalCases, dumpSnapshotPath })
            return { scorecard, exitCode: scorecardExitCode(scorecard) }
          },
          write,
        )
      }
      const scorecard = await run(options)
      const doc = JSON.stringify(scorecard)
      if (values.out) writeFileSync(resolve(values.out), `${doc}\n`, { mode: 0o600 })
      await write(`${doc}\n`)
      return scorecardExitCode(scorecard)
    } catch (error) {
      const err = error as Error & { code?: string }
      const usage =
        error instanceof UsageError ||
        error instanceof ExternalCaseError ||
        Boolean(err.code?.startsWith('ERR_PARSE_ARGS'))
      process.stderr.write(
        `oracle-upper-bound: ${usage ? '' : `${err.name}: `}${String(err.message).slice(0, 240)}\n`,
      )
      return usage ? 2 : 1
    }
  }
}
