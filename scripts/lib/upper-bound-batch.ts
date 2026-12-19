/**
 * Warm external cases. A JSON manifest is an array of request objects or case paths relative to the manifest.
 * Stdin accepts one request object per line with paths relative to the working directory. Foundry owns reseeding
 * and can send { caseFile, personasFile, outDir, dumpSnapshotPath, reseedDone: true } once its target is ready.
 * Each response is { caseFile, exitCode, scorecard } or { caseFile, exitCode, error }, in request order.
 */
import { mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { writeFileAtomic } from '../../src/server/core/scratch/shared-plane-files.ts'
import type { UpperBoundScorecard } from '../oracle-upper-bound.ts'
import { scrubDiagnosticText } from './upper-bound-diagnostics.ts'
import {
  ExternalCaseError,
  loadExternalCases,
  type ExternalCaseOverrides,
  type ExternalUpperBoundCase,
} from './upper-bound-external-case.ts'

export const expandHome = (path: string): string =>
  path === '~' || path.startsWith('~/') ? join(homedir(), path.slice(1)) : path

type BatchSource =
  | { readonly kind: 'stdin'; readonly base: string }
  | { readonly kind: 'manifest'; readonly base: string; readonly entries: readonly unknown[] }

type BatchInput =
  | { readonly kind: 'request'; readonly value: unknown }
  | { readonly kind: 'malformed_json' }

function batchSource(manifest: string | undefined): BatchSource {
  if (manifest === undefined) return { kind: 'stdin', base: process.cwd() }
  const file = resolve(expandHome(manifest))
  let entries: unknown
  try {
    entries = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    const reason = err instanceof SyntaxError ? 'invalid JSON' : (err as Error).message
    throw new ExternalCaseError(`external manifest ${file}: ${reason}`)
  }
  if (!Array.isArray(entries) || entries.length === 0)
    throw new ExternalCaseError('--external-cases expects a non-empty JSON array')
  return { kind: 'manifest', base: dirname(file), entries }
}

async function* batchInputs(source: BatchSource): AsyncGenerator<BatchInput> {
  if (source.kind === 'manifest') {
    for (const entry of source.entries)
      yield { kind: 'request', value: typeof entry === 'string' ? { caseFile: entry } : entry }
    return
  }
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })
  try {
    for await (const line of lines) {
      if (!line.trim()) continue
      let value: unknown
      try {
        value = JSON.parse(line)
      } catch {
        yield { kind: 'malformed_json' }
        continue
      }
      yield { kind: 'request', value }
    }
  } finally {
    lines.close()
  }
}

function requestObject(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw new ExternalCaseError('batch request must be an object')
  return raw as Record<string, unknown>
}

function requestPath(
  request: Record<string, unknown>,
  base: string,
  key: string,
): string | undefined {
  const value = request[key]
  if (value === undefined) return undefined
  if (typeof value !== 'string' || !value.trim())
    throw new ExternalCaseError(`batch request ${key} must be a non-empty path`)
  return resolve(base, expandHome(value))
}

type BatchResult = { readonly exitCode: 0 | 1; readonly scorecard: UpperBoundScorecard }

export async function runExternalBatch(
  manifest: string | undefined,
  overrides: ExternalCaseOverrides,
  run: (
    cases: readonly ExternalUpperBoundCase[],
    dumpSnapshotPath: string | undefined,
  ) => Promise<BatchResult>,
  write: (line: string) => void | Promise<void>,
): Promise<number> {
  const source = batchSource(manifest)
  let batchApp: string | undefined
  let batchExitCode: number | undefined
  for await (const input of batchInputs(source)) {
    let caseFile: string | null = null
    let response: BatchResult | { readonly exitCode: 1 | 2; readonly error: string }
    try {
      if (input.kind === 'malformed_json') throw new ExternalCaseError('invalid JSON batch request')
      const request = requestObject(input.value)
      const file = requestPath(request, source.base, 'caseFile')
      if (!file) throw new ExternalCaseError('batch request requires caseFile')
      caseFile = file
      if (request.reseedDone !== undefined && request.reseedDone !== true)
        throw new ExternalCaseError('reseedDone must be true when supplied')
      const personasFile =
        requestPath(request, source.base, 'personasFile') ?? overrides.personasFile
      const outDir = requestPath(request, source.base, 'outDir')
      const out = outDir ? join(outDir, 'scorecard.json') : undefined
      const snapshot = requestPath(request, source.base, 'dumpSnapshotPath')
      if (out !== undefined && out === snapshot)
        throw new ExternalCaseError('dumpSnapshotPath must differ from the scorecard path')
      const cases = loadExternalCases([file], { targetUrl: overrides.targetUrl, personasFile })
      const app = batchApp ?? cases[0]?.spec.app
      if (cases.some(entry => entry.spec.app !== app))
        throw new ExternalCaseError('every case in a batch must target the same app')
      if (snapshot && cases.length !== 1)
        throw new ExternalCaseError('dumpSnapshotPath requires a single case variant')
      batchApp = app
      response = await run(cases, snapshot)
      if (outDir && out) {
        mkdirSync(outDir, { recursive: true, mode: 0o700 })
        writeFileAtomic(out, `${JSON.stringify(response.scorecard)}\n`, 0o600)
      }
    } catch (err) {
      response = {
        exitCode: err instanceof ExternalCaseError ? 2 : 1,
        error: scrubDiagnosticText(err instanceof Error ? err.message : String(err), []),
      }
    }
    await write(`${JSON.stringify({ caseFile, ...response })}\n`)
    batchExitCode = Math.max(batchExitCode ?? 0, response.exitCode)
  }
  if (batchExitCode === undefined)
    throw new ExternalCaseError('external batch contains no requests')
  return batchExitCode
}
