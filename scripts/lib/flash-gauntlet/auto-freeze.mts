/**
 * Contamination-checked auto-freeze (`scripts/flash-gauntlet-bisect.mts --auto-freeze-from <summary.json> --out-dir <dir>`):
 * wraps the case freezer and stages the frozen case OUTSIDE every Kovo checkout, for a human to promote on a branch.
 *
 * Fail closed, nothing written, when `--out-dir` is inside a checkout (so `main` is never changed silently), when the
 * freezer rejects the summary (schema, hygiene, OSS-leak, smoke), or when `scripts/check-fixture-contamination.ts`, run
 * on a scratch root holding only the frozen case, does not pass having scanned exactly that one file.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { z } from 'zod'
import { resolveKovoTmpDir } from '../kovo-tmpdir.mjs'
import { freezeCase } from './case-freezer.mts'

export interface AutoFreezeRequest {
  readonly repoRoot: string
  readonly summaryPath: string
  readonly outDir: string
  readonly caseId: string | null
  readonly privateTargets: string | null
}

export type AutoFreezeOutcome =
  | { readonly kind: 'staged'; readonly caseId: string; readonly file: string }
  | {
      readonly kind: 'rejected'
      readonly stage: 'out_dir' | 'freeze' | 'contamination'
      readonly reasons: readonly string[]
    }

/** The Kovo checkout (main, a worktree or another clone) holding `dir`, symlinks resolved; `null` when none does. */
function checkoutHolding(dir: string): string | null {
  let at = resolve(dir)
  while (!existsSync(at)) at = dirname(at)
  for (at = realpathSync(at); ; at = dirname(at)) {
    if (existsSync(join(at, 'scripts', 'flash-gauntlet.mts'))) return at
    if (at === dirname(at)) return null
  }
}

const SCAN = z.object({ ok: z.literal(true), filesScanned: z.literal(1) })

function isCleanScan(stdout: string): boolean {
  try {
    return SCAN.safeParse(JSON.parse(stdout)).success
  } catch (err) {
    if (err instanceof SyntaxError) return false
    throw err
  }
}

/** The real contamination check over a scratch root holding only `source`; `[]` when clean. */
function contaminationReasons(repoRoot: string, caseId: string, source: string): string[] {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'flash-auto-freeze-'))
  try {
    const scanned = join(root, 'src', 'server')
    mkdirSync(scanned, { recursive: true })
    writeFileSync(join(scanned, `${caseId}.mts`), source)
    const script = join(repoRoot, 'scripts', 'check-fixture-contamination.ts')
    const r = spawnSync(process.execPath, [script, '--root', root, '--json'], { encoding: 'utf8' })
    if (r.error) return [`check-fixture-contamination did not run: ${r.error.message}`]
    if (r.status === 0 && isCleanScan(r.stdout)) return []
    const output = `${r.stdout}${r.stderr}`.split('\n').filter(l => l.trim() !== '')
    return [`check-fixture-contamination exited ${r.status ?? r.signal}`, ...output]
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

export async function autoFreeze(req: AutoFreezeRequest): Promise<AutoFreezeOutcome> {
  const checkout = checkoutHolding(req.outDir)
  if (checkout !== null)
    return {
      kind: 'rejected',
      stage: 'out_dir',
      reasons: [`${req.outDir} is inside the checkout ${checkout}; stage outside it`],
    }
  const frozen = await freezeCase({
    inputPath: req.summaryPath,
    caseId: req.caseId,
    casesDir: req.outDir,
    dryRun: true,
    privateTargets: req.privateTargets,
  })
  if (frozen.kind === 'rejected')
    return {
      kind: 'rejected',
      stage: 'freeze',
      reasons: frozen.reasons.map(r => `${frozen.stage}: ${r}`),
    }
  const reasons = contaminationReasons(req.repoRoot, frozen.caseId, frozen.source)
  if (reasons.length > 0) return { kind: 'rejected', stage: 'contamination', reasons }
  mkdirSync(req.outDir, { recursive: true })
  writeFileSync(frozen.file, frozen.source, { flag: 'wx' })
  return { kind: 'staged', caseId: frozen.caseId, file: frozen.file }
}
