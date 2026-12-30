/** The oxfmt pass (oxfmt-drift-fix.mts `fixOxfmtHere`) on a pool node's checkout. Run through pool-op.mts by `fixOxfmt`. */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fixOxfmtHere, type OxfmtFixAnswer, type OxfmtFixQuestion } from './oxfmt-drift-fix.mts'
import { poolOpMain } from './pool-op-main.mts'

const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 64 << 20 })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

poolOpMain(import.meta.url, (root: string, { base, scope }: OxfmtFixQuestion): OxfmtFixAnswer => {
  const result = fixOxfmtHere(root, base, scope, { spawnSync, env: process.env, git })
  const written = result.kind === 'fixed' ? [...result.drift.drifted, ...result.markdown] : []
  const files = Object.fromEntries(written.map(f => [f, readFileSync(join(root, f), 'utf8')]))
  return { result, files }
})
