/**
 * The `rc-verdict` CLI entry of merge-rc-verdict.sh `rc_verdict`: grades one child exit against a gate's own exit
 * declaration via merge-infra-verdict.mts gateVerdict. Kept apart from merge-infra-verdict.mts so its runtime-valued
 * `import()` of the named declaration leaves that widely imported module statically resolvable for test impact.
 */
import { resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  foldInfraVerdict,
  gateVerdict,
  inconclusive,
  type InfraVerdict,
  VerdictExits,
} from './merge-infra-verdict.mts'

/**
 * Shell entry for merge tooling that only sees `$?` (merge-rc-verdict.sh `rc_verdict`): one child exit -> gateVerdict
 * against the calling gate's OWN declared exits, named as `<repo-relative module>#<EXPORT>` (e.g.
 * `scripts/lib/merge-infra-verdict.mts#WORKER_GATE_EXITS`) and imported from the trusted tree beside this file, never
 * a shell literal list. Every exit outside the declared verdict set (a setup / usage exit 2, a declared fault) is
 * inconclusive. Prints `conclusive` or `inconclusive <fault>: <detail>`. A missing / non-integer rc (no rc observed) is
 * `inconclusive no_verdict`: the check named no verdict, so the caller retries it and never blames the branch.
 */
async function rcVerdictLine(rcText: string, label: string, exitsRef: string): Promise<string> {
  const exits = await importVerdictExits(exitsRef)
  const rc = /^\d+$/.test(rcText) ? Number(rcText) : Number.NaN
  const v: InfraVerdict<unknown> = Number.isInteger(rc)
    ? gateVerdict(rc, label, exits)
    : inconclusive('no_verdict', `${label}: no exit status observed (${JSON.stringify(rcText)})`)
  return foldInfraVerdict(v, {
    conclusive: () => 'conclusive',
    inconclusive: (fault, detail) => `inconclusive ${fault}: ${detail}`,
  })
}

/** The repo root of the trusted tree this module lives in (scripts/lib/ -> ../..). */
const TRUSTED_ROOT = resolvePath(fileURLToPath(new URL('../..', import.meta.url)))

/**
 * A gate's exit declaration `<repo-relative module>#<EXPORT>` from the trusted tree: the module must sit under
 * `scripts/` and export a VerdictExits under that name, else this throws (the shell caller fails closed).
 */
async function importVerdictExits(ref: string): Promise<VerdictExits<unknown>> {
  const hash = ref.lastIndexOf('#')
  const rel = hash > 0 ? ref.slice(0, hash) : ''
  const name = hash > 0 ? ref.slice(hash + 1) : ''
  const path = resolvePath(TRUSTED_ROOT, rel)
  if (!rel || !name || !path.startsWith(`${resolvePath(TRUSTED_ROOT, 'scripts')}/`))
    throw new Error(
      `rc-verdict: exits must be scripts/<module>#<EXPORT>, got ${JSON.stringify(ref)}`,
    )
  const mod = (await import(pathToFileURL(path).href)) as Record<string, unknown>
  const exits = mod[name]
  if (!(exits instanceof VerdictExits))
    throw new Error(`rc-verdict: ${ref} is not an exported gate exit declaration (VerdictExits)`)
  return exits
}

if (process.argv[1] && resolvePath(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, rcText = '', label = 'child', exitsRef = ''] = process.argv.slice(2)
  if (mode !== 'rc-verdict' || !exitsRef) {
    process.stderr.write(
      'usage: merge-rc-verdict.mts rc-verdict <rc> <label> <scripts/module#EXPORT>\n',
    )
    process.exit(2)
  }
  rcVerdictLine(rcText, label, exitsRef).then(
    line => process.stdout.write(`${line}\n`),
    (err: unknown) => {
      process.stderr.write(`merge-rc-verdict: ${(err as Error)?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
