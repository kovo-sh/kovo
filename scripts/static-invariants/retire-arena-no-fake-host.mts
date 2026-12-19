/**
 * Retired arena fake host (RETIRE-ARENA-FAKE-HOST), migrated from `tests/retire-arena-no-fake-host.test.ts`: the
 * in-process shadow host (`createKovoScanRuntime` and its `src/server/app/kovo-scan-runtime-*.ts` siblings) is gone and
 * every arena cell, script and test drives the production `Execution` spine.
 *
 *   - `src/server/app/` holds zero `kovo-scan-runtime*` entries;
 *   - no module under `src/`, `scripts/`, `tests/` or `worker/` imports an `app/kovo-scan-runtime*` path (resolved or
 *     dangling), over more than 1000 scanned modules. The runtime PORT `core/ports/kovo-scan-runtime.ts` stays.
 *
 * Import edges are resolved only for modules whose text or path names `kovo-scan-runtime`: an edge whose resolved
 * path or specifier contains `app/kovo-scan-runtime` needs that text in the specifier or in the importer's own path.
 */
import type { FixtureFiles, RepoInvariant } from '../check-repo-invariants.mts'

const FAKE_HOST_EDGE = 'app/kovo-scan-runtime'
const NAME = 'kovo-scan-runtime'
const SOURCE_EXT = /\.(?:[cm]?ts|tsx|[cm]?js)$/
const SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', 'dist', 'coverage', '.kovo'])
/** Sanity floor: the scan must see the whole tree, not a truncated walk. */
const MIN_SCANNED_MODULES = 1000

/** The four source roots padded past the scan floor with inert modules (fixture helper). */
function paddedTree(extra: FixtureFiles): FixtureFiles {
  const pad = Object.fromEntries(
    Array.from({ length: MIN_SCANNED_MODULES + 1 }, (_, i) => [`tests/pad/m${i}.ts`, '']),
  )
  return {
    ...pad,
    'src/server/app/run.ts': 'export {}\n',
    'scripts/a.ts': '',
    'worker/b.ts': '',
    ...extra,
  }
}

export const invariant: RepoInvariant = {
  id: 'retire-arena-no-fake-host',
  description: 'the retired arena fake host (app/kovo-scan-runtime*) stays deleted and unimported',
  check(ctx) {
    const out = ctx
      .list('src/server/app')
      .filter(n => n.startsWith(NAME))
      .map(n => `src/server/app/${n} must stay deleted`)
    let scanned = 0
    for (const root of ['src', 'scripts', 'tests', 'worker']) {
      for (const rel of ctx.files(root)) {
        if (!SOURCE_EXT.test(rel) || rel.endsWith('.d.ts')) continue
        if (rel.split('/').some(seg => SKIP_DIRS.has(seg))) continue
        scanned += 1
        if (!rel.includes(NAME) && !ctx.read(rel).includes(NAME)) continue
        for (const edge of ctx.imports(rel)) {
          const target = edge.resolved ?? edge.specifier
          if (target.includes(FAKE_HOST_EDGE)) out.push(`${rel} -> ${edge.specifier}`)
        }
      }
    }
    if (scanned <= MIN_SCANNED_MODULES)
      out.push(`scanned only ${scanned} modules (expected > ${MIN_SCANNED_MODULES})`)
    return out
  },
  fixtures: {
    clean: paddedTree({
      'src/server/core/ports/kovo-scan-runtime.ts': 'export interface KovoScanRuntime {}\n',
      'scripts/arena.ts':
        "import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'\n",
    }),
    violating: paddedTree({
      'src/server/app/kovo-scan-runtime-cells.ts': 'export const cells = 1\n',
      'tests/arena.test.ts':
        "import { cells } from '../src/server/app/kovo-scan-runtime-cells.ts'\n",
    }),
  },
}
