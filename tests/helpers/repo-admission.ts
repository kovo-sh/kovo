/** The two operator manifests that `kovo scan --repo` reads before anything starts: no repo of a test is on either list. */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const MANIFESTS = {
  'frozen-blind-targets.json': { targets: ['example/sealed-app'] },
  'oss-corpus-manifest.json': { schema: 'kovo.oss-corpus-manifest/v1', repos: {} },
}

/** @param env the environment of the CLI process, with the `HOME` and the `KOVO_STATE_DIR` of the test */
export function admitTestRepos(env: NodeJS.ProcessEnv): void {
  for (const dir of [join(env['HOME']!, '.config', 'kovo'), env['KOVO_STATE_DIR']!]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    for (const [name, doc] of Object.entries(MANIFESTS))
      writeFileSync(join(dir, name), JSON.stringify(doc), { mode: 0o600 })
  }
}
