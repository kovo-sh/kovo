/**
 * The train git env overlay: a dependency-free leaf, so the typed git runner (merge-infra-git.mts) stays importable
 * from post-job modules without an import cycle through merge-batch-landing.mts.
 */

/**
 * The train git env: every merge-train git write runs with `rerere.enabled=false`, so a resolution git rerere
 * recorded for an unrelated merge (operator config `rerere.enabled` + `rerere.autoupdate`) is never replayed or
 * auto-staged — a train merge either merges cleanly or leaves its conflicts unmerged for the fail-closed resolver.
 * Returns the `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` vars to overlay on `base`, appended
 * after any entries `base` already carries ({} when its last `rerere.enabled` entry is already `false`). A
 * malformed `GIT_CONFIG_COUNT` throws: git itself would reject every command run with it.
 */
export function trainGitEnv(base: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const raw = base.GIT_CONFIG_COUNT ?? ''
  if (raw !== '' && !/^\d+$/.test(raw))
    throw new Error(`malformed GIT_CONFIG_COUNT ${JSON.stringify(raw)}`)
  const count = raw === '' ? 0 : Number(raw)
  let rerere: string | undefined
  for (let i = 0; i < count; i++) {
    if (base[`GIT_CONFIG_KEY_${i}`]?.toLowerCase() === 'rerere.enabled')
      rerere = base[`GIT_CONFIG_VALUE_${i}`]
  }
  if (rerere === 'false') return {}
  return {
    GIT_CONFIG_COUNT: String(count + 1),
    [`GIT_CONFIG_KEY_${count}`]: 'rerere.enabled',
    [`GIT_CONFIG_VALUE_${count}`]: 'false',
  }
}
