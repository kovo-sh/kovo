/**
 * Single-writer model settings: the repositories of `model_profiles` and `model_providers` hold their rows between reads
 * (`src/server/storage/repos/write-invalidated-rows.ts`) and drop them on their own writes. Any other `src/` write on the
 * same connection would leave the next run with the former key, health or priority. The migrations write before a
 * repository exists.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const REPOS = 'src/server/storage/repos'
const OWNERS: ReadonlySet<string> = new Set([
  `${REPOS}/model-profiles.ts`,
  `${REPOS}/model-providers.ts`,
])
const MIGRATIONS_PREFIX = 'src/server/storage/store-facade-migrations'
const TABLES: readonly string[] = ['modelProfiles', 'modelProviders']
const WRITES: readonly string[] = ['insert', 'update', 'delete']
const RAW_WRITE = /\b(?:update|into|delete\s+from)\s+model_(?:profiles|providers)\b/i

/** `x.update(modelProfiles)` or `x.update(tables.modelProfiles)`. */
function isTableWrite(node: ts.Node): boolean {
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return false
  if (!WRITES.includes(node.expression.name.text)) return false
  const [table] = node.arguments
  if (table === undefined) return false
  const name = ts.isPropertyAccessExpression(table) ? table.name : table
  return ts.isIdentifier(name) && TABLES.includes(name.text)
}

const isRawWrite = (node: ts.Node): boolean =>
  (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) && RAW_WRITE.test(node.getText())

const OWNER_FILES = {
  [`${REPOS}/model-profiles.ts`]:
    'export const rename = (db, name) => db.update(modelProfiles).set({ name }).run()\n',
  [`${REPOS}/model-providers.ts`]:
    'export const drop = db => db.delete(modelProviders).run()\n',
  [`${MIGRATIONS_PREFIX}-providers.ts`]:
    "export const up = c => c.exec('INSERT INTO model_providers (id) VALUES (1)')\n",
}

export const invariant: RepoInvariant = {
  id: 'model-rows-single-writer',
  description: 'only the model profile and provider repositories write their tables',
  check(ctx) {
    const out: string[] = []
    for (const owner of OWNERS)
      if (!ctx.exists(owner)) out.push(`${owner}: gone; update this rule with the move`)
    for (const file of ctx.files('src')) {
      if (!/\.tsx?$/.test(file) || OWNERS.has(file) || file.startsWith(MIGRATIONS_PREFIX)) continue
      if (!/model_?pro(?:files|viders)/i.test(ctx.read(file))) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (isTableWrite(node) || isRawWrite(node)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${file}:${line}: writes a model settings table; use store.modelProfileRows or store.modelProviderRows`,
          )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: OWNER_FILES,
    violating: {
      ...OWNER_FILES,
      'src/server/app/rpc/models.ts':
        'export const rank = (db, priority) => db.update(tables.modelProfiles).set({ priority }).run()\n' +
        "export const off = c => c.exec('UPDATE model_profiles SET enabled = 0')\n",
    },
  },
}
