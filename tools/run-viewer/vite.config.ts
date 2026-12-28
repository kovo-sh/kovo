import { writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import ts from 'typescript-v6'

/**
 * The timeline pages share a few parts with Kovo's run page, whose modules also import Kovo's server functions. The viewer
 * has no such server, so those modules keep their names and lose their bodies: no server code can reach these pages.
 */
function withoutServerFunctions(): Plugin {
  return {
    name: 'run-viewer:without-server-functions',
    enforce: 'pre',
    transform: {
      filter: { id: /\/src\/actions[^?]*\.ts$/, code: 'createServerFn' },
      handler(code, id) {
        const file = ts.createSourceFile(id, code, ts.ScriptTarget.Latest)
        const kept = file.statements.flatMap(statement => {
          if (ts.isExportDeclaration(statement))
            return statement.isTypeOnly ? [] : [code.slice(statement.pos, statement.end)]
          const isExported =
            ts.canHaveModifiers(statement) &&
            ts.getModifiers(statement)?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword)
          if (!isExported) return []
          const names = ts.isVariableStatement(statement)
            ? statement.declarationList.declarations.map(({ name }) => name.getText(file))
            : ts.isFunctionDeclaration(statement) && statement.name
              ? [statement.name.text]
              : []
          return names.map(name => `export const ${name} = unavailable`)
        })
        const stub = "const unavailable = () => { throw new Error('Not part of the run viewer.') }"
        return { code: [stub, ...kept].join('\n'), map: null }
      },
    },
  }
}

/**
 * For a release only: names its commit in the page, and lists the modules the pages were built from in `ui-modules.json`
 * beside `dist/`, so that the updater knows which changes concern them.
 */
function releaseStamp(commit: string): Plugin {
  const repo = join(import.meta.dirname, '../..')
  return {
    name: 'run-viewer:release-stamp',
    transformIndexHtml: () => [
      { tag: 'meta', attrs: { name: 'kovo-viewer-commit', content: commit }, injectTo: 'head' },
    ],
    generateBundle() {
      const modules = [...this.getModuleIds()]
        .filter(id => id.startsWith(`${repo}/`) && !id.includes('/node_modules/'))
        .map(id => relative(repo, id.replace(/\?.*$/, '')))
      writeFileSync(join(import.meta.dirname, 'ui-modules.json'), JSON.stringify(modules))
    },
  }
}
const commit = process.env.KOVO_RUN_VIEWER_COMMIT

export default defineConfig({
  root: import.meta.dirname,
  publicDir: false,
  plugins: [withoutServerFunctions(), react(), tailwindcss(), commit ? releaseStamp(commit) : null],
  build: { outDir: 'dist', emptyOutDir: true },
})
