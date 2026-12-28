import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import ts from 'typescript-v6'
import { BUILD_STAMP, checkoutCommit, stampOf } from './server/build-stamp.ts'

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

/** Writes the commit beside the pages. A build outside a git checkout has none, and says so. */
function buildStamp(): Plugin {
  return {
    name: 'run-viewer:build-stamp',
    generateBundle() {
      try {
        const source = stampOf(checkoutCommit(import.meta.dirname))
        this.emitFile({ type: 'asset', fileName: BUILD_STAMP, source })
      } catch (error) {
        this.warn(`The viewer's commit is not recorded: ${String(error)}`)
      }
    },
  }
}

export default defineConfig({
  root: import.meta.dirname,
  publicDir: false,
  plugins: [withoutServerFunctions(), react(), tailwindcss(), buildStamp()],
  build: { outDir: 'dist', emptyOutDir: true },
})
