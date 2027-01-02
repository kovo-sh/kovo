/** Programs that must run where no package is installed: what they import, and a copy of them with nothing else. */
import assert from 'node:assert/strict'
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { isBuiltin, stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import ts from 'typescript-v6'

const REPO = resolve(import.meta.dirname, '../..')

/** Every file `entry` loads, and every import on the way that is neither a file nor part of Node. */
export function closureOf(entry: string): { files: string[]; packages: string[] } {
  const files = new Set([join(REPO, entry)])
  const packages: string[] = []
  // The set grows while it is walked.
  for (const file of files) {
    const source = readFileSync(file, 'utf8')
    // As Node runs it: an import of types only is gone.
    const code = /\.[cm]?ts$/.test(file) ? stripTypeScriptTypes(source) : source
    for (const { fileName } of ts.preProcessFile(code, true, true).importedFiles)
      if (fileName.startsWith('.')) files.add(resolve(dirname(file), fileName))
      else if (!fileName.startsWith('node:') || !isBuiltin(fileName))
        packages.push(`${relative(REPO, file)}: ${fileName}`)
  }
  return { files: [...files].map(file => relative(REPO, file)), packages }
}

/** A folder with the files `entry` loads and nothing else, so without any `node_modules` on the way up. */
export function aloneIn(t: TestContext, entry: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-no-nm-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const file of closureOf(entry).files) cpSync(join(REPO, file), join(dir, 'repo', file))
  for (let up = join(dir, 'repo'); dirname(up) !== up; up = dirname(up))
    assert.equal(existsSync(join(up, 'node_modules')), false, up)
  return dir
}
