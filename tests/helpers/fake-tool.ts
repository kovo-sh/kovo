/**
 * Fake command-line tools for tests, each a symlink to a checked-in script in `fake-tools/`. macOS checks every new
 * executable file when it first starts, one at a time and about 90 ms each; a link to a file it knows costs nothing.
 *
 * The tool at `<path>` is a link: never write to it (that would change the checked-in script), call the function again.
 * A test that reads the tool's own file, checks its mode or copies it elsewhere needs a real script instead.
 */
import { rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const SCRIPTS = join(import.meta.dirname, 'fake-tools')

/** Makes `path` a link to `script` of `fake-tools/`, in place of what was there. For a tool whose text never changes. */
export function linkFakeTool(path: string, script: string): void {
  const target = join(SCRIPTS, script)
  if ((statSync(target).mode & 0o111) === 0)
    throw new Error(
      `${target} lost its executable bit in this checkout, so no fake tool can start: chmod +x it`,
    )
  rmSync(path, { force: true })
  symlinkSync(target, path)
}

/** A tool at `path` that runs the shell commands `body` (no `#!` line). `$0` is the path it was started by. */
export function fakeTool(path: string, body: string): void {
  writeFileSync(`${path}.body`, body)
  linkFakeTool(path, 'shell-body.sh')
}

/** A tool at `path` that runs the Bash commands `body` (no `#!` line). `$0` is the path it was started by. */
export function fakeBashTool(path: string, body: string): void {
  writeFileSync(`${path}.body`, body)
  linkFakeTool(path, 'bash-body.sh')
}

/** A tool at `path` that runs the CommonJS program `body` (no `#!` line). */
export function fakeNodeTool(path: string, body: string): void {
  writeFileSync(`${path}.body`, body)
  linkFakeTool(path, 'node-body.cjs')
}
