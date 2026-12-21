// Guard: no `wsl` call in the CLI hands data to the kovo distro's shell. `wsl -d kovo -- <cmd>` passes the joined
// command line to the distro's login shell, which re-parses every argument (`$(...)` in a lab-file value would run),
// so after `--` only constants may follow; data goes after `--exec`. A genuine `sh -c <script>` takes a constant script
// (data travels via stdin or argv), never a script with a variable interpolated into it.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'

const ROOT = join(import.meta.dirname, '..')
const CLI_SRC = join(ROOT, 'packages/cli/src')
const WSL = new Set(['wsl', 'wsl.exe'])

/** Every `.mjs` source under the CLI. @param {string} dir @returns {string[]} */
function sources(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return sources(path)
    return entry.name.endsWith('.mjs') ? [path] : []
  })
}

const stringValue = node =>
  ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ? node.text : undefined

/**
 * Violations in one source file: each `wsl` argv (an array literal starting with 'wsl', or the array passed right
 * after a 'wsl' argument) must not put a non-constant after `--` nor a non-constant script after `sh -c`.
 * @param {string} name @param {string} text @returns {string[]}
 */
export function wslArgvViolations(name, text) {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS)
  /** @type {ts.ArrayLiteralExpression[]} */
  const argvs = []
  const visit = node => {
    if (
      ts.isArrayLiteralExpression(node) &&
      node.elements.length > 0 &&
      WSL.has(stringValue(node.elements[0]) ?? '')
    ) {
      argvs.push(node)
    }
    if (ts.isCallExpression(node)) {
      node.arguments.forEach((arg, i) => {
        const next = node.arguments[i + 1]
        if (WSL.has(stringValue(arg) ?? '') && next && ts.isArrayLiteralExpression(next))
          argvs.push(next)
      })
    }
    ts.forEachChild(node, visit)
  }
  visit(file)

  /** The initializer of the `const` an identifier refers to (nearest enclosing block that declares it), if any. */
  const constInit = id => {
    for (let scope = id.parent; scope; scope = scope.parent) {
      if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue
      for (const statement of scope.statements) {
        if (!ts.isVariableStatement(statement)) continue
        for (const decl of statement.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name) || decl.name.text !== id.text) continue
          return statement.declarationList.flags & ts.NodeFlags.Const ? decl.initializer : undefined
        }
      }
    }
    return undefined
  }

  /** A compile-time constant string: a literal, a template of constants, or a `const` bound to one. */
  const constant = (node, seen = new Set()) => {
    if (stringValue(node) !== undefined) return true
    if (ts.isParenthesizedExpression(node)) return constant(node.expression, seen)
    if (ts.isTemplateExpression(node))
      return node.templateSpans.every(span => constant(span.expression, seen))
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return constant(node.left, seen) && constant(node.right, seen)
    if (ts.isIdentifier(node)) {
      const init = constInit(node)
      if (!init || seen.has(node.text)) return false
      return constant(init, new Set(seen).add(node.text))
    }
    return false
  }

  const violations = []
  const where = node => `${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1}`
  for (const argv of argvs) {
    const elements = argv.elements
    const dashDash = elements.findIndex(el => stringValue(el) === '--')
    if (dashDash >= 0) {
      const data = elements.slice(dashDash + 1).find(el => !constant(el))
      if (data)
        violations.push(
          `${where(data)}: \`wsl … --\` passes non-constant ${data.getText()} to the distro shell`,
        )
    }
    elements.forEach((el, i) => {
      if (
        stringValue(el) !== '-c' ||
        i === 0 ||
        !/^(\/bin\/)?(ba|a|da)?sh$/.test(stringValue(elements[i - 1]) ?? '')
      )
        return
      const script = elements[i + 1]
      if (!script || !constant(script))
        violations.push(
          `${where(script ?? el)}: \`sh -c\` script ${script?.getText() ?? '(missing)'} is not a constant`,
        )
    })
  }
  return violations
}

test('no wsl argv in packages/cli/src runs data through the distro shell', () => {
  const files = sources(CLI_SRC)
  assert.ok(files.some(file => file.endsWith(join('runtime', 'windows.mjs'))))
  const violations = files.flatMap(file =>
    wslArgvViolations(relative(ROOT, file), readFileSync(file, 'utf8')),
  )
  assert.deepEqual(violations, [])
})

test('the guard flags data after `--` and interpolated sh -c scripts, and accepts --exec and constant scripts', () => {
  const violating = `
    const DISTRO = 'kovo'
    const dockerArgv = args => ['wsl', '-d', DISTRO, '--', 'docker', ...args]
    async function prep(ctx, slug) {
      const distroPath = \`/var/lib/kovo/apps/\${slug}\`
      await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', \`rm -rf '\${distroPath}'\`])
      await ctx.exec('wsl.exe', ['-d', DISTRO, '--', 'rm', '-rf', distroPath])
    }
    async function build(ctx, lab) {
      let script = 'docker build .'
      script += lab.host
      await run(ctx, 'wsl', ['-d', DISTRO, '--exec', 'sh', '-c', script])
    }`
  assert.equal(wslArgvViolations('violating.mjs', violating).length, 4)

  const clean = `
    const DISTRO = 'kovo'
    const BIN = '/usr/local/bin/x'
    const INSTALL = \`cat > \${BIN}.new && mv -f \${BIN}.new \${BIN}\`
    const dockerArgv = args => ['wsl', '-d', DISTRO, '--exec', 'docker', ...args]
    async function prep(ctx, distroPath) {
      const script = 'docker buildx version || apk add docker-cli-buildx'
      await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', INSTALL], { input: 'x' })
      await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--', 'sh', '-c', script])
      await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'rm', '-rf', distroPath])
      await run(ctx, 'wsl', ['--unregister', DISTRO])
    }
    async function provision(ctx) {
      const script = await ctx.fs.readFile('provision.sh', 'utf8')
      await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-s'], { input: script })
    }`
  assert.deepEqual(wslArgvViolations('clean.mjs', clean), [])
})
