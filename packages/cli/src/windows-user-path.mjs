// @ts-check
// Kovo's folder on the PATH of a Windows user (HKCU\Environment, value `Path`). The value is read and written as the registry has
// it, with its kind: .NET's own calls fill in `%USERPROFILE%` and the like when they read, and write that back into the entries of
// other programs. `install/install.ps1` (`Add-UserPathEntry`) does the same without Node.
import { runWindowsPowerShell } from './runtime/index.mjs'

/**
 * @typedef {'String' | 'ExpandString'} TextKind REG_SZ, or REG_EXPAND_SZ, in which Windows fills in `%NAME%`
 * @typedef {{ kind: 'missing' } | { kind: TextKind, value: string }} UserPath
 * @typedef {{ kind: 'changed' } | { kind: 'unchanged' } | { kind: 'failed', reason: string }} PathChange
 */

const TEXT_KINDS = Object.freeze(['String', 'ExpandString'])

/**
 * Every value goes through base64 of its UTF-16 code units, copied as they are: no console code page changes it, and no text encoder,
 * which would replace half a character.
 */
const OPEN = '$ErrorActionPreference = "Stop"; ' +
  '$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment"); ' +
  '$raw = $key.GetValue("Path", $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); ' +
  '$kind = if ($null -eq $raw) { "missing" } else { [string]$key.GetValueKind("Path") }; ' +
  '$units = ([string]$raw).ToCharArray(); $bytes = New-Object byte[] ($units.Length * 2); ' +
  '[Buffer]::BlockCopy($units, 0, $bytes, 0, $bytes.Length); ' +
  '$now = $kind + ":" + [Convert]::ToBase64String($bytes); '

export const READ_USER_PATH = `${OPEN}[Console]::Out.Write($now)`

/**
 * Standard input: the value as it was read, then the new one, each as `<kind>:<base64>`. The last line changes nothing (no such
 * variable exists), but .NET tells the running programs then that the environment has changed.
 */
export const WRITE_USER_PATH = `${OPEN}$was, $new = [Console]::In.ReadToEnd().Trim() -split " "; ` +
  'if ($now -cne $was) { throw "The user PATH changed while Kovo was changing it. Try again." }; ' +
  '$kind, $text = $new -split ":"; ' +
  '$bytes = [Convert]::FromBase64String($text); $units = New-Object char[] ($bytes.Length / 2); ' +
  '[Buffer]::BlockCopy($bytes, 0, $units, 0, $bytes.Length); ' +
  '$key.SetValue("Path", (-join $units), [Microsoft.Win32.RegistryValueKind]$kind); $key.Close(); ' +
  '[Environment]::SetEnvironmentVariable("KOVO_PATH_CHANGED", [NullString]::Value, "User")'

/** @param {UserPath} path */
const encoded = path => `${path.kind}:${Buffer.from(path.kind === 'missing' ? '' : path.value, 'utf16le').toString('base64')}`

/** The text of one entry as Windows reads it. @param {string} entry @param {TextKind} kind @param {Record<string, string | undefined>} env */
function filledIn(entry, kind, env) {
  if (kind === 'String') return entry
  return entry.replace(/%([^%]+)%/g, (all, name) => {
    const key = Object.keys(env).find(k => k.toUpperCase() === name.toUpperCase())
    return (key === undefined ? undefined : env[key]) ?? all
  })
}

/** @param {string} path */
const comparable = path => path.replace(/\\+$/, '').toLowerCase()

/**
 * @param {UserPath} path @param {string} dir @param {Record<string, string | undefined>} env
 * @returns {{ entries: string[], isDir: (entry: string) => boolean }}
 */
function entriesOf(path, dir, env) {
  if (path.kind === 'missing') return { entries: [], isDir: () => false }
  return { entries: path.value.split(';'), isDir: entry => comparable(filledIn(entry, path.kind, env)) === comparable(dir) }
}

/** `dir` first, the rest as it was. @param {UserPath} path @param {string} dir @param {Record<string, string | undefined>} env @returns {UserPath} */
function withDir(path, dir, env) {
  const { entries, isDir } = entriesOf(path, dir, env)
  if (entries.some(isDir)) return path
  // Windows itself makes this value a REG_EXPAND_SZ.
  if (path.kind === 'missing') return { kind: 'ExpandString', value: dir }
  return { kind: path.kind, value: path.value === '' ? dir : `${dir};${path.value}` }
}

/** The rest as it was. @param {UserPath} path @param {string} dir @param {Record<string, string | undefined>} env @returns {UserPath} */
function withoutDir(path, dir, env) {
  const { entries, isDir } = entriesOf(path, dir, env)
  if (path.kind === 'missing' || !entries.some(isDir)) return path
  return { kind: path.kind, value: entries.filter(entry => !isDir(entry)).join(';') }
}

/**
 * @param {Parameters<typeof runWindowsPowerShell>[0]} ctx @param {(path: UserPath) => UserPath} change
 * @returns {Promise<PathChange>}
 */
async function changeUserPath(ctx, change) {
  const read = await runWindowsPowerShell(ctx, READ_USER_PATH)
  if (read.code !== 0) return { kind: 'failed', reason: read.stderr.trim() }
  const [kind, text] = read.stdout.trim().split(':')
  if (kind !== 'missing' && !TEXT_KINDS.includes(kind))
    return { kind: 'failed', reason: `The user PATH in the registry is not text (${kind}), so Kovo left it as it is.` }
  const was = /** @type {UserPath} */ (kind === 'missing' ? { kind } : { kind, value: Buffer.from(text, 'base64').toString('utf16le') })
  const next = change(was)
  if (next === was) return { kind: 'unchanged' }
  const written = await runWindowsPowerShell(ctx, WRITE_USER_PATH, { input: `${encoded(was)} ${encoded(next)}` })
  return written.code === 0 ? { kind: 'changed' } : { kind: 'failed', reason: written.stderr.trim() }
}

/** Put `dir` first on the PATH of the user, unless it is there. @param {Parameters<typeof runWindowsPowerShell>[0]} ctx @param {string} dir */
export const addToUserPath = (ctx, dir) => changeUserPath(ctx, path => withDir(path, dir, ctx.env))

/** Take `dir` off the PATH of the user. @param {Parameters<typeof runWindowsPowerShell>[0]} ctx @param {string} dir */
export const removeFromUserPath = (ctx, dir) => changeUserPath(ctx, path => withoutDir(path, dir, ctx.env))
