// A stand-in for the user PATH of Windows (the registry value `Path` of HKCU\Environment): the scripts of
// packages/cli/src/windows-user-path.mjs read and write it, and no test starts PowerShell for them.
const scripts = '../../packages/cli/src/windows-user-path.mjs'
const { READ_USER_PATH, WRITE_USER_PATH } = await import(scripts)

/** The value as the registry has it; `kind` is `missing` where there is none. */
type PathValue = { kind: string; value?: string }
type Done = { code: number; stdout: string; stderr: string }

const encoded = ({ kind, value }: PathValue) =>
  `${kind}:${Buffer.from(value ?? '', 'utf16le').toString('base64')}`
const decoded = (text: string): PathValue => {
  const [kind = '', value = ''] = text.split(':')
  return { kind, value: Buffer.from(value, 'base64').toString('utf16le') }
}

export function userPathRegistry(path: PathValue = { kind: 'missing' }) {
  const registry = {
    path,
    /** How often the value was written, each time with the news for the running programs. */
    writes: 0,
    /** null: not one of the two scripts */
    run(command: string, args: string[], options?: { input?: string }): Done | null {
      if (command !== 'powershell') return null
      const script = args.at(-1)
      if (script === READ_USER_PATH)
        return { code: 0, stdout: `${encoded(registry.path)}\r\n`, stderr: '' }
      if (script !== WRITE_USER_PATH) return null
      const [was, next] = (options?.input ?? '').split(' ')
      if (was !== encoded(registry.path))
        return { code: 1, stdout: '', stderr: 'changed meanwhile' }
      registry.path = decoded(next ?? '')
      registry.writes += 1
      return { code: 0, stdout: '', stderr: '' }
    },
  }
  return registry
}
