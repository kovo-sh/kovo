/**
 * A container engine without Docker that remembers what it holds, by kind, name and labels, so a test can ask what a dead process
 * left. Every command that changes something is a step of a {@link KillSwitch}; to a dead process it never answers, because a throw
 * would start a clean-up that a killed process does not run. `inner` answers what this one does not know.
 */
import { LAB_PROXY_IMAGE_DEFAULT } from '../../src/server/lab-proxy.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import type { KillSwitch } from './kill-switch.ts'

type Kind = 'container' | 'network' | 'volume' | 'image'
interface Held {
  readonly kind: Kind
  readonly name: string
  readonly labels: ReadonlyMap<string, string>
  /** What the inner engine calls it. */
  id: string
}

const KINDS: readonly string[] = ['network', 'volume', 'image', 'container']
const flags = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((arg, i) => (argv[i - 1] === flag ? [arg] : []))
const never = new Promise<never>(() => {})

export interface TrackedEngine {
  readonly docker: DockerRunner
  /** The same engine for the exit pass, which waits for no promise. Throws to a dead process. */
  readonly sync: (argv: readonly string[]) => string
  /** A live app that is not the run's. */
  hasLive(name: string): void
  /** What is there besides the live apps, and which of those do not run. */
  left(): string[]
}

export function trackedEngine(
  kill: KillSwitch,
  inner: DockerRunner = async () => '',
): TrackedEngine {
  const held = new Map<string, Held>()
  const paused = new Set<string>()
  const live = new Set<string>()
  const put = (kind: Kind, name: string, argv: readonly string[]): string => {
    const labels = new Map(
      flags(argv, '--label').map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
    )
    held.set(`${kind} ${name}`, { kind, name, labels, id: name })
    return name
  }
  const nameOf = (ref: string): string => [...held.values()].find(o => o.id === ref)?.name ?? ref
  const listed = (kind: Kind, argv: readonly string[]): string => {
    const [key = '', value] = (flags(argv, '--filter')[0] ?? '').replace(/^label=/, '').split('=')
    return [...held.values()]
      .filter(o => o.kind === kind && o.labels.get(key) === value)
      .map(o => o.name)
      .join('\n')
  }
  const remove = (kind: Kind, names: readonly string[]): string => {
    for (const name of names.map(nameOf))
      if (!held.delete(`${kind} ${name}`) && (kind === 'network' || kind === 'image'))
        throw new Error(`Error response from daemon: No such ${kind}: ${name}`)
    return names.join('\n')
  }
  /** What a command says that changes something; `undefined`: it changes nothing. */
  const change = (all: readonly string[]): (() => string | undefined) | undefined => {
    const argv = all[0] === '--config' ? all.slice(2) : all
    const [verb = '', sub = ''] = argv
    const last = argv.at(-1) ?? ''
    const names = argv.slice(2).filter(arg => !arg.startsWith('--'))
    if (verb === 'run' || verb === 'create')
      return () => {
        if (!argv.includes('--rm')) put('container', flags(argv, '--name')[0] ?? '', argv)
        return undefined
      }
    if (verb === 'build') return () => put('image', flags(argv, '-t')[0] ?? '', argv)
    if (verb === 'commit') return () => put('image', last, argv)
    if (verb === 'pause') return () => (paused.add(last), last)
    if (verb === 'unpause') return () => (paused.delete(last), last)
    if (!KINDS.includes(verb)) return undefined
    if (sub === 'create') return () => put(verb as Kind, last, argv)
    if (sub === 'rm') return () => remove(verb as Kind, names)
    return sub === 'connect' || sub === 'disconnect' ? () => '' : undefined
  }
  const read = (argv: readonly string[]): string | undefined => {
    const [verb = '', sub = ''] = argv
    if (verb === 'ps' && sub === '-aq') return listed('container', argv)
    if (KINDS.includes(verb) && sub === 'ls') return listed(verb as Kind, argv)
    const format = argv.find(arg => arg.includes('{{')) ?? ''
    if (format.includes('.State.Paused') && live.has(argv.at(-1) ?? ''))
      return String(paused.has(argv.at(-1) ?? ''))
    if (format !== '{{.Id}}' && !format.includes('{{index')) return undefined
    const kind = (KINDS.includes(verb) ? verb : 'container') as Kind
    return argv
      .slice(argv.indexOf(format) + 1)
      .map(name => {
        // On the computer before any run, so it is never among what one left.
        if (kind === 'image' && name === LAB_PROXY_IMAGE_DEFAULT && format === '{{.Id}}')
          return `sha256:${'e'.repeat(64)}`
        const found = held.get(`${kind} ${nameOf(name)}`)
        if (!found) throw new Error(`Error response from daemon: No such ${kind}: ${name}`)
        return format
          .replace('{{.Id}}', found.id)
          .replace(/\{\{index [.\w]+ "([^"]+)"\}\}/g, (_, key) => found.labels.get(key) ?? '')
          .replace(/\{\{[^}]*Created[^}]*\}\}/g, new Date().toISOString())
      })
      .join('\n')
  }
  const text = (argv: readonly string[]): string =>
    ['run', 'create'].includes(argv[0] ?? '')
      ? `docker ${argv[0]} ${flags(argv, '--name')[0] ?? ''}`
      : `docker ${argv.slice(0, 2).join(' ')} ${argv.at(-1)}`
  return {
    docker: async (argv, signal, role) => {
      const changes = change(argv)
      try {
        if (kill.isDead || changes) kill.step(text(argv))
      } catch {
        return never
      }
      const mine = changes ? changes() : read(argv)
      if (argv[0] === 'container') return inner(argv.map(nameOf), signal, role)
      if (mine !== undefined) return mine
      const answer = await inner(argv, signal, role)
      const made = held.get(`container ${flags(argv, '--name')[0] ?? ''}`)
      if (argv[0] === 'run' && made && answer.trim() !== '') made.id = answer.trim()
      return answer
    },
    sync: argv => {
      const changes = change(argv)
      if (kill.isDead || changes) kill.step(text(argv))
      return (changes ? changes() : read(argv)) ?? ''
    },
    hasLive: name => void live.add(name),
    left: () => [...held.keys(), ...[...paused].map(name => `paused ${name}`)].sort(),
  }
}
