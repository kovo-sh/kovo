/** The laws of the machines of a run's lab. They live in memory, and most of their states do work that can end in several ways. */
import { err, ok, type Result } from '../../../src/server/core/fx/result.ts'
import type { AnyOf } from '../../../src/server/interlock/machine.ts'
import {
  type AttachProxyBinding,
  type On as OnProxy,
  type Proxy,
  ProxyFailure,
  type ProxyTools,
} from '../../../src/server/runtime/lab/lab-attach-proxy-machine.ts'
import {
  type Copies,
  CopiesFailure,
  type CopiesTools,
  type On as OnCopies,
  type RunCopies,
} from '../../../src/server/runtime/lab/lab-copies-machine.ts'
import type {
  BoundServices,
  On as OnServices,
  SensorEnd,
  Services,
} from '../../../src/server/runtime/lab/lab-ext-services-machine.ts'
import {
  type Lab,
  type LabBoot,
  LabFailure,
  type LabRecovery,
  type LabStop,
  isStoppingIn,
  type LabTools,
  type On as OnLab,
  onlyContainers,
  servingIn,
} from '../../../src/server/runtime/lab/lab-machine.ts'
import type { LabRunSensorReport } from '../../../src/server/runtime/lab/lab-runner-sensors.ts'
import { machineIn } from '../interlock-tables.ts'
import {
  everyState,
  everyStep,
  isSame,
  neverIgnored,
  neverRefused,
  plain,
  stateIn,
} from '../walk-machine.ts'

/** How the work that is under way in the walk ends. */
type End = 'well' | 'failed' | 'threw'
const error = new Error('a failure we expect')
const endsIn = <T, F>(end: End, value: T, failure: F): Promise<Result<T, F>> => {
  if (end === 'threw') return Promise.reject(new Error('a bug'))
  return Promise.resolve(end === 'well' ? ok(value) : err(failure))
}
/** The same object wherever it turns up: `isSame` would also take a copy. */
const fake = <T extends object>(data: Partial<T>): T => data as T

const bindings = ['proxy-1', 'proxy-2'].map(proxyContainer =>
  fake<AttachProxyBinding>({ kind: 'attach_run_proxy', proxyContainer }),
) as [AttachProxyBinding, AttachProxyBinding]
const callers = [
  { runId: 'a', who: 'ann' },
  { runId: 'a', who: 'bob' },
] as const
const proxyTools = (end: End, binding = bindings[0]): ProxyTools => ({
  start: () => endsIn(end, binding, ProxyFailure.NotOpened({ error })),
  remove: () => endsIn(end, undefined, ProxyFailure.NotRemoved({ error })),
})
const proxy = machineIn<Proxy, AnyOf<typeof OnProxy>>(
  'src/server/runtime/lab/lab-attach-proxy-machine.ts',
  table => ({
    starts: [stateIn(table, 'None', {})],
    events: {
      Ask: [{ caller: callers[0] }, { caller: callers[1] }],
      Died: [
        { caller: callers[0], binding: bindings[0] },
        { caller: callers[1], binding: bindings[1] },
      ],
      Leave: [{ caller: callers[0] }, { caller: callers[1] }],
      Drop: plain,
    },
    endings: {
      'ends well': () => proxyTools('well'),
      'ends well with another proxy': () => proxyTools('well', bindings[1]),
      fails: () => proxyTools('failed'),
      throws: () => proxyTools('threw'),
    },
    ends: { None: ['Ask', 'Died'] },
    laws: [
      everyState(
        'A start goes on only while somebody waits for it',
        s => s.kind !== 'Opening' || s.callers.size > 0,
      ),
      everyStep('Whoever asks waits for a start, unless a proxy is open or being removed', s => {
        if (s.event.kind !== 'Ask' && s.event.kind !== 'Died') return true
        if (s.from.kind === 'Dropping') return s.answer === 'refused'
        const isGood =
          s.from.kind === 'Open' && !(s.event.kind === 'Died' && s.event.binding === s.from.binding)
        if (isGood) return s.answer === 'ignored'
        const before = s.from.kind === 'Opening' ? [...s.from.callers] : []
        return s.to.kind === 'Opening' && isSame(s.to.callers, new Set([...before, s.event.caller]))
      }),
      everyStep('Whoever leaves ends only their own wait, and the last one ends the start', s => {
        if (s.event.kind !== 'Leave')
          return s.to.kind !== 'Abandoned' || s.from.kind === 'Abandoned'
        if (s.from.kind !== 'Opening') return s.answer === 'ignored'
        const left = new Set(s.from.callers)
        left.delete(s.event.caller)
        return s.to.kind === 'Opening'
          ? left.size > 0 && isSame(s.to.callers, left)
          : s.to.kind === 'Abandoned' && left.size === 0
      }),
      everyStep('What the proxies have made is known until a removal has ended well', s => {
        if (s.from.kind === 'None') return true
        if (s.to.kind === 'None')
          return (
            s.from.kind === 'Dropping' &&
            s.event.kind === 'work' &&
            s.event.how.startsWith('ends well')
          )
        return isSame(s.to.held, s.from.held)
      }),
      everyStep(
        'Drop removes whatever there is',
        s =>
          s.event.kind !== 'Drop' || s.to.kind === (s.from.kind === 'None' ? 'None' : 'Dropping'),
      ),
      neverRefused('Leave', 'Drop'),
    ],
  }),
)

let copiesEnd: End = 'well'
const copiesOf = (lab: string) =>
  fake<RunCopies>({
    lab,
    giveBack: () =>
      copiesEnd === 'threw'
        ? Promise.reject(error)
        : Promise.resolve(copiesEnd === 'well' ? [] : [error]),
  })
const [copies1, copies2] = [copiesOf('one'), copiesOf('two')]
const copiesTools = (end: End) => (): CopiesTools => {
  copiesEnd = end
  return { leave: () => endsIn(end, undefined, CopiesFailure.NotGivenBack({ error })) }
}
const copies = machineIn<Copies, AnyOf<typeof OnCopies>>(
  'src/server/runtime/lab/lab-copies-machine.ts',
  table => ({
    starts: [stateIn(table, 'None', {})],
    events: { Use: [{ copies: copies1 }, { copies: copies2 }], End: plain },
    endings: {
      'ends well': copiesTools('well'),
      fails: copiesTools('failed'),
      throws: copiesTools('threw'),
    },
    ends: { None: ['Use'], Left: ['Use', 'End'] },
    laws: [
      everyStep('A run keeps its copies until nothing of them is left', s => {
        if (s.from.kind === 'None') return true
        if (s.to.kind !== 'None') return s.to.copies === s.from.copies
        return s.from.kind === 'Leaving' && s.event.kind === 'work' && s.event.how === 'ends well'
      }),
      everyStep('A run gets copies, but none while the old ones are being removed', s => {
        if (s.event.kind !== 'Use') return true
        if (s.from.kind === 'Ending' || s.from.kind === 'Leaving') return s.answer === 'refused'
        if (s.answer === 'refused' || s.to.kind !== 'Serving') return false
        return s.from.kind !== 'None' || s.to.copies === s.event.copies
      }),
      everyStep('The end of the run removes what it has, also what an earlier end had left', s => {
        if (s.event.kind !== 'End') return true
        return s.from.kind === 'Serving' || s.from.kind === 'Left'
          ? s.to.kind === 'Ending'
          : isSame(s.from, s.to)
      }),
      neverRefused('End'),
    ],
  }),
)

const report = fake<LabRunSensorReport>({ ebpf: fake<LabRunSensorReport['ebpf']>({}) })
let servicesEnd: End = 'well'
let sensorEnd: SensorEnd = { kind: 'none' }
const servicesOf = (host: string) =>
  fake<BoundServices>({
    resolver: new Map([[host, host]]) as never,
    close: () => endsIn(servicesEnd, sensorEnd, LabFailure.NotRemoved({ error })),
  })
const [services1, services2] = [servicesOf('one'), servicesOf('two')]
const closing = (end: End, sensors: SensorEnd) => () => {
  servicesEnd = end
  sensorEnd = sensors
  return {}
}
const services = machineIn<Services, AnyOf<typeof OnServices>>(
  'src/server/runtime/lab/lab-ext-services-machine.ts',
  table => ({
    starts: [stateIn(table, 'Unbound', {})],
    events: { Bind: [{ services: services1 }, { services: services2 }], Close: plain, Read: plain },
    endings: {
      'ends well': closing('well', { kind: 'none' }),
      'ends well with a report': closing('well', { kind: 'reported', report }),
      fails: closing('failed', { kind: 'none' }),
      throws: closing('threw', { kind: 'none' }),
    },
    ends: { Unbound: ['Bind'], Closed: ['Bind', 'Read'] },
    laws: [
      everyStep('Services belong to the run until all of them are closed', s => {
        if (s.from.kind === 'Unbound' || s.from.kind === 'Closed') return true
        if ('services' in s.to) return s.to.services === s.from.services
        return (
          s.from.kind === 'Closing' &&
          s.event.kind === 'work' &&
          s.event.how.startsWith('ends well')
        )
      }),
      everyStep('New services are bound only where none are, and refused anywhere else', s => {
        if (s.event.kind !== 'Bind') return s.to.kind !== 'Bound' || s.from.kind === 'Bound'
        if (s.from.kind !== 'Unbound' && s.from.kind !== 'Closed') return s.answer === 'refused'
        return s.to.kind === 'Bound' && s.to.services === s.event.services
      }),
      everyStep(
        'Close closes what is bound, and tries again what was left',
        s => s.event.kind !== 'Close' || !('services' in s.from) || s.to.kind === 'Closing',
      ),
      everyStep('The last report of the sensors waits for its reader', s => {
        if (s.event.kind === 'Read')
          return s.to.kind === (s.from.kind === 'Closed' ? 'Unbound' : s.from.kind)
        return (
          s.event.kind !== 'work' ||
          s.event.how !== 'ends well with a report' ||
          s.to.kind === 'Closed'
        )
      }),
      neverRefused('Close', 'Read'),
    ],
  }),
)

type Stack = Extract<Lab, { kind: 'Running' }>['stack']
const stacks = ['one', 'two'].map(proxyDir => fake<Stack>({ proxyDir })) as [Stack, Stack]
let labEnd: End = 'well'
const boots = ['one', 'two'].map(name =>
  fake<LabBoot>({
    profile: fake<LabBoot['profile']>({ name } as object),
    run: () => endsIn(labEnd, undefined, LabFailure.NotBooted({ error })),
    giveBack: () => [],
  }),
) as [LabBoot, LabBoot]
const stops: readonly LabStop[] = [
  { takeDown: (_, removeContainers) => [() => {}, removeContainers] },
  onlyContainers,
]
const stuck = new Error('the containers are stuck')
const messagesOf = (e: unknown): string[] =>
  e instanceof AggregateError ? e.errors.flatMap(messagesOf) : [(e as Error).message]
/** All that went wrong in a boot or stop that is over, or so far in one under way. */
const wrongIn = (s: Lab): string[] => {
  if (s.kind === 'Failed') return messagesOf(s.failure.error)
  if (!isStoppingIn(s)) return []
  const boot = s.then.kind === 'fail' ? [s.then.failure] : []
  return [...boot, ...s.failures].flatMap(f => messagesOf(f.error))
}
const recovery: LabRecovery = {
  run: () => endsIn(labEnd, undefined, LabFailure.NotRemoved({ error })),
}
const labTools = (end: End) => (): LabTools => {
  labEnd = end
  return {
    settleBoot: () => {
      if (end === 'threw') throw new Error('a bug')
    },
    removeContainers: () => (end === 'well' ? Promise.resolve() : Promise.reject(stuck)),
  }
}
/** The boot that waits for other work to end. */
const nextBoot = (s: Lab): LabBoot | undefined =>
  'then' in s && s.then.kind === 'boot' ? s.then.boot : undefined
const lab = machineIn<Lab, AnyOf<typeof OnLab>>('src/server/runtime/lab/lab-machine.ts', table => ({
  starts: [stateIn(table, 'NotRunning', {})],
  events: {
    Start: [{ boot: boots[0] }, { boot: boots[1] }],
    Replace: plain,
    Up: [{ stack: stacks[0] }, { stack: stacks[1] }],
    Stop: [{ by: stops[0]! }, { by: stops[1]! }],
    Reaped: plain,
    Recover: [{ recovery }],
  },
  endings: { 'ends well': labTools('well'), fails: labTools('failed'), throws: labTools('threw') },
  ends: { NotRunning: ['Start', 'Stop', 'Recover'], Failed: ['Start', 'Stop', 'Recover'] },
  laws: [
    everyStep('One start at a time: a second one is refused', ({ from, event, answer, to }) => {
      if (event.kind !== 'Start') return true
      const isStarting = from.kind === 'Booting' || ('then' in from && from.then.kind !== 'rest')
      if (isStarting) return answer === 'refused'
      return to.kind === 'Booting' ? to.boot === event.boot : nextBoot(to) === event.boot
    }),
    everyStep('A start waits for the stop or the recovery under way, and then begins', s => {
      const isBusy = isStoppingIn(s.from) || s.from.kind === 'Recovering'
      if (s.event.kind === 'Start') return !isBusy || s.to.kind === s.from.kind
      const next = nextBoot(s.from)
      if (s.event.kind !== 'work' && s.event.kind !== 'Stop') return nextBoot(s.to) === next
      if (s.event.kind !== 'work' || s.event.how !== 'ends well' || next === undefined) return true
      if (isStoppingIn(s.from) && (wrongIn(s.from).length > 0 || isStoppingIn(s.to))) return true
      return s.to.kind === 'Booting' && s.to.boot === next
    }),
    everyStep('After a stop no lab serves, none boots and none waits to boot', s => {
      if (s.event.kind !== 'Stop') return true
      return isStoppingIn(s.to) && s.to.then.kind !== 'boot'
    }),
    everyStep('Whoever asks for a stop is asked once what goes, after all who came before', s => {
      if (!isStoppingIn(s.to)) return true
      if (s.event.kind !== 'Stop') return !isStoppingIn(s.from) || isSame(s.to.by, s.from.by)
      const before = isStoppingIn(s.from) ? s.from.by : []
      const { by } = s.event
      return isSame(s.to.by, before.includes(by) ? before : [...before, by])
    }),
    everyStep('A stop goes on with what it removes until everybody who asked was heard', s => {
      if (!isStoppingIn(s.from)) return !isStoppingIn(s.to) || s.to.at === 0
      const isHeard = s.event.kind === 'work'
      const at = s.from.at + (isHeard ? 1 : 0)
      if (at === s.from.by.length) return !isStoppingIn(s.to)
      if (!isStoppingIn(s.to) || s.to.at !== at || !isSame(s.to.left, s.from.left)) return false
      return !isHeard || (isSame(s.to.by, s.from.by) && isSame(s.to.then, s.from.then))
    }),
    everyStep('The containers go once, and what went wrong is known at the end of the stop', s => {
      if (!isStoppingIn(s.from) || s.event.kind !== 'work') return true
      const { at, left } = s.from
      const isStuck = at === 0 && s.event.how !== 'ends well'
      const isBug = isStuck && s.event.how === 'throws' && left.kind === 'boot'
      const wrong = [...(isBug ? ['a bug'] : []), ...(isStuck ? [stuck.message] : [])]
      return isSame(wrongIn(s.to), [...wrongIn(s.from), ...wrong])
    }),
    everyStep(
      'A stop removes what there is: the lab that serves, or else what the boot took',
      s => {
        if (s.event.kind !== 'Stop' || !isStoppingIn(s.to) || isStoppingIn(s.from)) return true
        const serving = servingIn(s.from)
        if (serving !== undefined) return s.to.left.kind === 'lab' && s.to.left.stack === serving
        if (s.from.kind !== 'Booting') return s.to.left.kind === 'no_lab'
        return s.to.left.kind === 'boot' && s.to.left.boot === s.from.boot
      },
    ),
    everyStep('Only a boot under way brings a lab up', ({ from, event, answer, to }) => {
      if (event.kind !== 'Up') return true
      return from.kind === 'Booting' ? servingIn(to) === event.stack : answer === 'refused'
    }),
    everyStep(
      'The lab that serves goes on until a stop, its replacement or the exit of the process',
      s => {
        const serving = servingIn(s.from)
        const isOver =
          ['Up', 'Stop', 'Replace', 'Reaped'].includes(s.event.kind) && s.answer === 'moved'
        return serving === undefined || isOver || servingIn(s.to) === serving
      },
    ),
    everyStep('The boot goes on without the lab it replaces, and only a boot replaces one', s => {
      if (s.event.kind !== 'Replace') return true
      if (s.from.kind !== 'Booting') return s.answer === 'refused'
      return s.to.kind === 'Booting' && s.to.boot === s.from.boot && servingIn(s.to) === undefined
    }),
    everyStep(
      'Once the process has removed every lab, none serves, and the other work goes on',
      s => {
        if (s.event.kind !== 'Reaped') return true
        return (
          servingIn(s.to) === undefined &&
          (s.from.kind === 'Running' ? s.to.kind === 'NotRunning' : s.to.kind === s.from.kind)
        )
      },
    ),
    everyStep('A boot that fails gives back what it took before anybody reads the failure', s => {
      if (s.event.kind !== 'work' || s.from.kind !== 'Booting' || servingIn(s.from) !== undefined)
        return true
      return (
        isStoppingIn(s.to) &&
        s.to.then.kind === 'fail' &&
        isSame(s.to.by, [onlyContainers]) &&
        s.to.left.kind === 'boot' &&
        s.to.left.boot === s.from.boot
      )
    }),
    everyStep('What an earlier process left is removed only while nothing else goes on', s => {
      if (s.event.kind !== 'Recover') return true
      const isIdle = s.from.kind === 'NotRunning' || s.from.kind === 'Failed'
      return isIdle ? s.to.kind === 'Recovering' : s.answer === 'refused'
    }),
    neverRefused('Stop', 'Reaped'),
  ],
}))

export const labs = await Promise.all([proxy, copies, services, lab])
