// Which routes a run requested, shared by Surface and the Report.
import { assertNever } from '../../../shared/run-status.ts'
import { Disclosure } from '../display.tsx'
import { fmtN, plural } from '../format.ts'
import type { RouteReading } from '../route-reading.ts'

function routesSentence(routes: RouteReading): string {
  switch (routes.kind) {
    case 'recorded':
      return (
        `Kovo found ${plural(routes.found, 'route')} and requested ${fmtN(routes.requested)}. ` +
        `A proof attempt reached a result on ${fmtN(routes.proved)}.`
      )
    case 'listed':
      return routes.listed === 0
        ? 'No route is recorded yet.'
        : `${fmtN(routes.requested)} of ${plural(routes.listed, 'listed endpoint')} requested. ` +
            'The full route list is saved with the report.'
    default:
      return assertNever(routes, 'RouteReading.kind')
  }
}

export function RequestedRoutes({ routes }: { routes: RouteReading }) {
  const left = routes.kind === 'recorded' ? routes.notRequested : []
  return (
    <div data-slot="requested-routes" className="min-w-0">
      <p className="m-0 mb-2 text-[12.5px] leading-[19px] text-fg-muted">
        {routesSentence(routes)}
      </p>
      {left.length > 0 && (
        <Disclosure title="Not requested" right={fmtN(left.length)}>
          <ul className="m-0 list-none p-0 font-mono text-[12px] leading-5 text-fg-muted">
            {left.map((route, i) => (
              <li key={i} className="break-all">
                {route}
              </li>
            ))}
          </ul>
        </Disclosure>
      )}
    </div>
  )
}
