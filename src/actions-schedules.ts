/** Server functions of the project Schedule & Alerts panel (thin shims over `src/server/app/rpc/schedules.ts`). */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id } from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { schedulesRpc } from './server/app/rpc/schedules.ts'

export type { ProjectScheduleView, SaveScheduleInput } from './server/app/rpc/schedules.ts'

const projectOnly = z.object({ projectId: id })

export const getProjectScheduleAction = createServerFn({ method: 'GET' })
  .validator(projectOnly)
  .handler(({ data }) => schedulesRpc.getSchedule(actionContext(), data))

export const saveProjectScheduleAction = createServerFn({ method: 'POST' })
  .validator(
    z.object({
      projectId: id,
      enabled: z.boolean(),
      cadence: z.enum(['daily', 'weekly']),
      utcHour: z.number().int().min(0).max(23),
      utcDayOfWeek: z.number().int().min(0).max(6),
      webhook: z.discriminatedUnion('kind', [
        z.object({ kind: z.literal('keep') }),
        z.object({ kind: z.literal('remove') }),
        z.object({ kind: z.literal('replace'), url: z.string().trim().min(1).max(2000) }),
      ]),
    }),
  )
  .handler(({ data }) => schedulesRpc.saveSchedule(actionContext(), data))

export const runScheduleNowAction = createServerFn({ method: 'POST' })
  .validator(projectOnly)
  .handler(({ data }) => schedulesRpc.runScheduleNow(actionContext(), data))

export const sendTestAlertAction = createServerFn({ method: 'POST' })
  .validator(projectOnly)
  .handler(({ data }) => schedulesRpc.sendTestAlert(actionContext(), data))
