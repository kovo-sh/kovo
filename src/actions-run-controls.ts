import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id } from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { runControlsRpc } from './server/app/rpc/run-controls.ts'

export const previewApprovalBlastRadiusAction = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    approvalId: id,
    crossPersona: z.boolean().optional(),
  }))
  .handler(({ data }) => runControlsRpc.previewApprovalBlastRadius(actionContext(), data))

export const listProjectRunLabelsAction = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(({ data }) => runControlsRpc.listProjectRunLabels(actionContext(), data))

export const getRunRerunPresetAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runControlsRpc.getRunRerunPreset(actionContext(), data))
