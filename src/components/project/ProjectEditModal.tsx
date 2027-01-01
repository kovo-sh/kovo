import { useEffect, useRef, useState } from 'react'
import { updateProjectAction } from '../../actions.ts'
import { FormError, useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { Input } from '../ui/input.tsx'
import { mergeOrigins, OriginChipInput, summarizeOrigins } from './OriginChipInput.tsx'
import type { ProjectLoaderData } from './types.ts'

interface Props {
  open: boolean
  project: ProjectLoaderData['project']
  onClose: () => void
  onSaved?: () => void
}

export function ProjectEditModal({ open, project, onClose, onSaved }: Props) {
  const [name, setName] = useState(() => project.name)
  const [seeds, setSeeds] = useState<string[]>(() => mergeOrigins([], project.seeds))
  const action = useAction()
  const nameRef = useRef<HTMLInputElement | null>(null)

  // Re-seed the form only when a new edit session starts (closed→open or a
  // different project). Loader polls / SSE refreshes hand us fresh `project`
  // references while the modal is open; they must never clobber user edits.
  const openKey = open ? project.id : null
  const openKeyRef = useRef<string | null>(null)
  useEffect(() => {
    if (openKeyRef.current === openKey) return
    openKeyRef.current = openKey
    if (openKey === null) return
    setName(project.name)
    setSeeds(mergeOrigins([], project.seeds))
  }, [openKey, project.name, project.seeds])

  const parsedSeeds = seeds
  const invalidSeeds = summarizeOrigins(seeds).invalidTokens
  const nameMissing = !name.trim()
  const seedsChanged = seeds.length !== project.seeds.length || seeds.some((seed, i) => seed !== project.seeds[i])

  return (
    <Dialog
      open={open}
      closeOnEscape={!action.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !action.pending) {
          onClose()
        }
      }}
    >
      <DialogContent
        aria-label="Edit project"
        initialFocus={nameRef}
        className="mb-auto mt-[min(12vh,96px)] flex max-h-[calc(100vh-min(12vh,96px)-32px)] max-w-[520px] flex-col overflow-hidden rounded-2xl border-line-2 bg-panel p-0"
      >
        <form
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={event => {
            event.preventDefault()
            if (nameMissing || parsedSeeds.length === 0 || invalidSeeds.length > 0) return
            void action.submit(() => updateProjectAction({
              data: {
                requestId: crypto.randomUUID(),
                projectId: project.id,
                name: name.trim(),
                // Kovo scans only local labs, so new sites make it a lab project; a rename leaves an older one as it is.
                ...(seedsChanged ? { environment: 'local-lab' as const, seeds: parsedSeeds } : {}),
              },
            }), () => {
              onSaved?.()
              onClose()
            })
          }}
        >
          <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
            <DialogTitle className="text-[13px] font-semibold text-fg">Edit project</DialogTitle>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-[26px]"
              disabled={action.pending}
              onClick={onClose}
              aria-label="Close"
            >
              <Icon name="close" size={14} />
            </Button>
          </DialogHeader>
          <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
            <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
              Project name
              <Input
                ref={nameRef}
                className="w-full"
                name="name"
                value={name}
                onChange={e => setName(e.target.value)}
                placeholder="e.g. Acme Web"
                maxLength={160}
                required
                aria-invalid={nameMissing ? true : undefined}
                aria-describedby={nameMissing ? 'edit-project-name-err' : undefined}
                disabled={action.pending}
              />
              {nameMissing && (
                <span id="edit-project-name-err" className="form-error text-[11.5px] font-normal">
                  Name is required
                </span>
              )}
            </label>
            <OriginChipInput
              values={seeds}
              onChange={setSeeds}
              name="seeds"
              disabled={action.pending}
              placeholder="http://localhost:3000"
            />
            <FormError error={action.error} />
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              disabled={action.pending}
              onClick={onClose}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="default"
              disabled={action.pending || nameMissing || parsedSeeds.length === 0 || invalidSeeds.length > 0}
            >
              {action.pending ? 'Saving…' : 'Save changes'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
