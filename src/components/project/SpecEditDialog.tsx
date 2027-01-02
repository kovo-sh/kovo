import type { Dispatch, SetStateAction } from 'react'
import { useRef, useState } from 'react'
import { readProjectSpecContentAction, updateProjectSpecAction } from '../../actions-sources.ts'
import { maxSpecBytes } from '../../domain.ts'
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
import { Input, NativeSelect, Textarea } from '../ui/input.tsx'
import type { ProjectLoaderData } from './types.ts'

type SpecKind = ProjectLoaderData['specs'][number]['kind']

/** Scans read only stored OpenAPI documents; the other kinds label specs stored earlier or by a repository sync. */
const SPEC_KIND_LABELS: Record<SpecKind, string> = {
  openapi: 'OpenAPI / Swagger',
  graphql: 'GraphQL schema',
  routes: 'Route map / Server handlers',
  notes: 'Lockfile / Dependencies / Notes',
}

/** View / edit spec modal state: the open spec, its loaded content, and the save action. */
export function useSpecEditor(project: ProjectLoaderData['project']) {
  const [editingSpec, setEditingSpec] = useState<ProjectLoaderData['specs'][number] | null>(null)
  const [specModalLoading, setSpecModalLoading] = useState(false)
  const [specModalLoadError, setSpecModalLoadError] = useState('')
  const [editSpecName, setEditSpecName] = useState('')
  const [editSpecKind, setEditSpecKind] = useState<SpecKind>('openapi')
  const [editSpecOrigin, setEditSpecOrigin] = useState('')
  const [editSpecContent, setEditSpecContent] = useState('')
  const specLoadSeqRef = useRef(0)

  const specEditAction = useAction()

  async function loadSpecIntoModal(spec: ProjectLoaderData['specs'][number]) {
    const seq = ++specLoadSeqRef.current
    setEditingSpec(spec)
    setSpecModalLoading(true)
    setSpecModalLoadError('')
    setEditSpecName(spec.name)
    setEditSpecKind(spec.kind)
    setEditSpecOrigin(spec.origin ?? '')
    setEditSpecContent('')
    try {
      const full = await readProjectSpecContentAction({
        data: { projectId: project.id, specId: spec.id },
      })
      if (specLoadSeqRef.current !== seq) return
      setEditSpecName(full.name)
      setEditSpecKind(full.kind)
      setEditSpecOrigin(full.origin ?? '')
      setEditSpecContent(full.content)
    } catch (err) {
      if (specLoadSeqRef.current !== seq) return
      setSpecModalLoadError(err instanceof Error ? err.message : 'Failed to load spec content.')
    } finally {
      if (specLoadSeqRef.current === seq) {
        setSpecModalLoading(false)
      }
    }
  }

  function closeSpecModal() {
    if (specEditAction.pending) return
    specLoadSeqRef.current += 1
    setEditingSpec(null)
    setSpecModalLoading(false)
    setSpecModalLoadError('')
  }

  const editSpecByteCount = new TextEncoder().encode(editSpecContent).length
  const editSpecTooLarge = editSpecByteCount > maxSpecBytes

  return {
    editingSpec,
    specModalLoading,
    specModalLoadError,
    editSpecName,
    setEditSpecName,
    editSpecKind,
    setEditSpecKind,
    editSpecOrigin,
    setEditSpecOrigin,
    editSpecContent,
    setEditSpecContent,
    specEditAction,
    loadSpecIntoModal,
    closeSpecModal,
    editSpecByteCount,
    editSpecTooLarge,
  }
}

interface SpecEditDialogProps {
  project: ProjectLoaderData['project']
  editor: ReturnType<typeof useSpecEditor>
  setSpecNotice: Dispatch<SetStateAction<string>>
}

export function SpecEditDialog({ project, editor, setSpecNotice }: SpecEditDialogProps) {
  const {
    editingSpec,
    specModalLoading,
    specModalLoadError,
    editSpecName,
    setEditSpecName,
    editSpecKind,
    setEditSpecKind,
    editSpecOrigin,
    setEditSpecOrigin,
    editSpecContent,
    setEditSpecContent,
    specEditAction,
    loadSpecIntoModal,
    closeSpecModal,
    editSpecByteCount,
    editSpecTooLarge,
  } = editor
  return (
    <Dialog
      open={Boolean(editingSpec)}
      closeOnEscape={!specEditAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen) closeSpecModal()
      }}
    >
      <DialogContent className="flex max-h-[calc(100vh-48px)] max-w-[760px] flex-col overflow-hidden p-0">
        {editingSpec && (
          <form
            className="flex min-h-0 flex-1 flex-col"
            onSubmit={event => {
              event.preventDefault()
              if (specModalLoading || specModalLoadError || editSpecTooLarge) return
              const target = editingSpec
              void specEditAction.submit(
                () =>
                  updateProjectSpecAction({
                    data: {
                      requestId: crypto.randomUUID(),
                      projectId: project.id,
                      specId: target.id,
                      name: editSpecName.trim(),
                      kind: editSpecKind,
                      origin: editSpecOrigin.trim() || null,
                      content: editSpecContent,
                    },
                  }),
                saved => {
                  closeSpecModal()
                  setSpecNotice(`Updated spec "${saved.name}" (${saved.kind}).`)
                },
              )
            }}
          >
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                <Icon name="edit" size={14} className="text-accent" />
                <span>View / Edit spec</span>
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                disabled={specEditAction.pending}
                onClick={closeSpecModal}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
              {specModalLoading ? (
                <p className="m-0 py-6 text-center text-[12.5px] text-fg-subtle">
                  Loading spec content…
                </p>
              ) : specModalLoadError ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-sunk px-3 py-2.5">
                  <span role="alert" className="text-[12.5px] text-danger">
                    {specModalLoadError}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => void loadSpecIntoModal(editingSpec)}
                  >
                    Retry
                  </Button>
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Name
                      <Input
                        className="w-full"
                        name="name"
                        required
                        maxLength={160}
                        value={editSpecName}
                        onChange={e => setEditSpecName(e.target.value)}
                      />
                    </label>
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Kind
                      <NativeSelect
                        className="w-full"
                        name="kind"
                        value={editSpecKind}
                        onChange={e => setEditSpecKind(e.target.value as SpecKind)}
                      >
                        <option value="openapi">{SPEC_KIND_LABELS.openapi}</option>
                        {editingSpec.kind !== 'openapi' && (
                          <option value={editingSpec.kind}>
                            {SPEC_KIND_LABELS[editingSpec.kind]} (not used by scans)
                          </option>
                        )}
                      </NativeSelect>
                    </label>
                  </div>
                  <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                    Target origin (optional)
                    <Input
                      className="w-full"
                      name="origin"
                      value={editSpecOrigin}
                      onChange={e => setEditSpecOrigin(e.target.value)}
                      placeholder={project.seeds[0] ?? 'https://api.example.com'}
                    />
                  </label>
                  <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                    <span className="flex items-center justify-between gap-2">
                      <span>Content</span>
                      <span className="font-normal tabular-nums text-fg-subtle">
                        {Math.max(1, Math.round(editSpecByteCount / 1024))} KiB
                      </span>
                    </span>
                    <Textarea
                      className="w-full font-mono text-[12px]"
                      name="content"
                      rows={14}
                      required
                      value={editSpecContent}
                      onChange={e => setEditSpecContent(e.target.value)}
                    />
                  </label>
                  {editSpecTooLarge && (
                    <p role="alert" className="m-0 text-[12px] text-danger">
                      Spec content exceeds the {Math.round(maxSpecBytes / (1024 * 1024))} MiB limit.
                    </p>
                  )}
                  <FormError error={specEditAction.error} />
                </>
              )}
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                disabled={specEditAction.pending}
                onClick={closeSpecModal}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="default"
                disabled={
                  specModalLoading ||
                  Boolean(specModalLoadError) ||
                  specEditAction.pending ||
                  !editSpecName.trim() ||
                  !editSpecContent.trim() ||
                  editSpecTooLarge
                }
              >
                {specEditAction.pending ? 'Saving…' : 'Save changes'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
