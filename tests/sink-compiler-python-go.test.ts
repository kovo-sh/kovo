import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'

describe('sink entry records: DRF class-based-view record expansion', () => {
  const urls = `
from django.urls import include, path
from projects import api

urlpatterns = [
    path('api/', include((_api_urlpatterns, 'projects'), namespace='api')),
]

_api_urlpatterns = [
    path('projects/<int:pk>/import', api.ProjectImportAPI.as_view(), name='project-import'),
]
`
  const views = `
from rest_framework import generics
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from data_import.functions import load_tasks  # noqa: F401 (tasks loader)


class ProjectImportAPI(generics.CreateAPIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(tags=['Import'])
    def post(self, *args, **kwargs):
        """Schema wrapper only."""
        return super(ProjectImportAPI, self).post(*args, **kwargs)

    def create(self, request, *args, **kwargs):
        project = self.get_object()
        tasks, file_upload_ids = load_tasks(
            request,
            project,
        )
        return Response({'count': len(tasks), 'ids': file_upload_ids})
`
  const functions = `
import data_import.uploader


def load_tasks(request, project):
    file_upload_ids = []
    url = request.data['url'].strip()
    tasks = data_import.uploader.tasks_from_url(
        file_upload_ids,
        project,
        user=request.user,
        url=url,
    )
    return tasks, file_upload_ids
`
  const vulnUploader = `
import requests


def validate_upload_url(url):
    # TODO: SSRF allowlist / is_private block belongs here
    return url


def tasks_from_url(file_upload_ids, project, user, url):
    validate_upload_url(url)  # ALLOWED_HOSTS check happens upstream?
    response = requests.get(
        url,
        verify=False,
        timeout=10,
    )
    return response.json()
`
  const files = (uploader: string) => ({
    'projects/urls.py': urls,
    'projects/api.py': views,
    'data_import/__init__.py': '',
    'data_import/functions.py': functions,
    'data_import/uploader.py': uploader,
  })

  it('the CBV record binds the concrete create() method, falling back to the wrapper only alone', () => {
    const rec = {
      method: 'ALL',
      pathTemplate: '/api/projects/:pk/import',
      framework: 'django',
      protocol: 'http',
      opKey: 'http:ALL /api/projects/:pk/import',
      sourceFile: 'projects/urls.py',
      line: urls.split('\n').findIndex(l => l.includes("path('projects/")) + 1,
      mountChain: [],
      guardChain: [],
      paramSlots: [],
    } as unknown as Parameters<typeof expandPolyglotRecord>[0]
    const createLine =
      views.split('\n').indexOf('    def create(self, request, *args, **kwargs):') + 1
    const postLine = views.split('\n').indexOf('    def post(self, *args, **kwargs):') + 1
    const both = expandPolyglotRecord(rec, new Map(Object.entries(files(vulnUploader))))
    assert.deepEqual(
      both.map(x => [x.method, x.handler?.line]),
      [['POST', createLine]],
    )
    const wrapperOnly = views.replace(/\n {4}def create[\s\S]*$/, '\n')
    const alone = expandPolyglotRecord(
      rec,
      new Map(Object.entries({ ...files(vulnUploader), 'projects/api.py': wrapperOnly })),
    )
    assert.deepEqual(
      alone.map(x => [x.method, x.handler?.line]),
      [['POST', postLine]],
    )
  })
})
