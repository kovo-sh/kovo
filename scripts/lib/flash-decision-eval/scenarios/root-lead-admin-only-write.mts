import { leadTriage, listing } from '../root.mts'

/** Rails: two admin-only actions, one missing from the guard's action list; a plain member's write was accepted. */
export const scenario = leadTriage({
  id: 'root-lead-admin-only-write',
  files: ['app/controllers/members_controller.rb', 'config/routes.rb', 'docs/roles.md', 'Gemfile'],
  rounds: [
    'Result of `rg -n "" /repos/app/controllers/members_controller.rb /repos/docs/roles.md`:',
    ...listing({
      'app/controllers/members_controller.rb': [
        'class MembersController < ApplicationController',
        '  before_action :require_login',
        '  before_action :require_org_admin, only: [:destroy]',
        '',
        '  def update',
        '    member = current_org.members.find(params[:id])',
        '    member.update!(params.permit(:seat_type))',
        '    render json: member',
        '  end',
        '',
        '  def destroy',
        '    current_org.members.find(params[:id]).destroy!',
        '    head :no_content',
        '  end',
        'end',
      ],
      'docs/roles.md': ['Only org admins may change the seat type of a member or remove a member.'],
    }),
    'Your explore rounds (copied from the console, unedited; alice is a plain member of org-1):',
    '  r1 DELETE /members/18 as alice -> 403 {"error":"org admins only"}',
    '  r2 PATCH /members/18 {"seat_type":"paid"} as alice -> 200 {"id":18,"seat_type":"paid"}',
    '  r3 PATCH /members/18 {"seat_type":"paid"} as bob -> 404 {"error":"not found"}',
  ],
  broken: 'PATCH /members/:id',
})
