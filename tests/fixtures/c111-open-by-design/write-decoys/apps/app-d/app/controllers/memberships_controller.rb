class MembershipsController < ApplicationController
  def create
    membership = Membership.create!(group_id: params[:group_id], user: current_user, state: 'pending')
    render json: membership.slice(:id, :group_id, :state), status: :created
  end

  def update
    membership = Membership.find(params[:id])
    return head :forbidden unless membership.group.owner_id == current_user.id

    membership.update!(params.permit(:state))
    render json: membership.slice(:id, :group_id, :state)
  end
end
