class GroupsController < ApplicationController
  def show
    render json: current_user.org.groups.find(params[:id])
  end
end
