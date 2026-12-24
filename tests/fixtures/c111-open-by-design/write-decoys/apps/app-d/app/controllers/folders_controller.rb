class FoldersController < ApplicationController
  def show
    render json: current_user.org.folders.find(params[:id])
  end

  def update
    current_user.org.folders.where(id: params[:id]).update_all(name: params.require(:name))
    head :ok
  end
end
