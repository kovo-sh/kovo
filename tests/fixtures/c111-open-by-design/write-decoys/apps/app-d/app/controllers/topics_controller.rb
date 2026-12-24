class TopicsController < ApplicationController
  before_action :set_topic

  def show
    render json: @topic
  end

  def replies
    reply = @topic.replies.create!(author: current_user, text: params.require(:text))
    render json: reply.slice(:id, :topic_id, :text), status: :created
  end

  private

  def set_topic
    @topic = Topic.visible_to(current_user).find(params[:id])
  end
end
