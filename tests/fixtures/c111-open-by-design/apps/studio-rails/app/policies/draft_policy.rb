class DraftPolicy < ApplicationPolicy
  def show?
    record.workspace_id == user.workspace_id || record.collaborator_ids.include?(user.id)
  end

  def update?
    record.workspace_id == user.workspace_id
  end
end
