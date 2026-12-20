<?php

namespace App\Policies;

use App\Models\Ticket;
use App\Models\User;

class TicketPolicy
{
    public function view(User $user, Ticket $ticket): bool
    {
        if ($ticket->team_id === $user->team_id) {
            return true;
        }
        return $ticket->ccUsers()->whereKey($user->id)->exists();
    }
}
