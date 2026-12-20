<?php

namespace App\Http\Controllers;

use App\Models\Ticket;

class TicketController extends Controller
{
    public function show(Ticket $ticket)
    {
        $this->authorize('view', $ticket);
        return $ticket->load('messages');
    }

    public function export(Ticket $ticket)
    {
        return response()->streamDownload(fn () => print($ticket->toTranscript()), "ticket-{$ticket->id}.txt");
    }

    public function destroy(Ticket $ticket)
    {
        $this->authorize('view', $ticket);
        $ticket->delete();
        return response()->noContent();
    }
}
