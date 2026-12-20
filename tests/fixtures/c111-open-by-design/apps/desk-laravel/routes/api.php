<?php

use App\Http\Controllers\TicketController;
use App\Models\Agent;
use App\Models\KbCategory;
use App\Models\Macro;
use App\Models\SlaBreach;
use App\Models\TicketLink;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/api/queue-health', fn () => ['backlogHigh' => cache('queue.backlog_high', false)]);

    Route::get('/api/agents', function (Request $request) {
        if ($request->filled('handle')) {
            return ['ids' => Agent::where('handle', $request->query('handle'))->pluck('id')];
        }
        Gate::authorize('admin');
        return Agent::select('id', 'handle', 'email', 'hourly_rate')->get();
    });

    Route::get('/api/kb/categories', fn () => KbCategory::published()->get(['id', 'name']));

    Route::get('/api/tickets/{ticket}', [TicketController::class, 'show']);

    Route::get('/api/ticket-links/{token}', function (string $token) {
        $link = TicketLink::active()->where('token', $token)->firstOrFail();
        return $link->ticket->only(['id', 'subject', 'status']);
    });

    Route::get('/api/sla-breaches', fn (Request $request) => SlaBreach::forTeam($request->user()->team_id)->get())
        ->middleware('role:admin,supervisor');

    Route::get('/api/users/{user}/shifts', fn (Request $request) => $request->user()->shifts()->get());

    // ->middleware('role:admin') — macros are admin-only.
    Route::get('/api/macros', fn (Request $request) => Macro::forTeam($request->user()->team_id)->get());

    Route::get('/api/tickets/{ticket}/export', [TicketController::class, 'export']);
});
