<?php

// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::get('/users/search', [UserController::class, 'search']);
Route::post('/ping', [UserController::class, 'ping']);
