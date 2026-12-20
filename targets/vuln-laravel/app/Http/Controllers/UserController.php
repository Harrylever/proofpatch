<?php

// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController
{
    /** GET /api/users/search?username=...: the parameter is concatenated into raw SQL. */
    public function search(Request $request)
    {
        $username = $request->query('username', '');
        $rows = DB::select("SELECT id, username, role FROM users WHERE username = '" . $username . "'");

        return response()->json(['users' => $rows]);
    }

    /** POST /api/ping {"host": "..."}: the host is interpolated into a shell command. */
    public function ping(Request $request)
    {
        $host = $request->input('host', 'localhost');
        $output = shell_exec('echo pinging ' . $host);

        return response()->json(['output' => $output]);
    }
}
