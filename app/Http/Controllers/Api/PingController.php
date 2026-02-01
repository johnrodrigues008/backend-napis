<?php

namespace App\Http\Controllers\Api;

use Illuminate\Http\JsonResponse;
use OpenApi\Attributes as OA;

final class PingController
{
    public function __invoke(): JsonResponse
    {
        return response()->json(['ok' => true]);
    }
}

