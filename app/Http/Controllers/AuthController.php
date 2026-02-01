<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Password;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Database\QueryException;
use Illuminate\Support\Str;
use OpenApi\Attributes as OA;

class AuthController extends Controller
{
    private function respondWithToken(string $token, ?User $user = null)
    {
        $ttlSeconds = auth('api')->factory()->getTTL() * 60;

        return response()->json([
            'token' => $token,
            'token_type' => 'bearer',
            'expires_in' => $ttlSeconds,
            'user' => $user ?? auth('api')->user(),
        ]);
    }

    #[OA\Post(
        path: '/api/register',
        summary: 'Criar conta (register)',
        tags: ['Auth'],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(
                required: ['name', 'email', 'password', 'password_confirmation'],
                properties: [
                    new OA\Property(property: 'name', type: 'string', example: 'João'),
                    new OA\Property(property: 'email', type: 'string', format: 'email', example: 'joao@example.com'),
                    new OA\Property(property: 'password', type: 'string', format: 'password', example: 'secret1234'),
                    new OA\Property(property: 'password_confirmation', type: 'string', format: 'password', example: 'secret1234'),
                ]
            )
        ),
        responses: [
            new OA\Response(
                response: 201,
                description: 'Usuário criado e token emitido',
                content: new OA\JsonContent(
                    properties: [
                        new OA\Property(property: 'token', type: 'string'),
                        new OA\Property(property: 'token_type', type: 'string', example: 'bearer'),
                        new OA\Property(property: 'expires_in', type: 'integer', example: 3600),
                        new OA\Property(property: 'user', type: 'object'),
                    ]
                )
            ),
            new OA\Response(
                response: 409,
                description: 'Usuário já foi criado',
                content: new OA\JsonContent(
                    properties: [
                        new OA\Property(property: 'message', type: 'string', example: 'Usuário já foi criado'),
                    ]
                )
            ),
        ]
    )]
    public function register(Request $request)
    {
        $request->validate([
            'name' => 'required|string',
            'email' => 'required|string|email',
            'password' => 'required|string|min:8|confirmed',
        ]);

        $existingUser = User::where('email', $request->email)->first();
        if ($existingUser) {
            return response()->json([
                'message' => 'Usuário já foi criado',
            ], 409);
        }

        try {
            $user = User::create([
                'name' => $request->name,
                'email' => $request->email,
                // O Model já usa cast "hashed" para password
                'password' => $request->password,
            ]);
        } catch (QueryException $e) {
            // Em caso de concorrência, o banco pode acusar violação de UNIQUE (Postgres: 23505)
            if (($e->errorInfo[0] ?? null) === '23505') {
                return response()->json([
                    'message' => 'Usuário já foi criado',
                ], 409);
            }

            throw $e;
        }

        $token = auth('api')->login($user);
        return $this->respondWithToken($token, $user)->setStatusCode(201);
    }

    #[OA\Post(
        path: '/api/login',
        summary: 'Login (JWT)',
        tags: ['Auth'],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(
                required: ['email', 'password'],
                properties: [
                    new OA\Property(property: 'email', type: 'string', format: 'email', example: 'joao@example.com'),
                    new OA\Property(property: 'password', type: 'string', format: 'password', example: 'secret1234'),
                ]
            )
        ),
        responses: [
            new OA\Response(response: 200, description: 'Token emitido', content: new OA\JsonContent()),
            new OA\Response(response: 401, description: 'Credenciais inválidas', content: new OA\JsonContent()),
        ]
    )]
    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
            'password' => 'required|string',
        ]);

        $credentials = $request->only(['email', 'password']);

        if (! $token = auth('api')->attempt($credentials)) {
            return response()->json([
                'error' => 'Unauthorized',
                'message' => 'Invalid credentials',
            ], 401);
        }

        return $this->respondWithToken($token);
    }

    #[OA\Post(
        path: '/api/forgot-password',
        summary: 'Solicitar reset de senha (envia link/token)',
        tags: ['Auth'],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(
                required: ['email'],
                properties: [
                    new OA\Property(property: 'email', type: 'string', format: 'email', example: 'joao@example.com'),
                ]
            )
        ),
        responses: [
            new OA\Response(response: 200, description: 'Solicitação processada', content: new OA\JsonContent()),
            new OA\Response(response: 422, description: 'Validação falhou', content: new OA\JsonContent()),
        ]
    )]
    public function forgotPassword(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
        ]);

        $status = Password::sendResetLink($request->only('email'));

        if ($status !== Password::RESET_LINK_SENT) {
            return response()->json([
                'message' => __($status),
            ], 400);
        }

        return response()->json([
            'message' => __($status),
        ]);
    }

    #[OA\Post(
        path: '/api/reset-password',
        summary: 'Resetar senha usando token',
        tags: ['Auth'],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(
                required: ['email', 'token', 'password', 'password_confirmation'],
                properties: [
                    new OA\Property(property: 'email', type: 'string', format: 'email', example: 'joao@example.com'),
                    new OA\Property(property: 'token', type: 'string', example: '...'),
                    new OA\Property(property: 'password', type: 'string', format: 'password', example: 'newsecret1234'),
                    new OA\Property(property: 'password_confirmation', type: 'string', format: 'password', example: 'newsecret1234'),
                ]
            )
        ),
        responses: [
            new OA\Response(response: 200, description: 'Senha alterada', content: new OA\JsonContent()),
            new OA\Response(response: 400, description: 'Token inválido/expirado', content: new OA\JsonContent()),
            new OA\Response(response: 422, description: 'Validação falhou', content: new OA\JsonContent()),
        ]
    )]
    public function resetPassword(Request $request)
    {
        $request->validate([
            'token' => 'required|string',
            'email' => 'required|email',
            'password' => 'required|string|min:8|confirmed',
        ]);

        $status = Password::reset(
            $request->only('email', 'password', 'password_confirmation', 'token'),
            function (User $user, string $password): void {
                $user->forceFill([
                    // O Model já usa cast "hashed" para password
                    'password' => $password,
                    'remember_token' => Str::random(60),
                ])->save();

                event(new PasswordReset($user));
            }
        );

        if ($status !== Password::PASSWORD_RESET) {
            return response()->json([
                'message' => __($status),
            ], 400);
        }

        return response()->json([
            'message' => __($status),
        ]);
    }

    #[OA\Get(
        path: '/api/me',
        summary: 'Usuário atual (JWT)',
        tags: ['Auth'],
        security: [['bearerAuth' => []]],
        responses: [
            new OA\Response(response: 200, description: 'OK', content: new OA\JsonContent()),
            new OA\Response(response: 401, description: 'Não autenticado', content: new OA\JsonContent()),
        ]
    )]
    public function me()
    {
        return response()->json(auth('api')->user());
    }

    #[OA\Post(
        path: '/api/logout',
        summary: 'Logout (invalida token)',
        tags: ['Auth'],
        security: [['bearerAuth' => []]],
        responses: [
            new OA\Response(response: 200, description: 'OK', content: new OA\JsonContent()),
            new OA\Response(response: 401, description: 'Não autenticado', content: new OA\JsonContent()),
        ]
    )]
    public function logout()
    {
        auth('api')->logout();
        return response()->json(['message' => 'Successfully logged out']);
    }

    #[OA\Post(
        path: '/api/refresh',
        summary: 'Refresh do token',
        tags: ['Auth'],
        security: [['bearerAuth' => []]],
        responses: [
            new OA\Response(response: 200, description: 'Novo token', content: new OA\JsonContent()),
            new OA\Response(response: 401, description: 'Não autenticado', content: new OA\JsonContent()),
        ]
    )]
    public function refresh()
    {
        return $this->respondWithToken(auth('api')->refresh());
    }

}
