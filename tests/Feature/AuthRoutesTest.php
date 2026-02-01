<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Tests\TestCase;

class AuthRoutesTest extends TestCase
{
    use RefreshDatabase;

    public function test_register_creates_user_and_returns_jwt_token(): void
    {
        $payload = [
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
            'password_confirmation' => 'secret1234',
        ];

        $res = $this->postJson('/api/register', $payload);

        $res->assertStatus(201)
            ->assertJsonStructure([
                'token',
                'token_type',
                'expires_in',
                'user' => ['id', 'name', 'email'],
            ]);

        $this->assertDatabaseHas('users', ['email' => 'teste@example.com']);
        $this->assertSame(1, User::where('email', 'teste@example.com')->count());
    }

    public function test_register_is_idempotent_by_email(): void
    {
        $payload = [
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
            'password_confirmation' => 'secret1234',
        ];

        $this->postJson('/api/register', $payload)->assertStatus(201);

        $this->postJson('/api/register', $payload)
            ->assertStatus(409)
            ->assertJson([
                'message' => 'Usuário já foi criado',
            ]);

        $this->assertSame(1, User::where('email', 'teste@example.com')->count());
    }

    public function test_login_returns_token_for_valid_credentials(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $res = $this->postJson('/api/login', [
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $res->assertOk()
            ->assertJsonStructure(['token', 'token_type', 'expires_in', 'user']);

        $this->assertSame($user->email, $res->json('user.email'));
    }

    public function test_login_returns_401_for_invalid_credentials(): void
    {
        User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $this->postJson('/api/login', [
            'email' => 'teste@example.com',
            'password' => 'wrong-password',
        ])->assertStatus(401);
    }

    public function test_me_requires_auth_and_returns_current_user_when_authenticated(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $this->getJson('/api/me')->assertStatus(401);

        $token = auth('api')->login($user);

        $this->getJson('/api/me', [
            'Authorization' => "Bearer {$token}",
        ])->assertOk()->assertJson([
            'email' => 'teste@example.com',
        ]);
    }

    public function test_refresh_returns_a_new_token(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $token = auth('api')->login($user);

        $res = $this->postJson('/api/refresh', [], [
            'Authorization' => "Bearer {$token}",
        ]);

        $res->assertOk()->assertJsonStructure(['token', 'token_type', 'expires_in', 'user']);
        $this->assertNotSame($token, $res->json('token'));
    }

    public function test_logout_invalidates_token(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $token = auth('api')->login($user);

        $this->postJson('/api/logout', [], [
            'Authorization' => "Bearer {$token}",
        ])->assertOk();

        // token deve deixar de autenticar (blacklist habilitada)
        $this->getJson('/api/me', [
            'Authorization' => "Bearer {$token}",
        ])->assertStatus(401);
    }

    public function test_forgot_password_creates_reset_token_record(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $this->postJson('/api/forgot-password', [
            'email' => $user->email,
        ])->assertOk();

        $this->assertDatabaseHas('password_reset_tokens', [
            'email' => $user->email,
        ]);
    }

    public function test_reset_password_updates_password_and_allows_login(): void
    {
        $user = User::create([
            'name' => 'Teste',
            'email' => 'teste@example.com',
            'password' => 'secret1234',
        ]);

        $token = Password::broker()->createToken($user);

        $this->postJson('/api/reset-password', [
            'email' => $user->email,
            'token' => $token,
            'password' => 'newsecret1234',
            'password_confirmation' => 'newsecret1234',
        ])->assertOk();

        $user->refresh();
        $this->assertTrue(Hash::check('newsecret1234', $user->password));

        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'newsecret1234',
        ])->assertOk()->assertJsonStructure(['token']);
    }
}

