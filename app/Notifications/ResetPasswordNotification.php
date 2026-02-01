<?php

namespace App\Notifications;

use Illuminate\Auth\Notifications\ResetPassword as BaseResetPassword;

/**
 * Notificação de reset de senha para API.
 *
 * Evita depender da rota nomeada "password.reset" (que não existe neste projeto),
 * gerando a URL a partir de APP_URL.
 */
final class ResetPasswordNotification extends BaseResetPassword
{
    protected function resetUrl($notifiable): string
    {
        $baseUrl = rtrim((string) config('app.url'), '/');

        $query = http_build_query([
            'token' => $this->token,
            'email' => $notifiable->getEmailForPasswordReset(),
        ]);

        // Ajuste o path conforme a sua tela de frontend, se existir.
        return "{$baseUrl}/reset-password?{$query}";
    }
}

