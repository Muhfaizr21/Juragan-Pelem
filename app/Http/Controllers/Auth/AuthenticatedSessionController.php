<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\View\View;
use App\Models\Pengguna; // Pastikan model Pengguna digunakan
use App\Models\User;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class AuthenticatedSessionController extends Controller
{
    /**
     * Tampilkan halaman login.
     */
    public function create(): View
    {
        return view('auth.login');
    }

    /**
     * Proses login.
     */
    public function store(Request $request): RedirectResponse
    {
        $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required'],
            'g-recaptcha-response' => ['required'],
        ], [
            'g-recaptcha-response.required' => 'Verifikasi keamanan (Captcha) wajib diselesaikan.',
        ]);

        // Verifikasi ke server Google reCAPTCHA
        $secretKey = config('services.recaptcha.secret_key');
        if (!empty($secretKey)) {
            try {
                $recaptchaResponse = Http::asForm()->post('https://www.google.com/recaptcha/api/siteverify', [
                    'secret' => $secretKey,
                    'response' => $request->input('g-recaptcha-response'),
                    'remoteip' => $request->ip(),
                ]);

                if (!$recaptchaResponse->successful() || !($recaptchaResponse->json('success') ?? false)) {
                    Log::warning('reCAPTCHA verification failed for web login', [
                        'ip' => $request->ip(),
                        'email' => $request->email,
                        'response' => $recaptchaResponse->json(),
                    ]);

                    return back()->withErrors([
                        'g-recaptcha-response' => 'Verifikasi Captcha tidak valid atau telah kadaluarsa. Silakan ulangi verifikasi.',
                    ])->onlyInput('email');
                }
            } catch (\Exception $e) {
                Log::error('reCAPTCHA connection error: ' . $e->getMessage());
            }
        }

        $user = User::where('email', $request->email)->first();

        if (!$user) {
            return back()->withErrors([
                'email' => 'Email yang Anda masukkan salah.',
            ])->onlyInput('email');
        }

        if (!Hash::check($request->password, $user->password)) {
            return back()->withErrors([
                'password' => 'Kata sandi yang Anda masukkan salah.',
            ])->onlyInput('email');
        }

        Auth::login($user, $request->boolean('remember'));

        $request->session()->regenerate();

        $role = $user->role;

        switch ($role) {
            case 'admin':
                return redirect()->route('admin.dashboard');
            case 'penjual':
                return redirect()->route('penjual.dashboard');
            case 'pembeli':
                return redirect()->route('pembeli.dashboard');
            default:
                abort(403, 'Role tidak dikenal.');
        }
    }

    /**
     * Logout.
     */
    public function destroy(Request $request): RedirectResponse
    {
        Auth::guard('web')->logout();

        $request->session()->invalidate();

        $request->session()->regenerateToken();

        return redirect('/');
    }
}
