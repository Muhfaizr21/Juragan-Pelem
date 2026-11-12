<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class AuthController extends Controller
{
    public function login(Request $request)
    {
        // Mendukung parameter 'g-recaptcha-response' maupun 'captcha_token'
        if (!$request->has('g-recaptcha-response') && $request->has('captcha_token')) {
            $request->merge(['g-recaptcha-response' => $request->input('captcha_token')]);
        }

        $validator = Validator::make($request->all(), [
            'email' => 'required|email',
            'password' => 'required|min:6',
            'g-recaptcha-response' => 'required',
        ], [
            'g-recaptcha-response.required' => 'Verifikasi Captcha wajib diisi.',
        ]);

        if ($validator->fails()) {
            return response()->json([
                'success' => false,
                'message' => 'Validasi gagal',
                'errors' => $validator->errors()
            ], 422);
        }

        // Verifikasi token Google reCAPTCHA
        $secretKey = config('services.recaptcha.secret_key');
        $token = $request->input('g-recaptcha-response');

        if (!empty($secretKey)) {
            $isVerified = false;

            // Dukungan pengujian lokal untuk Flutter Web di laptop developer
            if (app()->environment('local') && in_array($token, ['web_verified', 'dev_test_token'])) {
                $isVerified = true;
            } else {
                try {
                    $recaptchaResponse = Http::asForm()->post('https://www.google.com/recaptcha/api/siteverify', [
                        'secret' => $secretKey,
                        'response' => $token,
                        'remoteip' => $request->ip(),
                    ]);

                    $isVerified = $recaptchaResponse->successful() && ($recaptchaResponse->json('success') ?? false);

                    if (!$isVerified) {
                        Log::warning('reCAPTCHA verification failed for mobile API login', [
                            'ip' => $request->ip(),
                            'email' => $request->email,
                            'response' => $recaptchaResponse->json(),
                        ]);
                    }
                } catch (\Exception $e) {
                    Log::error('reCAPTCHA connection error during mobile API login: ' . $e->getMessage());
                }
            }

            if (!$isVerified) {
                return response()->json([
                    'success' => false,
                    'message' => 'Verifikasi Captcha tidak valid atau telah kadaluarsa',
                    'errors' => [
                        'g-recaptcha-response' => ['Verifikasi Captcha tidak valid. Silakan coba lagi.']
                    ]
                ], 422);
            }
        }

        if (Auth::attempt(['email' => $request->email, 'password' => $request->password])) {
            $user = Auth::user();
            $token = $user->createToken('auth_token')->plainTextToken;

            return response()->json([
                'success' => true,
                'message' => 'Login berhasil',
                'data' => [
                    'user' => $user,
                    'token' => $token,
                    'token_type' => 'Bearer'
                ]
            ]);
        }

        return response()->json([
            'success' => false,
            'message' => 'Email atau password salah'
        ], 401);
    }

    public function register(Request $request)
    {
        $validator = Validator::make($request->all(), [
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users,email',
            'password' => 'required|min:6|confirmed',
            'role' => 'nullable|in:penjual,pembeli',
            'no_telepon' => 'nullable|string|max:50',
        ]);

        if ($validator->fails()) {
            return response()->json([
                'success' => false,
                'message' => 'Validasi gagal',
                'errors' => $validator->errors()
            ], 422);
        }

        $role = in_array($request->role, ['penjual', 'pembeli']) ? $request->role : 'pembeli';

        $user = User::create([
            'name' => $request->name,
            'email' => $request->email,
            'password' => Hash::make($request->password),
            'role' => $role,
            'no_telepon' => $request->no_telepon,
        ]);

        $token = $user->createToken('auth_token')->plainTextToken;

        return response()->json([
            'success' => true,
            'message' => 'Registrasi berhasil',
            'data' => [
                'user' => $user,
                'token' => $token,
                'token_type' => 'Bearer'
            ]
        ], 201);
    }

    public function logout(Request $request)
    {
        $request->user()->currentAccessToken()->delete();

        return response()->json([
            'success' => true,
            'message' => 'Logout berhasil'
        ]);
    }
}