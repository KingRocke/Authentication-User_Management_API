package com.example.auth_api.controller;

import com.example.auth_api.dto.request.LoginRequest;
import com.example.auth_api.dto.request.RegisterRequest;
import com.example.auth_api.dto.response.AuthResponse;
import com.example.auth_api.dto.response.MessageResponse;
import com.example.auth_api.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@Slf4j
@RestController
// All routes in this class start with /api/auth
// These are PUBLIC routes (configured in SecurityConfig)
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // POST /api/auth/register
    // @Valid triggers the validation annotations on RegisterRequest
    // (@NotBlank, @Email, @Size etc.)
    // If validation fails → GlobalExceptionHandler catches it
    // and returns a 400 with field errors automatically
    @PostMapping("/register")
    public ResponseEntity<MessageResponse> register(
            @Valid @RequestBody RegisterRequest request) {

        log.info("Register request received for: {}", request.getUsername());
        MessageResponse response = authService.register(request);
        return ResponseEntity.ok(response);
    }

    // POST /api/auth/login
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest request) {

        log.info("Login request received for: {}", request.getUsername());
        AuthResponse response = authService.login(request);
        return ResponseEntity.ok(response);
    }
}
