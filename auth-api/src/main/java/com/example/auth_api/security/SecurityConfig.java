package com.example.auth_api.security;

import com.example.auth_api.service.UserDetailsServiceImpl;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

// @Configuration — this class produces Spring beans via @Bean methods
@Configuration

// @EnableWebSecurity — activates Spring Security for web requests
@EnableWebSecurity

// @EnableMethodSecurity — allows us to use @PreAuthorize("hasRole('ADMIN')")
// on individual controller methods for role-based access control
@EnableMethodSecurity

@RequiredArgsConstructor
public class SecurityConfig {

    private final UserDetailsServiceImpl userDetailsService;
    private final JwtAuthFilter jwtAuthFilter;

    // ── BEAN 1: Password Encoder ──────────────────────────────────────────
    // BCrypt is the industry standard for password hashing
    // The number 10 is the "strength" — how many hashing rounds
    // Higher = more secure but slower. 10 is the standard balance.
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(10);
    }

    // ── BEAN 2: Authentication Provider ──────────────────────────────────
    // This wires together:
    // - HOW to load users (our UserDetailsServiceImpl → MySQL)
    // - HOW to verify passwords (BCryptPasswordEncoder)
    // Spring Security uses this during the login process
    @Bean
    public DaoAuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    // ── BEAN 3: Authentication Manager ───────────────────────────────────
    // The AuthenticationManager is the entry point for authentication
    // Our AuthService calls authenticationManager.authenticate(...)
    // which triggers the DaoAuthenticationProvider above
    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    // ── BEAN 4: Security Filter Chain ────────────────────────────────────
    // This is the heart of security config — the rules for every request
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
                // Disable CSRF — not needed for stateless REST APIs
                // CSRF protection is for browser-based form submissions
                // Our API clients (Postman, mobile apps) don't need it
                .csrf(AbstractHttpConfigurer::disable)

                // Session management — STATELESS means Spring Security
                // will NEVER create an HTTP session. Each request must
                // carry its own JWT. This is the correct approach for REST APIs.
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                // ── ROUTE AUTHORIZATION RULES ─────────────────────────────
                .authorizeHttpRequests(auth -> auth

                        // PUBLIC routes — no token needed
                        // Anyone can hit register and login
                        .requestMatchers("/api/auth/**").permitAll()

                        // ADMIN only — only users with ROLE_ADMIN can access
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")

                        // ALL other routes require a valid JWT token
                        // If no token or invalid token → 401 Unauthorized
                        .anyRequest().authenticated()
                )

                // Register our DaoAuthenticationProvider
                .authenticationProvider(authenticationProvider())

                // Add our JWT filter BEFORE Spring's built-in
                // UsernamePasswordAuthenticationFilter
                // This means JWT validation happens first on every request
                .addFilterBefore(
                        jwtAuthFilter,
                        UsernamePasswordAuthenticationFilter.class
                );

        return http.build();
    }
}
