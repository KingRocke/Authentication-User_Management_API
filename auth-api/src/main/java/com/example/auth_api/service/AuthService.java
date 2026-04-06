package com.example.auth_api.service;

import com.example.auth_api.dto.request.LoginRequest;
import com.example.auth_api.dto.request.RegisterRequest;
import com.example.auth_api.dto.response.AuthResponse;
import com.example.auth_api.dto.response.MessageResponse;
import com.example.auth_api.entity.Role;
import com.example.auth_api.entity.User;
import com.example.auth_api.repository.RoleRepository;
import com.example.auth_api.repository.UserRepository;
import com.example.auth_api.security.JwtUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;

    // ── REGISTER ─────────────────────────────────────────────────────────
    @Transactional
    public MessageResponse register(RegisterRequest request) {
        log.info("Registering new user: {}", request.getUsername());

        // Step 1 — Check if username already taken
        if (userRepository.existsByUsername(request.getUsername())) {
            log.warn("Username already taken: {}", request.getUsername());
            throw new RuntimeException("Username is already taken");
        }

        // Step 2 — Check if email already registered
        if (userRepository.existsByEmail(request.getEmail())) {
            log.warn("Email already in use: {}", request.getEmail());
            throw new RuntimeException("Email is already in use");
        }

        // Step 3 — Hash the password
        // passwordEncoder.encode() runs BCrypt on the plain text password
        // The result looks like: $2a$10$...
        // This is what gets stored in the DB — never the plain text
        String hashedPassword = passwordEncoder.encode(request.getPassword());

        // Step 4 — Create the User entity
        User user = new User(
                request.getUsername(),
                request.getEmail(),
                hashedPassword       // always store the hash
        );

        // Step 5 — Assign ROLE_USER by default to every new registration
        // We look up the role from DB (it must exist in the roles table)
        Role userRole = roleRepository.findByName(Role.ERole.ROLE_USER)
                .orElseThrow(() -> new RuntimeException(
                        "Error: ROLE_USER not found in database. " +
                                "Please run the app once with DataInitializer."
                ));

        Set<Role> roles = new HashSet<>();
        roles.add(userRole);
        user.setRoles(roles);

        // Step 6 — Save to database
        userRepository.save(user);
        log.info("User registered successfully: {}", request.getUsername());

        return new MessageResponse("User registered successfully!");
    }

    // ── LOGIN ─────────────────────────────────────────────────────────────
    public AuthResponse login(LoginRequest request) {
        log.info("Login attempt for user: {}", request.getUsername());

        // Step 1 — Tell Spring Security to authenticate the user
        // This internally calls loadUserByUsername() from our
        // UserDetailsServiceImpl, gets the stored BCrypt hash,
        // and uses BCrypt to verify the plain password matches
        // If it doesn't match → AuthenticationException is thrown automatically
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),  // plain username
                        request.getPassword()   // plain password (BCrypt compares internally)
                )
        );

        // Step 2 — Store authentication in Spring Security's context
        // This marks the current request as "authenticated"
        SecurityContextHolder.getContext().setAuthentication(authentication);

        // Step 3 — Generate the JWT token
        // We pass the full authentication object to JwtUtils
        String jwt = jwtUtils.generateToken(authentication);

        // Step 4 — Get the UserDetails from the authentication object
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        // Step 5 — Extract role names as a simple list of strings
        // e.g. ["ROLE_USER"] or ["ROLE_USER", "ROLE_ADMIN"]
        List<String> roles = userDetails.getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        // Step 6 — Look up email from DB (UserDetails doesn't store email)
        String email = userRepository.findByUsername(userDetails.getUsername())
                .map(User::getEmail)
                .orElse("");

        log.info("User logged in successfully: {}", request.getUsername());

        // Step 7 — Return the response with token + user info
        return new AuthResponse(jwt, userDetails.getUsername(), email, roles);
    }
}
