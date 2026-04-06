package com.example.auth_api.controller;

import com.example.auth_api.dto.response.UserResponse;
import com.example.auth_api.entity.User;
import com.example.auth_api.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.stream.Collectors;

@Slf4j
@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    private final UserRepository userRepository;

    // GET /api/users/me
    // Returns the currently logged-in user's profile
    // @AuthenticationPrincipal injects the UserDetails of whoever
    // sent this request — Spring Security resolves this from the JWT
    // Requires: valid JWT token (any role)
    @GetMapping("/me")
    public ResponseEntity<UserResponse> getCurrentUser(
            @AuthenticationPrincipal UserDetails userDetails) {

        log.debug("Fetching profile for: {}", userDetails.getUsername());

        User user = userRepository
                .findByUsername(userDetails.getUsername())
                .orElseThrow(() ->
                        new RuntimeException("User not found"));

        List<String> roles = user.getRoles()
                .stream()
                .map(role -> role.getName().name())
                .collect(Collectors.toList());

        return ResponseEntity.ok(new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.isEnabled(),
                user.getCreatedAt(),
                roles
        ));
    }

    // GET /api/users
    // Returns ALL users — ADMIN only
    // @PreAuthorize checks the role BEFORE the method runs
    // If user doesn't have ROLE_ADMIN → 403 Forbidden automatically
    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<UserResponse>> getAllUsers() {

        log.debug("Admin fetching all users");

        List<UserResponse> users = userRepository.findAll()
                .stream()
                .map(user -> new UserResponse(
                        user.getId(),
                        user.getUsername(),
                        user.getEmail(),
                        user.isEnabled(),
                        user.getCreatedAt(),
                        user.getRoles().stream()
                                .map(role -> role.getName().name())
                                .collect(Collectors.toList())
                ))
                .collect(Collectors.toList());

        return ResponseEntity.ok(users);
    }
}
