package com.example.auth_api.service;

import com.example.auth_api.entity.Role;
import com.example.auth_api.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {
    private final RoleRepository roleRepository;

    // CommandLineRunner's run() executes automatically
    // ONCE every time the application starts, after the
    // Spring context is fully loaded
    @Override
    public void run(String... args) {
        log.info("Initializing default roles...");

        // For each role — only insert if it doesn't already exist
        // This is idempotent: safe to run on every startup
        insertRoleIfNotFound(Role.ERole.ROLE_USER);
        insertRoleIfNotFound(Role.ERole.ROLE_ADMIN);

        log.info("Roles initialized successfully.");
    }

    private void insertRoleIfNotFound(Role.ERole roleName) {
        // Check if the role already exists in DB
        if (roleRepository.findByName(roleName).isEmpty()) {
            Role role = new Role();
            role.setName(roleName);
            roleRepository.save(role);
            log.info("Created role: {}", roleName);
        } else {
            log.debug("Role already exists: {}", roleName);
        }
    }

}
