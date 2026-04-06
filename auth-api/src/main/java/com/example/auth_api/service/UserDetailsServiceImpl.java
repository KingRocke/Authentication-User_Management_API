package com.example.auth_api.service;

import com.example.auth_api.entity.User;
import com.example.auth_api.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.stream.Collectors;

// @Slf4j generates a 'log' variable automatically — used for logging
// Instead of writing: Logger log = LoggerFactory.getLogger(...)
@Slf4j

// @Service tells Spring: manage this class as a bean
// It's available for dependency injection everywhere
@Service

// @RequiredArgsConstructor — Lombok generates a constructor
// for all 'final' fields. This is the recommended way to
// inject dependencies instead of @Autowired
@RequiredArgsConstructor
public class UserDetailsServiceImpl implements UserDetailsService {
    // 'final' + @RequiredArgsConstructor = constructor injection
    // Spring sees UserRepository is needed and injects it automatically
    private final UserRepository userRepository;

    // Spring Security calls this method automatically during login
    // It receives the username the user typed in the login form/request
    @Override
    @Transactional // ensures DB session stays open during this operation
    public UserDetails loadUserByUsername(String username)
            throws UsernameNotFoundException {

        log.debug("Loading user by username: {}", username);

        // Find user in DB — if not found, throw the exception
        // Spring Security catches this and returns 401 Unauthorized
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> {
                    log.warn("User not found with username: {}", username);
                    return new UsernameNotFoundException(
                            "User not found with username: " + username
                    );
                });

        // Convert our Role entities into Spring Security's
        // GrantedAuthority objects — this is what Spring Security
        // uses internally to check permissions
        // stream() = iterate the set
        // map() = transform each Role into a SimpleGrantedAuthority
        // collect() = gather results into a List
        List<SimpleGrantedAuthority> authorities = user.getRoles()
                .stream()
                .map(role -> new SimpleGrantedAuthority(role.getName().name()))
                .collect(Collectors.toList());

        log.debug("User {} found with roles: {}", username, authorities);

        // Return Spring Security's UserDetails object
        // Spring Security uses this to verify the password and check roles
        return new org.springframework.security.core.userdetails.User(
                user.getUsername(),
                user.getPassword(),   // the BCrypt hash from DB
                user.isEnabled(),     // is account active?
                true,                 // account non-expired
                true,                 // credentials non-expired
                true,                 // account non-locked
                authorities
        );
    }

}
