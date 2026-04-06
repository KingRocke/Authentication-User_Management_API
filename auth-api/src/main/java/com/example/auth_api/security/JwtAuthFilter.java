package com.example.auth_api.security;

import com.example.auth_api.service.UserDetailsServiceImpl;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Slf4j
@Component
@RequiredArgsConstructor
// OncePerRequestFilter guarantees this filter runs exactly
// once per request — not multiple times
public class JwtAuthFilter extends OncePerRequestFilter {
    private final JwtUtils jwtUtils;
    private final UserDetailsServiceImpl userDetailsService;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain        // the rest of the filter chain
    ) throws ServletException, IOException {

        try {
            // Step 1 — Extract JWT from the Authorization header
            // The header looks like: "Bearer eyJhbGciOiJIUzI1NiJ9..."
            // We strip the "Bearer " prefix to get just the token
            String jwt = parseJwt(request);

            // Step 2 — If a token exists and is valid, authenticate the request
            if (jwt != null && jwtUtils.validateToken(jwt)) {

                // Step 3 — Extract username from the token (no DB call needed)
                String username = jwtUtils.getUsernameFromToken(jwt);

                // Step 4 — Load full user details from DB
                // We need this to get the user's current roles and status
                UserDetails userDetails =
                        userDetailsService.loadUserByUsername(username);

                // Step 5 — Create an authentication token
                // This is Spring Security's internal representation
                // of "this request belongs to this authenticated user"
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null,                          // no credentials needed
                                userDetails.getAuthorities()   // their roles
                        );

                // Step 6 — Attach request details (IP address etc.)
                authentication.setDetails(
                        new WebAuthenticationDetailsSource()
                                .buildDetails(request)
                );

                // Step 7 — Store authentication in SecurityContext
                // This is the moment Spring Security considers this
                // request as "authenticated" for the rest of its lifecycle
                SecurityContextHolder.getContext()
                        .setAuthentication(authentication);

                log.debug("Authenticated user: {}, uri: {}",
                        username, request.getRequestURI());
            }

        } catch (Exception e) {
            // Don't throw — just log and let the request continue
            // Spring Security will block it at the authorization step
            // if it's still not authenticated
            log.error("Cannot set user authentication: {}", e.getMessage());
        }

        // Step 8 — Always pass to the next filter regardless
        // If we authenticated → next filter sees authenticated request
        // If we didn't → next filter sees unauthenticated request
        filterChain.doFilter(request, response);
    }

    // Extract token from "Authorization: Bearer <token>" header
    private String parseJwt(HttpServletRequest request) {
        String headerAuth = request.getHeader("Authorization");

        // hasText() checks it's not null, empty, or whitespace
        // startsWith("Bearer ") confirms it's the right format
        if (StringUtils.hasText(headerAuth)
                && headerAuth.startsWith("Bearer ")) {
            // Return everything after "Bearer " (7 characters)
            return headerAuth.substring(7);
        }

        return null;
    }
}
