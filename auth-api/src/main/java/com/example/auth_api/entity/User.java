package com.example.auth_api.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

@Data
@NoArgsConstructor
@Entity
@Table(
    name = "users",
    // Database-level uniqueness constraints
    // if you try to insert a duplicate username or email,
    // MySQL rejects it before it even reaches Java
    uniqueConstraints = {
        @UniqueConstraint(columnNames = "username"),
        @UniqueConstraint(columnNames = "email")
        }
)
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // length = 50 means VARCHAR(50) in MySQL
    @Column(nullable = false, length = 50)
    private String username;

    @Column(nullable = false, length = 100)
    private String email;

    // This will ALWAYS store a BCrypt has - NEVER  plain text password
    // Example of what gets stored: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
    @Column(nullable = false)
    private String password;

    // Allows admins to disable accounts without deleting them
    @Column(nullable = false)
    private Boolean enabled = true;

    @Column(name = "created_at", updatable = false)
    private LocalDateTime createdAt;

    // RELATIONSHIP EXPLANATION:
    // One user can have MANY roles (e.g. both ROLE_USER and ROLE_ADMIN)
    // One role can belong to MANY users
    // This is a Many-to-Many relationship
    //
     // Hibernate will automatically create a third "join table" called
    // "user_roles" with two columns: user_id and role_id
    // You never create this table yourself
    //
     // FetchType.EAGER = when we load a User, load their roles immediately
    // (as opposed to LAZY which loads roles only when you access them)
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    private Set<Role> roles = new HashSet<>();

    // This method runs automatically BEFORE the entity is first saved to DB
    // It sets createdAt so we never forget to set it manually
    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }

    // Convenience constructor used in AuthService when creating a new user
    // We don't set id (DB handles it) or createdAt (@PrePersist handles it)
    public User(String username, String email, String password){
        this.username = username;
        this.email = email;
        this.password = password;
    }
}
