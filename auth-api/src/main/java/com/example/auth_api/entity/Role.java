package com.example.auth_api.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

// @Data is from Lombok - it automatically generates:
// getters, setters, toString(), equals(), hashCode()
// Without Lombok you'd write ~60 lines of boilerplate by hand
@Data

// JPA (the persistence standard) requires every entity to have
// a no-argument constructor. Lombok generates it for us.
@NoArgsConstructor
@Entity

// The actual table name in MySQL will be "roles"
@Table(name = "roles")
public class Role {

    // @Id = this field is the Primary Key of the table
    // @GeneratedValue = MySQL auto-increments it (1, 2, 3, 4....)
    // You never set the id manually - the DB handles it
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Store the enum value as its text name ("ROLE_USER", "ROEL_ADMIN")
    // not as a number (0, 1) - text is readable in the DB
    @Enumerated(EnumType.STRING)

    // This column cannot be null AND must be unique -
    // you can't have two rows with the same role name
    @Column(nullable = false, unique = true)
    private ERole name;

    // An enum is a fixed list of allowed values
    // This prevents typos like "ADIMIN" or "admin" - only these two values exist
    public enum ERole {
        ROLE_USER,
        ROLE_ADMIN
    }
}
