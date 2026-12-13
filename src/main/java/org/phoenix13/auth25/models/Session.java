package org.phoenix13.auth25.models;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.ManyToOne;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;

@Entity
@Getter
@Setter
public class Session extends BaseModel {
    @Column(unique = true, nullable = false)
    private String token;
    // Many sessions per user (e.g. several devices); @OneToOne allowed only one.
    @ManyToOne(optional = false)
    private User user;
    @Column(nullable = false)
    private Instant expiresAt;
    // Stored as text so reordering the enum can't corrupt existing rows.
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private SessionStatus status;
}
