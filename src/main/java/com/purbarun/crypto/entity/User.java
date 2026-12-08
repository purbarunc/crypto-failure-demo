package com.purbarun.crypto.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String username;

    // FIX VP-01, VP-02: BCrypt with cost 12 -- slow by design, unique salt per user
    // Format: $2a$12$<22-char-salt><31-char-hash>
    private String passwordHash;

    // FIX VP-03: AES-256-GCM encrypted -- format: base64(iv):base64(ciphertext+authTag)
    private String encryptedCard;

    public User() {}

    public Long getId() { return id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }

    public String getEncryptedCard() { return encryptedCard; }
    public void setEncryptedCard(String encryptedCard) { this.encryptedCard = encryptedCard; }
}
