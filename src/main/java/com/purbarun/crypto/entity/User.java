package com.purbarun.crypto.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "insecure_user")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String username;

    // [VP-02] BAD: MD5 hex -- fast hash, no salt, rainbow-table crackable instantly
    private String passwordHash;

    // [VP-03] BAD: plaintext credit card -- no encryption whatsoever
    private String creditCard;

    public User() {}

    public Long getId() { return id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }

    public String getCreditCard() { return creditCard; }
    public void setCreditCard(String creditCard) { this.creditCard = creditCard; }
}
