package com.purbarun.crypto.service;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class PasswordService {

    // FIX VP-01, VP-02: Encoder injected from CryptoConfig -- a shared singleton.
    //                   BCrypt generates a unique cryptographically random salt per encode()
    //                   call, so two users with the same password get different hashes.
    //                   Output format: $2a$12$<22-char-salt><31-char-hash>
    private final PasswordEncoder encoder;

    public PasswordService(PasswordEncoder encoder) {
        this.encoder = encoder;
    }

    public String hash(String password) {
        return encoder.encode(password);
    }

    public boolean verify(String rawPassword, String storedHash) {
        return encoder.matches(rawPassword, storedHash);
    }

    // FIX VP-07: Detect legacy MD5 hashes at login time for live migration.
    //            MD5 hex is always exactly 32 lowercase hex characters.
    //            BCrypt hashes always start with $2a$ -- never 32-char hex.
    public boolean isLegacyMd5(String storedHash) {
        return storedHash != null && storedHash.matches("[a-f0-9]{32}");
    }
}
