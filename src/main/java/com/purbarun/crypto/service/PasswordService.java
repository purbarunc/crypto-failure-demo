package com.purbarun.crypto.service;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

@Service
public class PasswordService {

    // [VP-01] BAD: MD5 is a fast, general-purpose hash -- not designed for passwords.
    //         No salt means two users with the same password get the same hash.
    //         A rainbow table (pre-computed MD5 lookup) cracks common passwords in <1 second.
    public String hash(String password) {
        try {
            byte[] digest = MessageDigest.getInstance("MD5")
                    .digest(password.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("MD5 algorithm not available", e);
        }
    }

    public boolean verify(String rawPassword, String storedHash) {
        return hash(rawPassword).equals(storedHash);
    }
}
