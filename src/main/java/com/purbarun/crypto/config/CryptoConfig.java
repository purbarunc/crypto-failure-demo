package com.purbarun.crypto.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class CryptoConfig {

    // FIX VP-01, VP-02: BCrypt encoder as a shared Spring bean.
    //   - Cost 12 => 2^12 = 4096 iterations per hash (~250ms on modern hardware)
    //   - Salt is generated internally per encode() call -- no salt handling needed here
    //   - Exposed as the PasswordEncoder interface so the algorithm can be swapped
    //     (e.g., Argon2PasswordEncoder) without touching PasswordService.
    //   - Tests can override this bean with BCryptPasswordEncoder(4) for speed.
    private static final int BCRYPT_COST = 12;

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(BCRYPT_COST);
    }
}
