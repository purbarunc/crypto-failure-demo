package com.purbarun.crypto.controller;

import com.purbarun.crypto.entity.User;
import com.purbarun.crypto.repository.UserRepository;
import com.purbarun.crypto.service.JwtService;
import com.purbarun.crypto.service.PasswordService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@Tag(name = "Auth", description = "Register and login -- BCrypt hashing + expiring JWT from config")
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    record RegisterRequest(String username, String password) {}
    record LoginRequest(String username, String password) {}
    record LoginResponse(String token) {}
    record ErrorResponse(String error) {}

    private final UserRepository userRepository;
    private final PasswordService passwordService;
    private final JwtService jwtService;

    public AuthController(UserRepository userRepository,
                          PasswordService passwordService,
                          JwtService jwtService) {
        this.userRepository = userRepository;
        this.passwordService = passwordService;
        this.jwtService = jwtService;
    }

    // FIX VP-07, VP-01, VP-02: BCrypt hashed with cost 12 and a unique random salt per call
    @Operation(
        summary = "Register user",
        description = """
            Stores password using BCrypt (cost 12) with a unique salt per user.

            **What to observe in H2 console after calling this:**
            - `PASSWORD_HASH` starts with `$2a$12$` (BCrypt marker + cost factor)
            - Register two users with the same password -- the hashes are **different** (unique salt per call)
            - Paste the hash at crackstation.net -- **not found** (BCrypt hashes are never in rainbow tables)
            """
    )
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest request) {
        if (userRepository.findByUsername(request.username()).isPresent()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(new ErrorResponse("Username already exists"));
        }
        User user = new User();
        user.setUsername(request.username());
        user.setPasswordHash(passwordService.hash(request.password()));  // BCrypt
        userRepository.save(user);
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }

    // FIX VP-04, VP-05: JWT signed with env-configured secret + 1-hour expiry
    @Operation(
        summary = "Login",
        description = """
            Returns a JWT signed with a secret from environment config (not hardcoded), expiring in 1 hour.

            **What to observe at jwt.io after calling this:**
            - Payload contains an `exp` field (Unix timestamp = now + 3600 seconds)
            - The old hardcoded secret `weak-hardcoded-jwt-secret-key-32` will **fail** signature verification
            - The token is automatically rejected by the server after 1 hour
            """
    )
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        return userRepository.findByUsername(request.username())
                .filter(u -> passwordService.verify(request.password(), u.getPasswordHash()))
                .map(u -> ResponseEntity.ok((Object) new LoginResponse(jwtService.generateToken(u.getUsername()))))
                .orElse(ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(new ErrorResponse("Invalid credentials")));
    }
}
