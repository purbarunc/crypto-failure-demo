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

@Tag(name = "Auth", description = "Register and login -- VP-01, VP-04, VP-05, VP-07")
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

    // [VP-07] BAD: password is hashed with MD5 before storage
    @Operation(summary = "Register user [VP-07]",
               description = "Stores password as MD5 hex (VP-01, VP-02). Check H2 console after calling this.")
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest request) {
        if (userRepository.findByUsername(request.username()).isPresent()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(new ErrorResponse("Username already exists"));
        }
        User user = new User();
        user.setUsername(request.username());
        user.setPasswordHash(passwordService.hash(request.password()));  // MD5
        userRepository.save(user);
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }

    // BAD: returns a JWT signed with a hardcoded weak key, no expiry
    @Operation(summary = "Login [VP-04, VP-05]",
               description = "Returns a JWT signed with a hardcoded secret (VP-04) and no expiry (VP-05). Paste the token at jwt.io and verify with 'weak-hardcoded-jwt-secret-key-32'.")
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        return userRepository.findByUsername(request.username())
                .filter(u -> passwordService.verify(request.password(), u.getPasswordHash()))
                .map(u -> ResponseEntity.ok((Object) new LoginResponse(jwtService.generateToken(u.getUsername()))))
                .orElse(ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(new ErrorResponse("Invalid credentials")));
    }
}
