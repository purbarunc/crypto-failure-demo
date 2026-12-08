package com.purbarun.crypto.controller;

import com.purbarun.crypto.entity.User;
import com.purbarun.crypto.repository.UserRepository;
import com.purbarun.crypto.service.EncryptionService;
import com.purbarun.crypto.service.JwtService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@Tag(name = "Data", description = "Credit card storage -- AES-256-GCM encrypted")
@RestController
@RequestMapping("/api/data")
public class DataController {

    record CardRequest(String creditCard) {}
    record CardResponse(String username, String creditCard, String storedAs) {}
    record ErrorResponse(String error) {}

    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final EncryptionService encryptionService;

    public DataController(UserRepository userRepository,
                          JwtService jwtService,
                          EncryptionService encryptionService) {
        this.userRepository = userRepository;
        this.jwtService = jwtService;
        this.encryptionService = encryptionService;
    }

    // FIX VP-03, VP-06: Encrypted with AES-256-GCM before persisting
    @Operation(
        summary = "Store credit card",
        description = """
            Encrypts the card number with AES-256-GCM before saving to the database.

            **What to observe in H2 console after calling this:**
            - `ENCRYPTED_CARD` column holds `base64(iv):base64(ciphertext)` -- completely unreadable
            - Store the same card twice -- the encrypted value is **different each time** (unique random IV per call)
            - Without the AES key, the value cannot be decrypted even with full DB access
            """
    )
    @SecurityRequirement(name = "bearerAuth")
    @PostMapping("/card")
    public ResponseEntity<?> storeCard(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody CardRequest request) {
        User user = resolveUser(authHeader);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse("Missing or invalid Bearer token"));
        }
        try {
            user.setEncryptedCard(encryptionService.encrypt(request.creditCard()));
            userRepository.save(user);
            return ResponseEntity.ok().build();
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ErrorResponse("Encryption failed: " + e.getMessage()));
        }
    }

    @Operation(
        summary = "Get credit card",
        description = """
            Decrypts the card on retrieval and returns both the plaintext and the raw encrypted DB value.

            **Response fields:**
            - `creditCard` -- the decrypted card number returned only to the authenticated user
            - `storedAs` -- the raw AES-GCM blob that physically lives in the database (unreadable without the key)
            """
    )
    @SecurityRequirement(name = "bearerAuth")
    @GetMapping("/card")
    public ResponseEntity<?> getCard(
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        User user = resolveUser(authHeader);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse("Missing or invalid Bearer token"));
        }
        if (user.getEncryptedCard() == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(new ErrorResponse("No credit card on file for this user"));
        }
        try {
            String decrypted = encryptionService.decrypt(user.getEncryptedCard());
            return ResponseEntity.ok(new CardResponse(user.getUsername(), decrypted, user.getEncryptedCard()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ErrorResponse("Decryption failed: " + e.getMessage()));
        }
    }

    private User resolveUser(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) return null;
        try {
            String token = authHeader.substring(7);
            String username = jwtService.extractUsername(token);
            return userRepository.findByUsername(username).orElse(null);
        } catch (Exception e) {
            return null;
        }
    }
}
