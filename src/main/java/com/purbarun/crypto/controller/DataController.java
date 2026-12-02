package com.purbarun.crypto.controller;

import com.purbarun.crypto.entity.User;
import com.purbarun.crypto.repository.UserRepository;
import com.purbarun.crypto.service.JwtService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@Tag(name = "Data", description = "Credit card storage -- VP-03, VP-06")
@RestController
@RequestMapping("/api/data")
public class DataController {

    record CardRequest(String creditCard) {}
    record CardResponse(String username, String creditCard) {}
    record ErrorResponse(String error) {}

    private final UserRepository userRepository;
    private final JwtService jwtService;

    public DataController(UserRepository userRepository, JwtService jwtService) {
        this.userRepository = userRepository;
        this.jwtService = jwtService;
    }

    // [VP-06] BAD: credit card stored as plaintext -- anyone with DB access reads it directly
    @Operation(summary = "Store credit card [VP-03, VP-06]",
               description = "Saves the card number as plain text (VP-03, VP-06). Check H2 console after calling -- CREDIT_CARD column is fully readable.")
    @SecurityRequirement(name = "bearerAuth")
    @PostMapping("/card")
    public ResponseEntity<?> storeCard(@RequestHeader(value = "Authorization", required = false) String authHeader,
                                       @RequestBody CardRequest request) {
        User user = resolveUser(authHeader);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse("Missing or invalid Bearer token"));
        }
        user.setCreditCard(request.creditCard());   // stored as-is, no encryption
        userRepository.save(user);
        return ResponseEntity.ok().build();
    }

    @Operation(summary = "Get credit card [VP-03]",
               description = "Returns the plaintext card number from DB (VP-03). No decryption needed -- it was never encrypted.")
    @SecurityRequirement(name = "bearerAuth")
    @GetMapping("/card")
    public ResponseEntity<?> getCard(@RequestHeader(value = "Authorization", required = false) String authHeader) {
        User user = resolveUser(authHeader);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse("Missing or invalid Bearer token"));
        }
        if (user.getCreditCard() == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(new ErrorResponse("No credit card on file for this user"));
        }
        return ResponseEntity.ok(new CardResponse(user.getUsername(), user.getCreditCard()));
    }

    // Extract and validate the Bearer token; return null on any failure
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
