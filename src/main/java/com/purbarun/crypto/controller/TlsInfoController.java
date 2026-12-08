package com.purbarun.crypto.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

// FIX VP-08: Exposes live TLS connection details so the HTTP vs HTTPS difference
// is directly observable in the browser -- no curl or Wireshark needed.
@Tag(name = "TLS Info", description = "Live connection security details -- observe HTTP vs HTTPS")
@RestController
@RequestMapping("/tls")
public class TlsInfoController {

    @Operation(
        summary = "Show TLS connection details",
        description = """
            Returns the security properties of the current HTTPS connection.

            - **scheme**: always "https" (HTTP requests are redirected to this port before reaching this endpoint)
            - **isSecure**: always true here
            - **cipherSuite**: the negotiated TLS cipher (e.g. TLS_AES_256_GCM_SHA384)
            - **keySize**: encryption key size in bits (e.g. 256)

            To see what plain HTTP looks like, try: curl -v http://localhost:8080/tls/info
            You will receive a 301 redirect to https://localhost:8443/tls/info instead of a response body.
            """
    )
    @GetMapping("/info")
    public ResponseEntity<Map<String, Object>> info(HttpServletRequest request) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("scheme",      request.getScheme());
        result.put("isSecure",    request.isSecure());
        result.put("cipherSuite", request.getAttribute("jakarta.servlet.request.cipher_suite"));
        result.put("keySize",     request.getAttribute("jakarta.servlet.request.key_size"));
        result.put("note",        "Traffic is encrypted -- data in transit is protected (A02 compliant)");
        return ResponseEntity.ok(result);
    }
}
