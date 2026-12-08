package com.purbarun.crypto.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    private static final String BEARER_SCHEME = "bearerAuth";

    @Bean
    OpenAPI openAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("OWASP A02 -- Cryptographic Failures Demo")
                        .description("""
                                OWASP A02 -- Cryptographic Failures remediated demo (Spring Boot 4.2, Java 25).
                                
                                All seven vulnerabilities from Phase 1 are fixed in this codebase.
                                
                                | Fix | What changed |
                                |---|---|
                                | VP-01, VP-02, VP-07 | BCrypt (cost 12) replaces MD5 -- slow, salted, unique per user |
                                | VP-03, VP-06 | AES-256-GCM encryption before DB write -- unreadable without the key |
                                | VP-04 | JWT secret from `JWT_SECRET` env var -- not in source code |
                                | VP-05 | JWT expires in 1 hour |
                                
                                **Flow:** `POST /api/auth/register` → `POST /api/auth/login` → Authorize (paste token) → `POST /api/data/card` → Check H2 console
                                
                                **H2 Console:** [http://localhost:8080/h2-console](http://localhost:8080/h2-console)  JDBC URL: `jdbc:h2:mem:cryptodb`
                                """)
                        .version("1.0.0"))
                // Register the Bearer token security scheme
                .components(new Components()
                        .addSecuritySchemes(BEARER_SCHEME, new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT")
                                .description("Paste the JWT token returned by POST /api/auth/login")))
                // Apply it globally so all endpoints show the lock icon
                .addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME));
    }
}
