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
                                **Phase 1 (current):** Demonstrates real cryptographic failures in a Spring Boot app.
                                
                                | VP | Vulnerability | Location |
                                |---|---|---|
                                | VP-01 | MD5 used for password hashing | `PasswordService` |
                                | VP-02 | Unsalted hash stored in DB | `User.passwordHash` |
                                | VP-03 | Credit card stored in plaintext | `User.creditCard` |
                                | VP-04 | JWT secret hardcoded in source | `JwtService.SECRET` |
                                | VP-05 | JWT has no expiry | `JwtService.generateToken()` |
                                | VP-06 | Card written to DB without encryption | `DataController` |
                                | VP-07 | MD5 triggered at registration | `AuthController` |
                                
                                **Flow:** Register → Login (copy the token) → Authorize (paste token above) → Store card → Check H2 console.
                                
                                **H2 Console:** [http://localhost:8080/h2-console](http://localhost:8080/h2-console)
                                JDBC URL: `jdbc:h2:mem:cryptodb`
                                """)
                        .version("Phase 1"))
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
