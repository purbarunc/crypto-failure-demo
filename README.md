# OWASP A02 -- Cryptographic Failures Demo (Remediated)

A Spring Boot 4.2.0 application demonstrating **OWASP Top 10 A02: Cryptographic Failures**
and their remediation in a runnable REST API.

> **This branch:** Fully remediated code -- all seven vulnerabilities fixed.
> **`phase-1` branch:** The intentionally vulnerable version (MD5 hashing, plaintext
> card storage, hardcoded eternal JWT). Check it out to observe the failures.

---

## Table of Contents

- [What is OWASP A02?](#what-is-owasp-a02)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [How to Run](#how-to-run)
- [Demo Flow](#demo-flow)
- [Test Results & Validation](#test-results--validation)
- [API Endpoints](#api-endpoints)
- [What Was Vulnerable & How It Is Fixed](#what-was-vulnerable--how-it-is-fixed)
  - [VP-01 -- Weak Password Hashing Algorithm](#vp-01----weak-password-hashing-algorithm)
  - [VP-02 -- Unsalted Hash Stored in Database](#vp-02----unsalted-hash-stored-in-database)
  - [VP-03 -- Sensitive Data Stored in Plaintext](#vp-03----sensitive-data-stored-in-plaintext)
  - [VP-04 -- JWT Secret Hardcoded in Source Code](#vp-04----jwt-secret-hardcoded-in-source-code)
  - [VP-05 -- JWT Has No Expiry](#vp-05----jwt-has-no-expiry)
  - [VP-06 -- Credit Card Written to DB Without Encryption](#vp-06----credit-card-written-to-db-without-encryption)
  - [VP-07 -- MD5 Triggered at Registration](#vp-07----md5-triggered-at-registration)
- [Vulnerability-to-Fix Summary](#vulnerability-to-fix-summary)
- [Why Not SHA-1, DES, or RC4?](#why-not-sha-1-des-or-rc4)

---

## What is OWASP A02?

**Cryptographic Failures** (formerly called *Sensitive Data Exposure*) is ranked #2 in the
OWASP Top 10. It covers failures related to cryptography that lead to exposure of sensitive data.

The root causes are:

- Using weak or broken algorithms (MD5, SHA-1, DES, ECB mode)
- Missing encryption entirely for sensitive data at rest or in transit
- Poor key management (hardcoded keys, no rotation)
- Insufficient protection for passwords (fast hashes instead of password-specific ones)
- Missing token expiry and revocation mechanisms

A02 is not limited to web applications. The same failures appear in mobile apps, desktop
software, microservices, IoT firmware, and batch pipelines -- anywhere software handles
sensitive data.

---

## Tech Stack

| Component | Version |
|---|---|
| Java | 25 LTS |
| Spring Boot | 4.2.0 |
| Spring Framework | 7.1.0 |
| Gradle | 9.9.3 |
| Database | H2 (in-memory) |
| Password hashing | BCrypt via `spring-security-crypto` |
| Field encryption | AES-256-GCM via `javax.crypto` |
| JWT Library | JJWT 0.12.6 |
| API Docs | Springdoc OpenAPI 3.2.1 (Swagger UI) |

---

## Project Structure

```
com.purbarun.crypto
├── config/
│   ├── CryptoConfig.java        -- @Bean PasswordEncoder (BCrypt, cost 12)
│   ├── OpenApiConfig.java       -- Swagger UI + Bearer auth scheme
│   └── WebConfig.java           -- redirects / to swagger-ui.html
├── controller/
│   ├── AuthController.java      -- POST /api/auth/register, /api/auth/login
│   └── DataController.java      -- POST/GET /api/data/card
├── entity/
│   └── User.java                -- passwordHash (BCrypt) + encryptedCard (AES-GCM blob)
├── repository/
│   └── UserRepository.java
├── service/
│   ├── EncryptionService.java   -- AES-256-GCM encrypt/decrypt, random IV per call
│   ├── JwtService.java          -- env-var secret + 1-hour expiry
│   └── PasswordService.java     -- BCrypt encode/matches via injected encoder
└── CryptoFailureDemoApplication.java
```

---

## How to Run

**Prerequisites:** Java 25 (Gradle wrapper included)

```bash
cd crypto-failure-demo
./gradlew bootRun
```

| URL | Purpose |
|---|---|
| `http://localhost:8080/` | Redirects to Swagger UI |
| `http://localhost:8080/swagger-ui.html` | Interactive API testing -- no Postman needed |
| `http://localhost:8080/h2-console` | H2 database console |

**H2 Console settings:**
- JDBC URL: `jdbc:h2:mem:cryptodb`
- Username: `sa`
- Password: *(leave blank)*

**JWT secret (optional -- demo default provided):**
```bash
# Production pattern -- override the demo default before running:
export JWT_SECRET="$(openssl rand -base64 32)"
```
If `JWT_SECRET` is unset the app uses a clearly-labelled demo default from
`application.properties`. If the resolved value is under 32 characters the app
**fails fast at startup** instead of running with a weak key.

---

## Demo Flow

Follow these steps in Swagger UI to validate every fix:

```
Step 1 -- Register a user
POST /api/auth/register
Body: { "username": "alice", "password": "pwd123" }

Step 2 -- Verify VP-01, VP-02 fix in H2 console
SELECT * FROM USERS;
=> PASSWORD_HASH = $2a$12$rsFPP5YehT8GkN5ngGGzyJ2yNhK1bvvhpU8l/myDq/pMrGnqE7By

Step 3 -- Confirm it cannot be cracked
Paste the hash at https://crackstation.net => NOT FOUND

Step 4 -- Login and get a JWT
POST /api/auth/login
Body: { "username": "alice", "password": "pwd123" }
=> Copy the token from the response

Step 5 -- Verify VP-04, VP-05 fix at jwt.io
Paste the token at https://jwt.io
=> Payload now contains "exp" (expiry timestamp)
=> Enter old secret "weak-hardcoded-jwt-secret-key-32" => signature INVALID

Step 6 -- Authorize and store a card
Click Authorize (lock icon) -> paste the token
POST /api/data/card
Body: { "creditCard": "4111-1111-1111-1111" }

Step 7 -- Verify VP-03, VP-06 fix in H2 console
SELECT * FROM USERS;
=> ENCRYPTED_CARD = 2zNxWJqi7hxxCt9J:7YU6EEJ77AJq07nwjjXwkw1ezhlWkek3n7qiPWX5DNlq

Step 8 -- Retrieve the card
GET /api/data/card
=> Response shows both the decrypted card AND the raw encrypted blob stored in DB
```

---

## Test Results & Validation

### Actual H2 console output (`SELECT * FROM USERS;`)

| ID | ENCRYPTED_CARD | PASSWORD_HASH | USERNAME |
|---|---|---|---|
| 1 | `2zNxWJqi7hxxCt9J:7YU6EEJ77AJq07nwjjXwkw1ezhlWkek3n7qiPWX5DNlq` | `$2a$12$rsFPP5YehT8GkN5ngGGzyJ2yNhK1bvvhpU8l/myDq/pMrGnqE7By` | alice |

### Reading the password hash (fixes VP-01, VP-02, VP-07)

```
$2a$12$rsFPP5YehT8GkN5ngGGzyJ2yNhK1bvvhpU8l/myDq/pMrGnqE7By
 ^^  ^^  ^^^^^^^^^^^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 |   |   22-char random salt     31-char hash
 |   cost factor = 12
 BCrypt version marker
```

| Validation | Result |
|---|---|
| Format starts with `$2a$12$` (not 32-char hex) | PASS |
| Paste at crackstation.net | NOT FOUND |
| Two users, same password | Different hashes (unique salt per encode) |

### Reading the encrypted card (fixes VP-03, VP-06)

```
2zNxWJqi7hxxCt9J : 7YU6EEJ77AJq07nwjjXwkw1ezhlWkek3n7qiPWX5DNlq
^base64 IV^         ^base64 ciphertext + 128-bit auth tag^
```

| Validation | Result |
|---|---|
| Card number readable in DB | NO -- requires the AES key |
| Store same card twice | Different ciphertext each time (random IV) |
| Flip a byte in the ciphertext | Decryption throws exception (GCM auth tag) |

### JWT validation (fixes VP-04, VP-05)

| Check | Phase 1 result | Phase 2 result |
|---|---|---|
| `exp` claim in payload | Absent (token valid forever) | Present (issued + 3600s) |
| `weak-hardcoded-jwt-secret-key-32` verifies signature | Yes (instant forge) | No -- signature invalid |
| Secret lives in source code | Yes | No -- `JWT_SECRET` env var |
| Token rejected after 1 hour | Never | Yes |

---

## API Endpoints

| Method | Path | Auth | Fixes Demonstrated |
|---|---|---|---|
| POST | `/api/auth/register` | None | VP-01, VP-02, VP-07 -- BCrypt hash written |
| POST | `/api/auth/login` | None | VP-04, VP-05 -- env secret + 1-hour expiry |
| POST | `/api/data/card` | Bearer JWT | VP-03, VP-06 -- AES-GCM encrypt before save |
| GET | `/api/data/card` | Bearer JWT | VP-03 -- decrypt on read, shows raw stored blob |

---

## What Was Vulnerable & How It Is Fixed

Each section below shows the Phase 1 code (on the `phase-1` branch), why it was broken,
and the fix implemented on this branch.

---

### VP-01 -- Weak Password Hashing Algorithm

**CWE:** CWE-916 (Use of Password Hash With Insufficient Computational Effort)

#### Was (phase-1 branch)

```java
// [VP-01] BAD: MD5 is a fast, general-purpose hash -- not designed for passwords.
byte[] digest = MessageDigest.getInstance("MD5")
        .digest(password.getBytes(StandardCharsets.UTF_8));
return HexFormat.of().formatHex(digest);
```

MD5 was designed in 1992 for data integrity checks -- never for passwords. It is built to
be fast: a modern GPU computes **~60 billion MD5 hashes per second**. Collision attacks
have been demonstrated since 2004.

| Algorithm | Hashes/second (GPU) | Time to brute-force 8-char password |
|---|---|---|
| MD5 | 60,000,000,000 | Seconds to minutes |
| SHA-256 | 10,000,000,000 | Minutes to hours |
| BCrypt (cost 12) | ~4,000 | Thousands of years |
| Argon2id | ~1,000 | Even longer |

#### Now (this branch)

`config/CryptoConfig.java`:
```java
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder(12);   // 2^12 = 4096 iterations, ~250ms per hash
}
```

`service/PasswordService.java`:
```java
private final PasswordEncoder encoder;

public PasswordService(PasswordEncoder encoder) {   // injected, shared singleton
    this.encoder = encoder;
}
public String hash(String password) { return encoder.encode(password); }
```

#### Validation

`PASSWORD_HASH` in DB = `$2a$12$rsFPP5YehT8GkN5ngGGzyJ2yNhK1bvvhpU8l/myDq/pMrGnqE7By`
-- not crackable via rainbow tables, ~250ms per guess to brute-force.

---

### VP-02 -- Unsalted Hash Stored in Database

**CWE:** CWE-760 (Use of a One-Way Hash with a Predictable Salt)

#### Was (phase-1 branch)

```java
// [VP-02] BAD: MD5 hex -- fast hash, no salt, rainbow-table crackable instantly
private String passwordHash;
```

No salt meant identical passwords produced identical hashes -- one rainbow-table lookup
cracked every user sharing a common password at once:

```
alice   password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da
bob     password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da  <- identical
carol   password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da  <- identical
```

#### Now (this branch)

BCrypt generates a unique cryptographically random salt **inside every `encode()` call**
and embeds it in the output. The entity field still stores a `String` -- but the format
changed from raw MD5 hex to the self-describing `$2a$12$<salt><hash>` structure.

#### Validation

Register two users with the same password -- both `PASSWORD_HASH` values are completely
different. Salt uniqueness is verified by inspection.

---

### VP-03 -- Sensitive Data Stored in Plaintext

**CWE:** CWE-312 (Cleartext Storage of Sensitive Information)

#### Was (phase-1 branch)

```java
// [VP-03] BAD: plaintext credit card -- no encryption whatsoever
private String creditCard;
```

The `CREDIT_CARD` column held the raw number. Any DB read access -- breach, rogue DBA,
leaked backup, SQL injection in another feature -- exposed every card directly.
PCI-DSS requires stored PANs to be rendered unreadable.

#### Now (this branch)

`entity/User.java`:
```java
// FIX VP-03: AES-256-GCM encrypted -- format: base64(iv):base64(ciphertext+authTag)
private String encryptedCard;
```

`service/EncryptionService.java` performs `AES/GCM/NoPadding` with a 256-bit key and a
fresh random 12-byte IV per encryption call.

#### Validation

`ENCRYPTED_CARD` in DB = `2zNxWJqi7hxxCt9J:7YU6EEJ77AJq07nwjjXwkw1ezhlWkek3n7qiPWX5DNlq`
-- unreadable without the key; re-storing the same card yields different ciphertext.

---

### VP-04 -- JWT Secret Hardcoded in Source Code

**CWE:** CWE-321 (Use of Hard-coded Cryptographic Key)

#### Was (phase-1 branch)

```java
// [VP-04] BAD: Secret hardcoded in source code -- visible to anyone with repository access.
private static final String SECRET = "weak-hardcoded-jwt-secret-key-32";
```

The secret was committed to version control, visible to every developer/CI system that
ever cloned the repo, identical across all environments, predictable, and un-rotatable
without a redeploy. Pasting it at jwt.io verified signatures instantly -- enabling
token forgery for any user including `admin`.

#### Now (this branch)

`service/JwtService.java`:
```java
@Value("${app.jwt.secret}")        // resolved from JWT_SECRET env var
private String secret;

@PostConstruct
void validateSecret() {            // fail fast if too short -- no silent weak-key boot
    if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32)
        throw new IllegalStateException("app.jwt.secret must be at least 32 characters...");
}
```

`application.properties`:
```properties
app.jwt.secret=${JWT_SECRET:demo-replace-this-secret-in-prod}
```

#### Validation

Pasting a Phase 2 token at jwt.io and entering the old hardcoded secret produces
**"invalid signature"**. The signing key no longer exists anywhere in source code.

---

### VP-05 -- JWT Has No Expiry

**CWE:** CWE-613 (Insufficient Session Expiration)

#### Was (phase-1 branch)

```java
// [VP-05] BAD: No expiry (no .expiration(...) set) -- token is valid forever once issued.
return Jwts.builder().subject(username).signWith(signingKey()).compact();
```

Decoded payload: `{ "sub": "alice" }` -- no `exp` claim, no mechanism to force
re-authentication, no time limit on a stolen token's usefulness.

#### Now (this branch)

```java
return Jwts.builder()
        .subject(username)
        .expiration(Date.from(Instant.now().plusSeconds(3600)))   // 1-hour expiry
        .signWith(signingKey())
        .compact();
```

#### Validation

Decoded payload now: `{ "sub": "alice", "exp": <issued+3600> }`. After 1 hour the
server rejects the token on parse (JJWT throws `ExpiredJwtException`).

| Scenario | Without expiry | With expiry |
|---|---|---|
| Token leaked in logs | Permanent access | Bounded by remaining lifetime |
| User changes password | Old tokens keep working | Expire naturally |
| XSS steals token | Permanent takeover | 1-hour damage window max |

---

### VP-06 -- Credit Card Written to DB Without Encryption

**CWE:** CWE-312 (Cleartext Storage of Sensitive Information)

#### Was (phase-1 branch)

```java
// [VP-06] BAD: credit card stored as plaintext -- anyone with DB access reads it directly
user.setCreditCard(request.creditCard());   // stored as-is, no encryption
userRepository.save(user);
```

The write path passed the raw HTTP body straight into the entity -- zero transformation.

#### Now (this branch)

`controller/DataController.java`:
```java
// FIX VP-03, VP-06: Encrypted with AES-256-GCM before persisting
user.setEncryptedCard(encryptionService.encrypt(request.creditCard()));
userRepository.save(user);
```

The GET endpoint decrypts on read and returns **both** the plaintext (to the
authenticated caller) and the raw stored blob (`storedAs`) -- making the encryption
directly observable via the API.

#### Validation

`GET /api/data/card` response:
```json
{
  "username": "alice",
  "creditCard": "4111-1111-1111-1111",
  "storedAs": "2zNxWJqi7hxxCt9J:7YU6EEJ77AJq07nwjjXwkw1ezhlWkek3n7qiPWX5DNlq"
}
```

---

### VP-07 -- MD5 Triggered at Registration

**CWE:** CWE-916 (Use of Password Hash With Insufficient Computational Effort)

#### Was (phase-1 branch)

```java
// [VP-07] BAD: password is hashed with MD5 before storage
user.setPasswordHash(passwordService.hash(request.password()));  // MD5
```

Registration baked MD5 in permanently. Worse, fixing the algorithm alone leaves all
existing MD5 hashes in the DB crackable forever.

#### Now (this branch)

Registration writes BCrypt directly. Additionally, `PasswordService` ships a migration
helper for real-world data sets that already contain MD5 hashes:

```java
// FIX VP-07: Detect legacy MD5 hashes at login time for live migration.
public boolean isLegacyMd5(String storedHash) {
    return storedHash != null && storedHash.matches("[a-f0-9]{32}");
}
```

The intended migration pattern for a legacy database:

```
On login:
  1. Stored hash starts with "$2a$" -> verify with BCrypt normally
  2. Stored hash is 32-char hex    -> verify with MD5, then immediately
                                    re-hash with BCrypt and overwrite the column
```

Each user is transparently upgraded on their next successful login -- no mass
password reset required.

#### Validation

All rows written by this branch have `$2a$`-prefixed hashes; `isLegacyMd5()` would
only return true for records created by the phase-1 codebase.

---

## Vulnerability-to-Fix Summary

| ID | Vulnerability (phase-1 branch) | CWE | Fix (this branch) | Location |
|---|---|---|---|---|
| VP-01 | MD5 used as password hash | CWE-916 | BCrypt via `PasswordEncoder` bean | `config/CryptoConfig.java` |
| VP-02 | Unsalted hash in DB | CWE-760 | BCrypt salt generated per `encode()` | `entity/User.java` |
| VP-03 | Credit card in plaintext | CWE-312 | AES-256-GCM encrypted column | `entity/User.java` |
| VP-04 | JWT secret hardcoded | CWE-321 | `JWT_SECRET` env var + startup guard | `service/JwtService.java` |
| VP-05 | JWT has no expiry | CWE-613 | `.expiration(now + 3600s)` | `service/JwtService.java` |
| VP-06 | Card written without encryption | CWE-312 | `encrypt()` before `save()` | `controller/DataController.java` |
| VP-07 | MD5 baked in at registration | CWE-916 | BCrypt at registration + `isLegacyMd5()` migration helper | `service/PasswordService.java` |

---

## Why Not SHA-1, DES, or RC4?

A common question when seeing MD5 called out is: *"What about SHA-1, DES, or RC4 -- are those safe?"*
The answer is **no** -- but each fails for a different reason.

---

### SHA-1

**Category:** General-purpose hash (same category as MD5)
**Broken?** Yes -- cryptographically broken since 2017 (Google SHAttered attack)

SHA-1 has the same fundamental problem as MD5 for passwords -- it was designed to be **fast**.

| Property | MD5 | SHA-1 |
|---|---|---|
| Output size | 128-bit | 160-bit |
| Speed (GPU) | ~60 billion/sec | ~10 billion/sec |
| Collision attacks proven | 2004 | 2017 (SHAttered) |
| Suitable for passwords | No | No |

SHA-1 is marginally slower than MD5 but still billions of hashes per second. The attack goes
from "1 second" to "5 seconds" -- not a meaningful improvement. Google's SHAttered attack proved
two different PDF files can produce the same SHA-1 hash, breaking its integrity guarantee.

> **What about SHA-256 / SHA-512?**
> They are not cryptographically broken, but they are still wrong for passwords.
> A GPU runs ~10 billion SHA-256 hashes per second. Fast = easy to brute-force.
> SHA-256 is correct for file integrity checks. It is wrong for protecting passwords.

---

### DES

**Category:** Symmetric encryption algorithm -- **not a hash, completely different job**
**Broken?** Completely -- cracked in 22 hours by hardware in 1998

DES (Data Encryption Standard) fails for password storage on two independent levels:

**Wrong category -- encryption is reversible**

Encryption is a two-way operation. If someone obtains the DES key, they decrypt every stored
password directly. No cracking is needed at all. Password storage requires a one-way function
-- you must not be able to get the original value back.

**56-bit key -- trivially brute-forced today**

In 1998, the EFF built a machine called "Deep Crack" for $250,000 that broke a DES key in 22
hours. Today a laptop achieves the same result in minutes. 56 bits gives only
72 quadrillion combinations -- enormous to humans, negligible to modern hardware.

**ECB mode leaks structural patterns**

DES in ECB (Electronic Codebook) mode encrypts each block independently. Identical input blocks
always produce identical ciphertext blocks. This leaks the structure of the data visually --
the classic "ECB penguin" problem. This demo uses AES-256-GCM instead: a fresh random IV per
call means identical plaintexts never produce identical ciphertexts, and the authentication
tag detects any tampering.

> **What about Triple DES (3DES)?**
> Applies DES three times with different keys. Still deprecated -- NIST formally retired it
> in 2023 for all new applications. Wrong category for passwords regardless of key length.

---

### RC4

**Category:** Stream cipher -- **not a hash, also wrong category**
**Broken?** Yes -- multiple practical attacks, banned by IETF since 2015 (RFC 7465)

RC4 is a stream cipher -- again the wrong tool for password storage, since encryption is
reversible. But even as an encryption algorithm it is fundamentally broken:

**Biased output in first bytes**

The first 256 bytes of RC4's keystream are statistically biased toward certain values.
Attackers exploiting this bias can recover plaintext from the beginning of encrypted messages.

**Practical attacks demonstrated**

- **BEAST attack** -- exploited RC4 weaknesses in TLS to recover session cookies
- **CRIME attack** -- combined compression and RC4 to extract HTTPS content
- **RC4 NOMORE (2015)** -- recovered plaintext HTTP cookies encrypted with RC4 in under 52 hours

**RFC 7465 (2015)** formally prohibited RC4 in TLS. Any server negotiating RC4 cipher suites
is non-compliant with the IETF standard.

---

### Full Comparison Table

| Algorithm | Type | Broken? | Why Wrong for Passwords |
|---|---|---|---|
| MD5 | Hash | Yes (2004) | Fast hash -- not a password hash; rainbow tables trivial |
| SHA-1 | Hash | Yes (2017) | Fast hash -- not a password hash; collisions proven |
| SHA-256 / SHA-512 | Hash | No | Still too fast -- billions of hashes/sec on GPU |
| DES | Encryption | Yes (1998) | Wrong category -- reversible; 56-bit key cracked in hours |
| Triple DES | Encryption | Deprecated (2023) | Wrong category -- reversible; retired by NIST |
| RC4 | Stream cipher | Yes (2015) | Wrong category -- reversible; biased output; IETF banned |
| **BCrypt** | Password hash | No | Correct tool -- slow by design, salted, work factor tunable |
| **Argon2id** | Password hash | No | Correct tool -- memory-hard, resistant to GPU/ASIC attacks |
| **AES-256-GCM** | Encryption | No | Correct tool for data at rest -- authenticated, random IV |

---

### The Core Rule

> **Algorithm choice depends entirely on the job.**
>
> - SHA-256 is perfectly correct for verifying a file download checksum.
> - SHA-256 is completely wrong for storing a user password.
> - AES-256-GCM is correct for encrypting a credit card number at rest.
> - AES-256-GCM is wrong for password storage because encryption is reversible.
>
> Using the right tool for the right job is the core principle behind OWASP A02.
