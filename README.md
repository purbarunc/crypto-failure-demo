# OWASP A02 -- Cryptographic Failures Demo

A Spring Boot 4.2.0 application that demonstrates **OWASP Top 10 A02: Cryptographic Failures**
through seven real, observable vulnerabilities in a running REST API.

> **Phase 1 (this branch):** All vulnerabilities are live and demonstrable.
> **Phase 2 (upcoming):** Each vulnerability is remediated side by side.

---

## Table of Contents

- [What is OWASP A02?](#what-is-owasp-a02)
- [Tech Stack](#tech-stack)
- [How to Run](#how-to-run)
- [Demo Flow](#demo-flow)
- [API Endpoints](#api-endpoints)
- [Vulnerable Points](#vulnerable-points)
  - [VP-01 -- Weak Password Hashing Algorithm](#vp-01----weak-password-hashing-algorithm)
  - [VP-02 -- Unsalted Hash Stored in Database](#vp-02----unsalted-hash-stored-in-database)
  - [VP-03 -- Sensitive Data Stored in Plaintext](#vp-03----sensitive-data-stored-in-plaintext)
  - [VP-04 -- JWT Secret Hardcoded in Source Code](#vp-04----jwt-secret-hardcoded-in-source-code)
  - [VP-05 -- JWT Has No Expiry](#vp-05----jwt-has-no-expiry)
  - [VP-06 -- Credit Card Written to DB Without Encryption](#vp-06----credit-card-written-to-db-without-encryption)
  - [VP-07 -- MD5 Triggered at Registration](#vp-07----md5-triggered-at-registration)
- [Vulnerability Summary Table](#vulnerability-summary-table)
- [Why Not SHA-1, DES, or RC4?](#why-not-sha-1-des-or-rc4)
- [Phase 2 Remediation Plan](#phase-2-remediation-plan)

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
| JWT Library | JJWT 0.12.6 |
| API Docs | Springdoc OpenAPI 3.2.1 (Swagger UI) |

---

## How to Run

**Prerequisites:** Java 25, Gradle 9+ (or use the included wrapper)

```bash
# Clone and run
cd crypto-failure-demo
./gradlew bootRun
```

| URL | Purpose |
|---|---|
| `http://localhost:8080/swagger-ui.html` | Interactive Swagger UI -- test all endpoints here |
| `http://localhost:8080/h2-console` | H2 database console -- observe stored data |

**H2 Console settings:**
- JDBC URL: `jdbc:h2:mem:cryptodb`
- Username: `sa`
- Password: *(leave blank)*

---

## Demo Flow

Follow these steps in order to observe all seven vulnerabilities:

```
Step 1 -- Register a user
POST /api/auth/register
Body: { "username": "alice", "password": "pwd123" }

Step 2 -- Observe VP-01, VP-02 in H2 console
SELECT * FROM INSECURE_USER;
=> PASSWORD_HASH = 45cb41b32dcfb917ccd8614f1536d6da  (MD5, no salt)

Step 3 -- Crack the hash
Paste 45cb41b32dcfb917ccd8614f1536d6da at https://crackstation.net
=> Returns "pwd123" in <1 second

Step 4 -- Login and get a JWT
POST /api/auth/login
Body: { "username": "alice", "password": "pwd123" }
=> Copy the token from the response

Step 5 -- Observe VP-04, VP-05 at jwt.io
Paste the token at https://jwt.io
Payload has no "exp" field (VP-05)
Enter "weak-hardcoded-jwt-secret-key-32" in Verify Signature => turns green (VP-04)

Step 6 -- Store a credit card (Authorize first in Swagger UI)
POST /api/data/card
Header: Authorization: Bearer <token>
Body: { "creditCard": "4111-1111-1111-1111" }

Step 7 -- Observe VP-03, VP-06 in H2 console
SELECT * FROM INSECURE_USER;
=> CREDIT_CARD = 4111-1111-1111-1111  (fully readable, no encryption)
```

---

## API Endpoints

| Method | Path | Auth | Demonstrates |
|---|---|---|---|
| POST | `/api/auth/register` | None | VP-01, VP-02, VP-07 |
| POST | `/api/auth/login` | None | VP-04, VP-05 |
| POST | `/api/data/card` | Bearer JWT | VP-03, VP-06 |
| GET | `/api/data/card` | Bearer JWT | VP-03 |

---

## Vulnerable Points

---

### VP-01 -- Weak Password Hashing Algorithm

**File:** `src/main/java/com/purbarun/crypto/service/PasswordService.java` -- line 18
**CWE:** CWE-916 (Use of Password Hash With Insufficient Computational Effort)

#### The Code

```java
// [VP-01] BAD: MD5 is a fast, general-purpose hash -- not designed for passwords.
byte[] digest = MessageDigest.getInstance("MD5")
        .digest(password.getBytes(StandardCharsets.UTF_8));
return HexFormat.of().formatHex(digest);
```

#### What is Wrong

MD5 (Message Digest 5) was designed in 1992 for data integrity verification -- checksums,
file fingerprints. It was **never designed to protect passwords**.

The fundamental problem is **speed**. MD5 is built to be as fast as possible. A modern GPU
can compute **~60 billion MD5 hashes per second**. For password hashing, speed is the enemy.

| Algorithm | Hashes/second (GPU) | Time to brute-force 8-char password |
|---|---|---|
| MD5 | 60,000,000,000 | Seconds to minutes |
| SHA-256 | 10,000,000,000 | Minutes to hours |
| BCrypt (cost 12) | 4,000 | Thousands of years |
| Argon2id | ~1,000 | Even longer |

Additionally, MD5 has known cryptographic weaknesses -- collision attacks have been
demonstrated since 2004, meaning two different inputs can produce the same output.

#### Proof of Harm

1. Register a user with any password
2. Note the `password_hash` in H2 console
3. Paste the hash at **[crackstation.net](https://crackstation.net)**
4. The original password is returned in under a second for any common password

#### Phase 2 Fix

```java
// BCrypt -- slow by design, work factor tunable, salt built-in
BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
String hash = encoder.encode(rawPassword);
// => $2a$12$eImiTXuWVxfM37uY4JANjQ.bFVTZsQxVnR0C3qGKW6pqTPCpxnPi
```

---

### VP-02 -- Unsalted Hash Stored in Database

**File:** `src/main/java/com/purbarun/crypto/entity/User.java` -- line 17
**CWE:** CWE-760 (Use of a One-Way Hash with a Predictable Salt)

#### The Code

```java
// [VP-02] BAD: MD5 hex -- fast hash, no salt, rainbow-table crackable instantly
private String passwordHash;
```

#### What is Wrong

A **salt** is a unique random value generated per user and mixed into the hash before
storing. Without a salt, every user with the same password produces the **identical hash**.

```
alice   password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da
bob     password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da  <- identical
carol   password="pwd123"  hash=45cb41b32dcfb917ccd8614f1536d6da  <- identical
```

**Rainbow table attack:** Attackers pre-compute a massive lookup table of
`password -> hash` pairs. With no salt, a single lookup reveals every user who
shares that password. No computation is needed at all -- it is a pure dictionary lookup.

**Bulk cracking:** An attacker who dumps your entire user table can crack all users
with popular passwords (password, 123456, qwerty) in a single batch query against
their rainbow table, not user by user.

#### Difference from VP-01

| | VP-01 | VP-02 |
|---|---|---|
| Describes | Wrong algorithm | Wrong storage pattern |
| Layer | Service / logic | Entity / database |
| Attack enabled | GPU brute-force | Rainbow table / bulk crack |
| Fix | Use BCrypt | BCrypt generates unique salt automatically |

BCrypt solves both VP-01 and VP-02 simultaneously. Its output embeds the salt
alongside the hash, so each user's stored value is unique even with the same password.

#### Phase 2 Fix

```
$2a$12$eImiTXuWVxfM37uY4JANjQ.bFVTZsQxVnR0C3qGKW6pqTPCpxnPi
 ^^  ^^  ^^^^^^^^^^^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 |   |   22-char unique salt     31-char hash
 |   cost factor = 12 (slow)
 BCrypt version
```

---

### VP-03 -- Sensitive Data Stored in Plaintext

**File:** `src/main/java/com/purbarun/crypto/entity/User.java` -- line 20
**CWE:** CWE-312 (Cleartext Storage of Sensitive Information)

#### The Code

```java
// [VP-03] BAD: plaintext credit card -- no encryption whatsoever
private String creditCard;
```

#### What is Wrong

The database column `CREDIT_CARD` holds the raw card number as a plain string.
There is no encryption, no masking, and no tokenisation applied at any layer.

Any of the following scenarios exposes every card number directly:

- A developer accidentally commits a database dump to a Git repository
- A misconfigured backup lands on a cloud storage bucket with public access
- An attacker gains read access via SQL injection in another part of the system
- A rogue DBA or insider runs `SELECT * FROM INSECURE_USER`
- A monitoring or logging tool inadvertently captures query results

**Regulatory impact:** PCI-DSS (Payment Card Industry Data Security Standard) explicitly
requires that Primary Account Numbers (PANs) be rendered unreadable anywhere they are
stored. This code is a direct PCI-DSS violation.

#### Proof of Harm

After calling `POST /api/data/card`, open H2 console and run:

```sql
SELECT * FROM INSECURE_USER;
```

The `CREDIT_CARD` column displays the full card number with no transformation.

#### Phase 2 Fix

AES-256-GCM encryption -- the card is encrypted before the entity is saved.
Only the application holding the AES key can decrypt it.

```
Stored value: iv:aBcd1234=:Xy7kP9mQ...==
              ^^^^^^^^^^   ^^^^^^^^^^^^^
              random IV    ciphertext + auth tag
```

---

### VP-04 -- JWT Secret Hardcoded in Source Code

**File:** `src/main/java/com/purbarun/crypto/service/JwtService.java` -- line 19
**CWE:** CWE-321 (Use of Hard-coded Cryptographic Key)

#### The Code

```java
// [VP-04] BAD: Secret hardcoded in source code -- visible to anyone with repository access.
//         BAD: Predictable, non-random value -- weak against brute-force.
//         BAD: Identical across dev, staging, and production environments.
private static final String SECRET = "weak-hardcoded-jwt-secret-key-32";
```

#### What is Wrong

The JWT signing secret is a string literal committed directly into source code. This
creates several independent problems:

**1. Version control exposure**
Every developer, contractor, CI pipeline, and GitHub Actions runner that ever cloned
this repository has seen this secret. It survives in Git history even after removal.

**2. Same secret in all environments**
Dev, staging, and production all share the same key. A compromise in the least-secure
environment (dev laptop) compromises production.

**3. Not cryptographically random**
`"weak-hardcoded-jwt-secret-key-32"` is a human-readable, predictable string. A
dictionary or brute-force attack against captured tokens has a realistic chance of
recovering it.

**4. No rotation mechanism**
Rotating a hardcoded secret requires a code change and a full deployment. There is no
way to invalidate all issued tokens without taking the system offline.

#### Proof of Harm

1. Call `POST /api/auth/login` and copy the token
2. Go to **[jwt.io](https://jwt.io)** and paste the token
3. In the **Verify Signature** box enter: `weak-hardcoded-jwt-secret-key-32`
4. The signature turns **blue/valid** immediately
5. Modify the payload (e.g. change `"sub"` to `"admin"`) and re-sign -- the server
   will accept the forged token

#### Phase 2 Fix

```java
// Secret loaded from environment variable at runtime -- not in source code
@Value("${JWT_SECRET}")
private String secret;

@PostConstruct
void validate() {
    if (secret.getBytes(StandardCharsets.UTF_8).length < 32)
        throw new IllegalStateException("JWT_SECRET must be at least 32 characters");
}
```

Set via environment variable or secrets manager:
```bash
export JWT_SECRET="$(openssl rand -base64 32)"
```

---

### VP-05 -- JWT Has No Expiry

**File:** `src/main/java/com/purbarun/crypto/service/JwtService.java` -- lines 26-31
**CWE:** CWE-613 (Insufficient Session Expiration)

#### The Code

```java
// [VP-05] BAD: No expiry (no .expiration(...) set) -- token is valid forever once issued.
public String generateToken(String username) {
    return Jwts.builder()
            .subject(username)
            .signWith(signingKey())   // no .expiration(...) anywhere
            .compact();
}
```

#### What is Wrong

A JWT without an `exp` (expiration) claim is valid indefinitely from the moment it is
issued. There is no built-in mechanism to force re-authentication or session timeout.

**Decode any issued token at jwt.io and inspect the payload:**

```json
{
  "sub": "alice"
}
```

Notice the absence of `exp`. A secure token looks like:

```json
{
  "sub": "alice",
  "exp": 1700000000
}
```

#### Consequences

| Scenario | No expiry (current) | With expiry (fix) |
|---|---|---|
| Token leaked in logs | Permanent access for attacker | Access limited to remaining token lifetime |
| User changes password | Old tokens keep working | Tokens expire, user must re-login |
| XSS attack steals token | Permanent account takeover | Damage limited to 1-hour window |
| Employee leaves company | Their token still works | Token expires naturally |
| Secret rotated (VP-04 fix) | Must redeploy to invalidate | Existing tokens expire on their own |

Combined with VP-04, an attacker who knows the hardcoded secret can forge an **eternal
token** for any username. There is no server-side mechanism to invalidate it.

#### Phase 2 Fix

```java
.expiration(Date.from(Instant.now().plusSeconds(3600)))  // expires in 1 hour
```

---

### VP-06 -- Credit Card Written to DB Without Encryption

**File:** `src/main/java/com/purbarun/crypto/controller/DataController.java` -- line 36
**CWE:** CWE-312 (Cleartext Storage of Sensitive Information)

#### The Code

```java
// [VP-06] BAD: credit card stored as plaintext -- anyone with DB access reads it directly
user.setCreditCard(request.creditCard());   // stored as-is, no encryption
userRepository.save(user);
```

#### What is Wrong

This is the **write path** that creates VP-03. While VP-03 describes the problem at the
data model level (the entity field has no encryption), VP-06 describes the moment the
vulnerability is introduced -- the controller receives the card number from the HTTP
request and passes it straight to the entity with zero transformation.

There is no call to an encryption service, no masking, no tokenisation step.
The raw string from the HTTP body lands directly in the database column.

#### Why VP-03 and VP-06 Are Distinct

| | VP-03 | VP-06 |
|---|---|---|
| Describes | Data stored unencrypted | Encryption omitted at the write path |
| Layer | Entity / data model | Controller / write operation |
| File | `User.java` | `DataController.java` |
| Analogy | A vault with no lock | The act of walking sensitive documents into an unlocked room |

Both must be fixed together. Encrypting the entity field (VP-03) without fixing the write
path (VP-06) would have no effect since the plaintext still flows through unchanged.

#### Phase 2 Fix

```java
// Encrypt before persisting
String encrypted = encryptionService.encrypt(request.creditCard());
user.setEncryptedCard(encrypted);
userRepository.save(user);
```

---

### VP-07 -- MD5 Triggered at Registration

**File:** `src/main/java/com/purbarun/crypto/controller/AuthController.java` -- line 42
**CWE:** CWE-916 (Use of Password Hash With Insufficient Computational Effort)

#### The Code

```java
// [VP-07] BAD: password is hashed with MD5 before storage
user.setPasswordHash(passwordService.hash(request.password()));  // MD5
```

#### What is Wrong

This is the **entry point** for VP-01 and VP-02. It identifies precisely when the
damage is done -- at the moment of account creation.

**The critical implication is the migration problem.** Once a user's password is stored
as MD5, changing the hashing algorithm in `PasswordService` only protects new users.
Every existing user's record in the database still holds an MD5 hash.

```
Day 1: Alice registers     -> MD5 hash stored
Day 30: VP-01 fix deployed -> new users now get BCrypt
Day 30: Alice's record     -> still MD5 in the database, still crackable
```

#### How to Fix Existing Users (Live Hash Migration)

The correct remediation requires detecting the hash type on each login:

```
On login:
  1. If stored hash starts with "$2a$" -> BCrypt -> verify normally
  2. If stored hash is 32-char hex    -> MD5    -> verify with MD5,
                                                   then immediately re-hash
                                                   with BCrypt and overwrite
```

This transparently upgrades users to BCrypt on their next successful login with no
user-facing disruption. Users who never log in after the migration remain on MD5
until they do.

The current code has **no such detection logic**, meaning even after Phase 2 is
deployed, existing MD5 hashes in the database would continue to be verified with MD5
indefinitely.

#### Cascading Effect

```
VP-07 (registration writes MD5)
  |
  +-- VP-01 (MD5 is a weak algorithm -- too fast)
  |     |
  |     +-- GPU brute-force attack is feasible
  |
  +-- VP-02 (no salt in the stored hash)
        |
        +-- Bulk rainbow table attack covers all users at once
```

---

## Vulnerability Summary Table

| ID | File | Line | Vulnerability | CWE | Exploitability |
|---|---|---|---|---|---|
| VP-01 | `service/PasswordService.java` | 18 | MD5 used as password hash | CWE-916 | Trivial -- rainbow table lookup |
| VP-02 | `entity/User.java` | 17 | Unsalted hash in DB | CWE-760 | Trivial -- bulk crack all users at once |
| VP-03 | `entity/User.java` | 20 | Credit card in plaintext | CWE-312 | Zero effort -- just read the column |
| VP-04 | `service/JwtService.java` | 19 | JWT secret hardcoded | CWE-321 | Trivial -- visible in source code |
| VP-05 | `service/JwtService.java` | 26 | JWT has no expiry | CWE-613 | Stolen tokens work forever |
| VP-06 | `controller/DataController.java` | 36 | Card stored without encryption | CWE-312 | Zero effort -- just read the column |
| VP-07 | `controller/AuthController.java` | 42 | MD5 baked in at registration | CWE-916 | Structural -- survives a code fix |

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
the classic "ECB penguin" problem. This cipher mode flaw will be demonstrated in Phase 2 of
this project.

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

---

## Phase 2 Remediation Plan

Each vulnerability has a direct fix. Phase 2 will implement them all and expose parallel
endpoints so the before and after can be compared in the same running application.

| VP | Fix | Technology |
|---|---|---|
| VP-01, VP-02, VP-07 | Replace MD5 with BCrypt (cost 12) + live hash migration on login | `spring-security-crypto` -- `BCryptPasswordEncoder` |
| VP-03, VP-06 | Encrypt card with AES-256-GCM before storing; decrypt on retrieval | `javax.crypto.Cipher` -- `AES/GCM/NoPadding` with random IV |
| VP-04 | Read JWT secret from environment variable; validate min 32 chars at startup | `@Value("${JWT_SECRET}")` + `@PostConstruct` guard |
| VP-05 | Set 1-hour token expiry on every issued token | `.expiration(Date.from(Instant.now().plusSeconds(3600)))` |

Additional dependency for Phase 2:
```groovy
// BCrypt -- just the crypto module, no full Spring Security needed
implementation 'org.springframework.security:spring-security-crypto:7.0.0'
```
