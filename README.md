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
- [Certificate Setup -- generate-cert and server.p12](#certificate-setup----generate-cert-and-serverp12)
- [TLS / HTTPS](#tls--https)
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
  - [VP-08 -- Data in Transit Unencrypted](#vp-08----data-in-transit-unencrypted)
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
│   ├── TlsConfig.java           -- HTTP connector on 8080 + HSTS response filter
│   └── WebConfig.java           -- redirects / to swagger-ui.html
├── controller/
│   ├── AuthController.java      -- POST /api/auth/register, /api/auth/login
│   ├── DataController.java      -- POST/GET /api/data/card
│   └── TlsInfoController.java   -- GET /tls/info (live connection security details)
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

**Step 1 -- Generate the TLS certificate (once):**
```bash
# Windows
scripts\generate-cert.bat

# Linux / macOS
bash scripts/generate-cert.sh
```
This creates `certs/server.p12` (self-signed, valid 1 year). Only needed once.

**Step 2 -- Start the application:**
```bash
./gradlew bootRun
```

| URL | Purpose |
|---|---|
| `http://localhost:8080/` | 301 redirect → `https://localhost:8443/` (no content served over HTTP) |
| `https://localhost:8443/swagger-ui.html` | Interactive API testing -- no Postman needed |
| `https://localhost:8443/h2-console` | H2 database console |
| `https://localhost:8443/tls/info` | Live TLS connection details |

> **Browser certificate warning:** The certificate is self-signed, so the browser
> shows a security warning on first visit. Click **"Advanced" -> "Proceed to localhost"**
> to continue. This is expected for a local demo; in production a CA-signed certificate
> (e.g. from Let's Encrypt) is used instead.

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

## Certificate Setup -- generate-cert and server.p12

This section explains exactly what the certificate generation scripts do, what every
flag means, and what the resulting `server.p12` file contains.

---

### What is `keytool`?

`keytool` is a key and certificate management utility that ships with every JDK.
It is located at `%JAVA_HOME%\bin\keytool.exe` (Windows) or `$JAVA_HOME/bin/keytool`
(Linux/macOS). Because the JDK is already required to run this project, no additional
installation is needed.

`keytool` can:
- Generate public/private key pairs
- Create self-signed certificates
- Import and export certificates in various formats
- Manage keystores (containers that hold keys and certificates)

---

### The scripts

Both scripts run a single `keytool -genkeypair` command. The only difference is the
line-continuation syntax: `\` on bash, `^` on Windows batch.

**`scripts/generate-cert.sh`** (Linux / macOS):
```bash
keytool -genkeypair \
  -alias tls-demo \
  -keyalg RSA \
  -keysize 2048 \
  -validity 365 \
  -dname "CN=localhost, O=Crypto Demo, C=US" \
  -ext "SAN=dns:localhost,ip:127.0.0.1" \
  -keystore certs/server.p12 \
  -storetype PKCS12 \
  -storepass changeit
```

**`scripts/generate-cert.bat`** (Windows):
```bat
keytool -genkeypair ^
  -alias tls-demo ^
  -keyalg RSA ^
  -keysize 2048 ^
  -validity 365 ^
  -dname "CN=localhost, O=Crypto Demo, C=US" ^
  -ext "SAN=dns:localhost,ip:127.0.0.1" ^
  -keystore certs\server.p12 ^
  -storetype PKCS12 ^
  -storepass changeit
```

---

### Flag-by-flag explanation

| Flag | Value | What it does |
|---|---|---|
| `-genkeypair` | -- | Tells keytool to generate a new public/private key pair and wrap them in a self-signed certificate |
| `-alias` | `tls-demo` | A label for this entry inside the keystore. Used later to identify which key Spring Boot should use (`server.ssl.key-alias=tls-demo` in `application.properties`) |
| `-keyalg` | `RSA` | The asymmetric algorithm for the key pair. RSA is the universal standard for TLS certificates |
| `-keysize` | `2048` | RSA key length in bits. 2048 is the minimum recommended by NIST. 4096 is stronger but adds ~3ms to handshake time. 1024 is broken and rejected by modern TLS stacks |
| `-validity` | `365` | Certificate lifetime in days (1 year). After this the cert is expired and browsers reject it. The script must be re-run to generate a fresh cert |
| `-dname` | `CN=localhost, O=Crypto Demo, C=US` | Distinguished Name -- the identity encoded in the certificate. `CN` (Common Name) = hostname, `O` (Organisation) = company name, `C` (Country) = ISO country code |
| `-ext` | `SAN=dns:localhost,ip:127.0.0.1` | Subject Alternative Name extension. Modern browsers require the target hostname here (not just in CN). Without this, Chrome and Edge reject the certificate entirely |
| `-keystore` | `certs/server.p12` | Output file path. The keystore file that will be created |
| `-storetype` | `PKCS12` | Keystore format. See the PKCS12 vs JKS section below |
| `-storepass` | `changeit` | Password protecting the keystore file. Any process reading `server.p12` must supply this password. `changeit` is the conventional demo/default password -- never use it in production |

---

### What `-dname` encodes

The Distinguished Name (DN) is an X.500 identifier that describes who the certificate
belongs to. It is embedded in the certificate and shown in browser certificate details.

```
CN=localhost, O=Crypto Demo, C=US
|             |               |
|             |               Country (ISO 3166-1 alpha-2)
|             Organisation name
Common Name (the hostname this cert is valid for)
```

For a production certificate, the CN and SAN would use the real domain name:
```
CN=api.example.com, O=Example Corp, L=San Francisco, ST=California, C=US
```

Additional DN attributes:
| Attribute | Full name | Example |
|---|---|---|
| `CN` | Common Name | `localhost`, `api.example.com` |
| `O` | Organisation | `Example Corp` |
| `OU` | Organisational Unit | `Engineering` |
| `L` | Locality (city) | `San Francisco` |
| `ST` | State or Province | `California` |
| `C` | Country | `US` |

---

### Why SAN matters

Historically, browsers trusted the `CN=hostname` in a certificate to validate the
server's identity. This was abused in various phishing and MITM attacks.

RFC 2818 (2000) standardised the Subject Alternative Name (SAN) extension as the
correct place to list valid hostnames. Since 2017, browsers have dropped support for
`CN`-only validation entirely. A certificate without a matching SAN is rejected
regardless of what CN says.

This certificate includes two SANs:
```
SAN=dns:localhost,ip:127.0.0.1
     |             |
     |             IP address -- for direct IP access (curl, tools)
     DNS hostname -- for browser access via "localhost"
```

Both are needed because a browser connects via `dns:localhost` while some tools
connect directly via `ip:127.0.0.1`.

---

### PKCS12 vs JKS

| Property | PKCS12 (`.p12` / `.pfx`) | JKS (`.jks`) |
|---|---|---|
| Standard | IETF RFC 7292 -- open, cross-platform | Java-proprietary -- only readable by Java tools |
| Supported by | Java, OpenSSL, .NET, browsers, OS cert stores | Java only |
| Since Java 9 | Default format | Deprecated (still works but discouraged) |
| `keytool` default | Since Java 9 | Before Java 9 |
| File extension | `.p12` or `.pfx` (same format) | `.jks` |
| Use case | Everything -- the correct choice | Legacy Java-only systems |

PKCS12 is the right choice because it is an open standard. If the certificate ever
needs to be exported to Nginx, OpenSSL, or a load balancer, PKCS12 works directly.
A JKS keystore would need a conversion step first.

---

### What is inside `server.p12`?

`server.p12` is a binary encrypted container. It holds exactly two things under the
alias `tls-demo`:

```
server.p12
 └── Entry: alias = "tls-demo"
      ├── Private Key  (RSA 2048-bit, encrypted with the keystore password)
      └── Certificate  (X.509 self-signed, containing the public key + identity)
```

**Private key:** The secret half of the RSA key pair. Used during the TLS handshake
to prove the server owns the certificate. Never leaves the server. This is why
`server.p12` must never be committed to Git -- the `.gitignore` excludes it.

**Certificate (public key + identity):** Sent to every connecting client during the
TLS handshake. The client uses the public key to verify the server's identity and to
participate in the key exchange.

The file is encrypted with AES-256 (PKCS12 standard) using `changeit` as the
password. Without the password the private key cannot be extracted.

---

### How Spring Boot reads server.p12

`application.properties` tells the embedded Tomcat exactly where and how to load it:

```properties
server.ssl.key-store=file:certs/server.p12   # path to the file
server.ssl.key-store-type=PKCS12             # format
server.ssl.key-store-password=changeit       # password to decrypt the container
server.ssl.key-alias=tls-demo               # which alias inside the keystore to use
```

At startup Tomcat:
1. Reads `certs/server.p12`
2. Decrypts it using `changeit`
3. Loads the private key and certificate under alias `tls-demo`
4. Configures the HTTPS connector to use them for every incoming TLS handshake

---

### How to inspect server.p12

You can verify what is inside the generated file without starting the application:

**List all entries:**
```bash
keytool -list -keystore certs/server.p12 -storetype PKCS12 -storepass changeit
```
Output:
```
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 1 entry

tls-demo, 08-Dec-2026, PrivateKeyEntry,
Certificate fingerprint (SHA-256): AB:CD:EF:...
```

**Show full certificate details:**
```bash
keytool -list -v -keystore certs/server.p12 -storetype PKCS12 -storepass changeit
```
Output includes:
```
Alias name: tls-demo
Entry type: PrivateKeyEntry
Owner: CN=localhost, O=Crypto Demo, C=US
Issuer: CN=localhost, O=Crypto Demo, C=US    <-- self-signed: owner = issuer
Valid from: Mon Dec 08 00:00:00 IST 2026 until: Tue Dec 08 00:00:00 IST 2027
Subject Alternative Name:
    DNSName: localhost
    IPAddress: 127.0.0.1
Signature algorithm: SHA384withRSA
Key size: 2048
```

**Export the certificate to a readable PEM file (for curl, OpenSSL inspection):**
```bash
keytool -exportcert -alias tls-demo \
  -keystore certs/server.p12 -storetype PKCS12 -storepass changeit \
  -rfc -file certs/server.crt

# Then inspect with OpenSSL
openssl x509 -in certs/server.crt -text -noout
```

---

### Certificate lifecycle

| Event | What to do |
|---|---|
| First setup | Run `scripts/generate-cert.bat` (Windows) or `bash scripts/generate-cert.sh` |
| Certificate expires (after 365 days) | Delete `certs/server.p12` and re-run the script |
| Password must change | Re-run the script with a different `-storepass` value and update `application.properties` |
| Moving to production | Replace the self-signed cert with a CA-signed one (Let's Encrypt, DigiCert, etc.) |
| Private key compromised | Regenerate immediately -- the old cert should be revoked if CA-signed |

---

### Production considerations

This demo uses several shortcuts appropriate for local development that must be
changed before deploying to production:

| Demo setting | Production replacement |
|---|---|
| Self-signed certificate | CA-signed certificate (Let's Encrypt via Certbot, or corporate PKI) |
| `changeit` password | Strong random password stored in a secrets manager (AWS Secrets Manager, HashiCorp Vault) |
| `certs/server.p12` on filesystem | Keystore injected via environment or mounted secret -- never baked into the container image |
| `server.ssl.*` in `application.properties` | TLS terminated at the load balancer (AWS ALB, Nginx) -- application runs plain HTTP internally |
| RSA 2048 key | RSA 4096 or EC P-256 (ECDSA) for stronger security or smaller key size |
| 365-day validity | 90-day validity (Let's Encrypt default) with automated renewal |

---

## TLS / HTTPS

Transport Layer Security (TLS) is the cryptographic protocol that protects data while
it moves across a network. HTTPS is simply HTTP running over a TLS connection. Without
TLS, every credential, token, and sensitive value sent between a browser and a server
is readable by anyone who can observe the network.

---

### TLS and OWASP A02

OWASP A02:2021 explicitly includes data-in-transit failures under its definition:

> *"Is data transmitted in clear text? This concerns protocols such as HTTP, SMTP, FTP
> also using TLS upgrades like STARTTLS. External internet traffic is hazardous. Verify
> all internal traffic e.g. between load balancers, web servers, or back-end systems."*

This means A02 is not satisfied by encrypting the database alone. Data must also be
protected while moving between the client and the server.

#### The gap plaintext HTTP leaves open

Even if a server stores passwords as BCrypt hashes and card numbers as AES-GCM blobs,
an attacker who intercepts the network traffic sees:

```
POST /api/auth/register HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"username": "alice", "password": "pwd123"}
```

The database entry for Alice is perfectly protected. The password on the wire is not.
An attacker who captures this packet has the plaintext password before it ever reaches
the server.

| Data sent over plain HTTP | What an observer on the network sees |
|---|---|
| Registration password | `"password":"pwd123"` in cleartext |
| Login password | Same -- cleartext on every login |
| JWT in `Authorization` header | Full token -- can be replayed immediately without cracking |
| Credit card number | Full PAN in cleartext |

---

### What TLS actually does

TLS sits between the application protocol (HTTP) and the network. It provides:

| Property | Meaning |
|---|---|
| **Confidentiality** | Data is encrypted -- only the two parties holding the session keys can read it |
| **Integrity** | Every message carries an authentication tag -- tampering is detected and rejected |
| **Authentication** | The server presents a certificate proving its identity -- prevents impersonation |

These three properties together mean that even if an attacker captures every packet,
they see only opaque ciphertext and cannot modify it without detection.

---

### How the TLS handshake works (TLS 1.3)

TLS 1.3 reduces the handshake to a single round trip:

```
Client                                          Server
  |                                               |
  |-- ClientHello (supported ciphers, key share) -->|
  |                                               |
  |<-- ServerHello (chosen cipher, key share) -------|
  |<-- Certificate (server's public cert) ------------|
  |<-- CertificateVerify (signature) -----------------|
  |<-- Finished (HMAC over handshake) ----------------|
  |                                               |
  |-- Finished (HMAC over handshake) ------------>|
  |                                               |
  |<====== Encrypted application data ============>|
```

Key points:
- The client and server each generate an ephemeral key pair (ECDHE).
- They exchange public keys and independently compute the same shared secret.
- The shared secret is used to derive session encryption keys.
- Neither side ever sends the actual secret over the network.
- Application data (HTTP requests and responses) is encrypted from this point forward.

TLS 1.2 required two round trips and supported weaker options. TLS 1.3 eliminated
those options and made the handshake faster and safer.

---

### TLS Versions

| Version | Year | Status | Key Issues |
|---|---|---|---|
| **SSL 2.0** | 1995 | Prohibited (RFC 6176) | Broken -- padding oracle, weak MAC construction |
| **SSL 3.0** | 1996 | Prohibited (RFC 7568) | POODLE attack (2014) -- CBC padding oracle |
| **TLS 1.0** | 1999 | Deprecated (RFC 8996) | BEAST attack (2011), POODLE-TLS -- known practical attacks |
| **TLS 1.1** | 2006 | Deprecated (RFC 8996) | No significant improvements over 1.0, shares same weaknesses |
| **TLS 1.2** | 2008 | Acceptable | Secure when configured correctly -- requires care with cipher suites |
| **TLS 1.3** | 2018 | Recommended | Removed all weak options, 1-RTT handshake, mandatory forward secrecy |

This demo enforces `TLSv1.2,TLSv1.3` -- any client attempting TLS 1.0 or 1.1 receives
a handshake failure before any data is exchanged.

#### Why TLS 1.0 and 1.1 are disabled

**BEAST (Browser Exploit Against SSL/TLS, 2011)**
Exploits a predictable IV bug in TLS 1.0 CBC mode. An attacker who can inject chosen
plaintext into the connection can decrypt it block by block.

**POODLE (Padding Oracle On Downgraded Legacy Encryption, 2014)**
Exploits SSL 3.0 padding rules. A variant (POODLE-TLS) also affects some TLS 1.0
implementations. Allows decryption of session cookies.

**CRIME and BREACH (2012-2013)**
Exploit TLS compression and HTTP response compression respectively. Compression leaks
information about secret values through size changes.

---

### Cipher Suites

A cipher suite is a named combination of algorithms that defines how a TLS session
is secured. Each suite specifies:

```
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
 |     |     |        |          |
 |     |     |        |          MAC / hash algorithm
 |     |     |        Encryption algorithm
 |     |     Authentication (server cert type)
 |     Key exchange algorithm
 Protocol
```

#### Cipher suite categories

**AEAD suites (Authenticated Encryption with Associated Data) -- required**

AEAD suites combine encryption and authentication in a single operation. There is no
separate MAC step that could be attacked independently. All cipher suites in this demo
are AEAD.

| Cipher suite | Key exchange | Encryption | Strength |
|---|---|---|---|
| `TLS_AES_256_GCM_SHA384` | ECDHE (TLS 1.3 built-in) | AES-256-GCM | Strongest -- recommended |
| `TLS_AES_128_GCM_SHA256` | ECDHE (TLS 1.3 built-in) | AES-128-GCM | Strong |
| `TLS_CHACHA20_POLY1305_SHA256` | ECDHE (TLS 1.3 built-in) | ChaCha20-Poly1305 | Strong -- faster on devices without AES hardware |
| `ECDHE-RSA-AES256-GCM-SHA384` | ECDHE | AES-256-GCM | Strong -- TLS 1.2 fallback |
| `ECDHE-RSA-AES128-GCM-SHA256` | ECDHE | AES-128-GCM | Strong -- TLS 1.2 fallback |

**Weak or broken suites to avoid**

| Pattern | Why it is dangerous |
|---|---|
| `_RSA_` key exchange (without ECDHE) | No forward secrecy -- compromising the private key decrypts past sessions |
| `_RC4_` | RC4 is broken -- biased keystream, practical attacks exist (RFC 7465) |
| `_DES_` or `_3DES_` | DES is broken (56-bit key). 3DES is deprecated (SWEET32 birthday attack) |
| `_NULL_` | No encryption -- authentication only |
| `_EXPORT_` | Intentionally weakened cipher suites from 1990s US export restrictions (FREAK attack) |
| Non-AEAD CBC suites | Vulnerable to padding oracle attacks (Lucky Thirteen, POODLE) |

---

### Forward Secrecy

Forward secrecy (also called Perfect Forward Secrecy or PFS) means that if a server's
long-term private key is later compromised, past sessions remain encrypted.

**Without forward secrecy (static RSA key exchange):**
```
Attacker records all encrypted traffic today.
Server's private key leaks next year.
Attacker decrypts all recorded sessions retrospectively.
Every password, token, and card ever sent is now exposed.
```

**With forward secrecy (ECDHE key exchange):**
```
Each TLS session generates a fresh ephemeral key pair.
The ephemeral private key is discarded at session end.
Compromising the server's long-term key tomorrow cannot decrypt sessions from today.
```

ECDHE (Elliptic Curve Diffie-Hellman Ephemeral) achieves this by using elliptic curve
cryptography to derive a shared session secret without either party sending their private
key. This demo enforces ECDHE-based cipher suites exclusively.

---

### X.509 Certificates

A TLS certificate serves one purpose: **proving the server is who it claims to be**.
Without a certificate the connection could be encrypted -- but the client would have no
way to know whether it is talking to the real server or an impostor.

#### Certificate anatomy

```
Certificate:
  Subject: CN=localhost, O=Crypto Demo, C=US
  Issuer: CN=localhost, O=Crypto Demo, C=US   <-- self-signed: issuer = subject
  Validity:
    Not Before: 2026-12-08
    Not After:  2027-12-08
  Subject Alternative Names:
    dns: localhost
    ip:  127.0.0.1
  Public Key: RSA 2048-bit
  Signature: SHA384withRSA
```

**Subject Alternative Name (SAN):** Modern browsers require the certificate to include
the hostname in the SAN extension. `CN=localhost` alone is no longer accepted. This demo
generates the certificate with `-ext "SAN=dns:localhost,ip:127.0.0.1"`.

#### Self-signed vs CA-signed

| Property | Self-signed (this demo) | CA-signed (production) |
|---|---|---|
| Issuer | The cert signs itself | A trusted Certificate Authority (Let's Encrypt, DigiCert, etc.) |
| Browser trust | Shows warning -- must be manually accepted | Trusted automatically -- no warning |
| Cost | Free | Free (Let's Encrypt) or paid |
| Use case | Local development, internal demos | Any public-facing service |
| Revocation | N/A | CRL / OCSP -- compromised certs can be revoked |

The self-signed certificate in this demo is stored in PKCS12 format (`.p12`). PKCS12
is the modern container standard for private keys and certificates. The older JKS (Java
KeyStore) format is a Java-proprietary format deprecated since Java 9.

---

### HTTP Strict Transport Security (HSTS)

HSTS is an HTTP response header that instructs the browser to **always** use HTTPS for
this origin, even if the user types `http://` or follows a plain HTTP link.

**Without HSTS:**
```
User types: localhost:8443
Browser tries: http://localhost:8443 first (default scheme)
Server redirects to: https://localhost:8443
Browser follows redirect
-- The initial HTTP request was sent before HTTPS was established
-- An attacker can intercept that first request (SSL stripping attack)
```

**With HSTS:**
```
Browser has seen the Strict-Transport-Security header before
Browser internally converts http:// to https:// before sending any request
No initial plaintext request is ever made
SSL stripping is prevented
```

This demo adds the following header to every HTTPS response:
```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

| Directive | Meaning |
|---|---|
| `max-age=31536000` | Remember this policy for 1 year (31,536,000 seconds) |
| `includeSubDomains` | Apply the same policy to all subdomains |
| `preload` (not set here) | Submit the domain to browsers' built-in HSTS preload list |

> **HSTS preload** is an additional layer where the domain is hardcoded into browser
> source code (Chrome, Firefox, Safari). The first request is HTTPS even on a brand
> new browser that has never visited the site before.

---

### Common TLS Attacks

| Attack | Year | Targets | Description |
|---|---|---|---|
| **BEAST** | 2011 | TLS 1.0 CBC | Exploits predictable IV in CBC mode to decrypt session data |
| **CRIME** | 2012 | TLS compression | Leaks secrets through compressed ciphertext size changes |
| **BREACH** | 2013 | HTTP compression | Similar to CRIME but attacks HTTP-level compression |
| **POODLE** | 2014 | SSL 3.0 / TLS 1.0 | Padding oracle -- forces downgrade to SSL 3.0 to exploit padding |
| **FREAK** | 2015 | Export cipher suites | Forces use of intentionally weak 512-bit RSA export keys |
| **Logjam** | 2015 | Weak DHE | Weak Diffie-Hellman params allow MITM to downgrade to 512-bit |
| **DROWN** | 2016 | SSLv2 on shared keys | SSLv2 decryption oracle breaks TLS 1.2 sessions sharing the same key |
| **SWEET32** | 2016 | 3DES / Blowfish | Birthday attack on 64-bit block ciphers in CBC mode |
| **HEARTBLEED** | 2014 | OpenSSL memory | Buffer over-read leaks server private key and memory contents |
| **Lucky Thirteen** | 2013 | CBC MAC timing | Timing side-channel in HMAC-then-pad CBC suites |

**How this demo mitigates them:**

| Mitigation | Attacks addressed |
|---|---|
| TLS 1.2 / 1.3 only | BEAST, POODLE, CRIME, FREAK, Logjam, DROWN |
| AEAD suites only (no CBC) | Lucky Thirteen, POODLE-TLS |
| No RC4 | RC4 NOMORE, biased keystream attacks |
| No DES / 3DES | SWEET32 |
| ECDHE mandatory | Logjam, FREAK, retroactive decryption |
| HSTS | SSL stripping (SSLstrip) |

---

### HTTP to HTTPS Redirect

This demo redirects all HTTP traffic to HTTPS with a **301 Moved Permanently** response:

```
Client                                          Server (port 8080)
  |                                               |
  |-- GET http://localhost:8080/swagger-ui.html ->|
  |                                               |
  |<-- 301 Moved Permanently --------------------|
  |    Location: https://localhost:8443/swagger-ui.html
  |                                               |
  | (Browser follows redirect to port 8443 over HTTPS)
```

**301 vs 302 for HTTPS redirects:**

| Status | Type | HSTS interaction |
|---|---|---|
| **301** (this demo) | Permanent -- browser caches the redirect | Combined with HSTS: browser skips HTTP entirely after the first visit |
| **302** | Temporary -- browser re-checks every time | No caching -- HTTP request is made on every visit |

Using 301 means that after the first visit, browsers cache the redirect and skip the
plain HTTP request entirely -- reducing the attack window to a single request.

---

### TLS in Enterprise Architecture

In production, TLS configuration depends on the architecture:

**Edge termination (most common)**
```
Internet  --HTTPS-->  Load Balancer (TLS terminates here)  --HTTP-->  App Server
                      (AWS ALB / Nginx / Cloudflare)
```
The application runs plain HTTP. TLS is managed entirely at the infrastructure layer.
Certificate rotation, cipher suite configuration, and HSTS are handled by the load
balancer or CDN -- not the application code.

**End-to-end TLS**
```
Internet  --HTTPS-->  Load Balancer  --HTTPS-->  App Server
```
TLS is re-established between the load balancer and the app server. Used in highly
regulated environments (PCI-DSS Level 1, HIPAA, FedRAMP) where internal traffic must
also be encrypted.

**This demo** runs TLS at the application layer (embedded Tomcat) to make every
configuration decision visible in the source code. In a real deployment, this
configuration would move to the infrastructure layer.

---

### What This Demo Configures

```properties
# HTTPS on port 8443
server.port=8443
server.ssl.enabled=true
server.ssl.key-store=file:certs/server.p12
server.ssl.key-store-type=PKCS12
server.ssl.key-alias=tls-demo

# TLS version enforcement
server.ssl.enabled-protocols=TLSv1.2,TLSv1.3

# Cipher suite allowlist (AEAD + ECDHE only)
server.ssl.ciphers=TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,\
  TLS_CHACHA20_POLY1305_SHA256,ECDHE-RSA-AES256-GCM-SHA384,\
  ECDHE-RSA-AES128-GCM-SHA256
```

And in `TlsConfig.java`:
- HTTP connector on port 8080 issues 301 redirects to `https://localhost:8443`
- HSTS header (`max-age=31536000; includeSubDomains`) added to every HTTPS response

---

### Verification

**In Swagger UI:**

```
Step 1  Open http://localhost:8080/
        Browser receives 301 -> follows to https://localhost:8443/swagger-ui.html
        Accept the certificate warning (self-signed)

Step 2  GET /tls/info
        Response:
        {
          "scheme":      "https",
          "isSecure":    true,
          "cipherSuite": "TLS_AES_256_GCM_SHA384",
          "keySize":     256
        }

Step 3  Open DevTools (F12) -> Network tab -> any request -> Response Headers
        Strict-Transport-Security: max-age=31536000; includeSubDomains
```

**With curl:**

```bash
# Confirm TLS 1.3 is used
curl -k -v https://localhost:8443/tls/info 2>&1 | grep -E "TLSv|cipher"
# * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384

# Confirm TLS 1.1 is rejected
curl -k --tlsv1.1 --tls-max 1.1 https://localhost:8443/tls/info
# curl: (35) OpenSSL SSL_connect: ... alert protocol version

# Confirm HTTP redirects (do not follow redirect)
curl -v http://localhost:8080/tls/info
# < HTTP/1.1 301 Moved Permanently
# < Location: https://localhost:8443/tls/info

# Confirm HSTS header is present
curl -k -I https://localhost:8443/tls/info | grep -i strict
# strict-transport-security: max-age=31536000; includeSubDomains
```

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
| VP-08 | Data in transit unencrypted (plain HTTP) | CWE-319 | HTTPS on port 8443, TLS 1.2/1.3 only, AEAD ciphers, HSTS | `config/TlsConfig.java` |

---

## VP-08 -- Data in Transit Unencrypted

### Was (phase-1 branch)

The application ran on `http://localhost:8080` with no TLS. Every credential, token,
and credit card number travelled as plaintext across the network -- readable to anyone
with access to the same network segment (Wi-Fi, same VPC, proxy, etc.).

```
POST http://localhost:8080/api/auth/login
Body: {"username":"alice","password":"pwd123"}   -- visible to any network observer
```

### Now (this branch)

The application runs on `https://localhost:8443` with TLS 1.3.

```
POST https://localhost:8443/api/auth/login
Body: [TLS 1.3 encrypted record -- opaque to any network observer]
```

**What is enforced:**
- TLS 1.0 and 1.1 disabled -- only TLS 1.2 and 1.3 accepted
- Cipher suite allowlist: AES-GCM and ChaCha20 only (authenticated encryption)
- ECDHE key exchange -- forward secrecy (past sessions safe if key later leaks)
- HSTS header -- browser will refuse to connect over HTTP after first HTTPS visit
- HTTP port 8080 kept open solely for the comparison demo via `/tls/info`

### Validation

```
GET https://localhost:8443/tls/info
=> { "isSecure": true, "cipherSuite": "TLS_AES_256_GCM_SHA384", "keySize": 256 }

GET http://localhost:8080/tls/info
=> { "isSecure": false, "cipherSuite": null, "note": "Traffic is plaintext -- A02 violation" }

curl -k --tlsv1.1 --tls-max 1.1 https://localhost:8443/tls/info
=> curl: (35) alert protocol version  -- TLS 1.1 rejected
```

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
