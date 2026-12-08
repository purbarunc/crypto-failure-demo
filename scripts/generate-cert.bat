@echo off
REM Generates a self-signed PKCS12 keystore for the TLS demo.
REM Run once from the project root before starting the application.
REM
REM Output: certs\server.p12
REM Password: changeit (demo only -- use a strong password in production)

echo Generating self-signed TLS certificate...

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

echo.
echo Certificate generated: certs\server.p12
echo Start the application with: gradlew.bat bootRun
echo Then open: https://localhost:8443/swagger-ui.html
