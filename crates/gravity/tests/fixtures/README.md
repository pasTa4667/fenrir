# Public, test-only TLS credentials

These DER fixtures are deliberately public and used only for hermetic in-memory TLS
tests. The private key is **not a secret** and must never be used for a real service.
The CA is not installed into any OS trust store. Tests explicitly trust it in memory.

Files: ca.der (test CA), server.der (localhost server certificate), server-key.der (PKCS#8).
Generated with OpenSSL using P-256, serverAuth + DNS:localhost, a non-CA leaf, and a
100-year lifetime starting December 2026. No external tools are needed to run tests.
Use these fixtures only for compatibility/verification tests, never production TLS.
