# Public, test-only TLS credentials

For `FakeDoh`. The private key is **not a secret** and must never be used for a real service. Tests trust
`ca.der` in memory; no system trust store has it. Its own key was deleted after signing.

| File | |
|---|---|
| `ca.der` | test CA |
| `valid.der` | `localhost`, 2020 to 2126 |
| `expired.der` | `localhost`, until 2021 |
| `early.der` | `localhost`, from 2100: what a clock far in the past makes of a valid certificate |
| `other.der` | `other.test`, 2020 to 2126 |
| `key.der` | the servers' key, P-256, PKCS#8 |

Made with OpenSSL 4.1 in December 2026.
