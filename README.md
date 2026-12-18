# Qready

**Post-quantum readiness for your website, in minutes.**

Live page: **https://rayanban-bit.github.io/pqe/**

Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"). Browsers already offer hybrid post-quantum key exchange (`X25519MLKEM768`, ML-KEM from NIST FIPS 203), but many servers never accept it because of an old TLS library or a hand-written curve list. Qready finds exactly what blocks it and gives you the fix.

## What it does

| | Where | What you get |
|---|---|---|
| **Config fixer** | Web page | Paste an nginx, Apache, Caddy, HAProxy, Traefik, Node.js or Go TLS config. Qready flags what blocks post-quantum key exchange (curve lists without `X25519MLKEM768`, TLS 1.3 disabled, OpenSSL older than 3.5, `GODEBUG=tlsmlkem=0`, ...) and writes the corrected config. |
| **Code scanner** | Web page | Paste source code or a dependency file. Qready flags RSA, ECDSA, ECDH/X25519, Ed25519, RSA/EC-signed JWTs and classical-only crypto libraries, ranks key exchange first, and names the replacement (ML-KEM, ML-DSA) and a library for your language. |
| **Live check** | CLI | Connects to a site and reports whether it actually negotiates `X25519MLKEM768`. Exit codes make it a CI gate. |

The web page runs entirely in your browser. Nothing you paste is uploaded.

## Live check (CLI)

The command-line tool is called `pqe`. Requires Go 1.25+.

```sh
go install github.com/rayanban-bit/pqe/cmd/pqe@latest
pqe check example.com github.com:443
pqe check -json example.com      # machine-readable
```

Output:

```
PQ     github.com:443  X25519MLKEM768, TLS 1.3
NOT PQ example.com:443  X25519, TLS 1.3
       Server speaks TLS 1.3 but refuses X25519MLKEM768. ...
```

Exit codes: `0` every host is post-quantum, `1` at least one is not, `2` a host could not be reached.

## Repository layout

```
docs/            the web page (GitHub Pages serves this folder)
  index.html     the page
  style.css      the page's styles
  pqe.js         rules engine, no dependencies, also loadable in Node
cmd/pqe/         CLI entry point
internal/check/  live TLS handshake check
test/            tests for the rules engine
```

## Development

```sh
node --test test/*.test.js   # rules engine
go test ./...                # live check, against local TLS servers
```

To run the page locally, open `docs/index.html` in a browser, or `python3 -m http.server -d docs`.

## Limits

- A browser can't see which key exchange a server negotiates, so the live check lives in the CLI, not the page.
- The config fixer and code scanner use pattern rules, not a full parser. They catch the common blockers; always confirm with `pqe check` after deploying.
- If your site is behind Cloudflare or another CDN that already offers post-quantum TLS, browsers get it from the CDN. Qready is most useful for origins, internal services and self-hosted servers.
- Signatures (RSA, ECDSA) are flagged as lower priority: they only matter once a quantum computer exists, while recorded key exchange is at risk today.

## License

MIT
