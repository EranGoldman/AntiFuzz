# Security Policy

## Supported versions

Only the latest release on `main` receives security fixes. There are no
long-term support branches.

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's private reporting channel:

1. Go to <https://github.com/EranGoldman/AntiFuzz/security/advisories/new>.
2. Describe the issue, the affected version, and the impact.
3. Include a minimal reproduction (a path and the relevant configuration).

You will get an acknowledgement, an assessment, and a coordinated disclosure
timeline. Credit is offered unless you prefer to stay anonymous.

## No AI-generated vulnerability reports

This project does not accept speculative, machine-generated, or
unreproduced vulnerability reports. Before submitting:

- You must have **reproduced the issue yourself** against this repository.
- You must be able to explain the mechanism, not just "this looks unsafe".
- Automated scans may support your report, but they are not evidence on their own.

Reports that fail this bar are closed without detailed discussion. This is not
hostility to tooling; it is a defence of maintainer time.

## What AntiFuzz is responsible for

- Correct request classification (JSON vs. HTML vs. repeat probe).
- Failing closed when Redis or a third-party API is unavailable.
- Never persisting or logging client addresses beyond the counter window.
- Escaping all rendered content.

## What it is not responsible for

AntiFuzz is not a WAF, not a rate limiter, and not an access control system. If
it is bypassed, the origin application is still expected to enforce its own
authorisation and input validation.

## Deploying safely: client addresses

AntiFuzz reads `request.remote_addr`. Behind a reverse proxy, that value is the
proxy's address unless `ProxyFix` is enabled — and enabling it blindly is
dangerous.

- **Set `ANTIFUZZ_TRUST_PROXY=true` only when a proxy you control sits directly
  in front of the app.** Otherwise any client can spoof `X-Forwarded-For` and
  either evade the repeat-probe layer or implicate another address.
- Configure the proxy to *overwrite* the header
  (`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` in nginx),
  never to pass a client-supplied value through.
- If the app is reachable directly as well as through the proxy, bind it to
  loopback so only the proxy can reach it.

## Operational guidance

- Set `ANTIFUZZ_HASH_SALT` when running more than one worker or replica, so
  counter keys agree. Rotating the salt resets all counts; that is expected.
- Treat `RATELIMIT_STORAGE_URI` as a secret if it contains a password.
- Keep the container unprivileged and published on loopback; terminate TLS at
  the proxy.
- Do not put client addresses into logs, metrics labels, or error reports.

## Out of scope examples

- Volumetric denial of service (use your CDN or edge provider).
- Missing security headers on the 404 page when your proxy adds them.
- Bypassing the fuzzer by rotating addresses.
- Issues that require the attacker to already control the host or configuration.

## Disclosure

Once a fix is available, we publish a GitHub Security Advisory describing the
impact and the fix version. There is no bug bounty.
