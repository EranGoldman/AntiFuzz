# Privacy Policy

AntiFuzz is designed so that there is almost nothing to protect. This document
describes exactly what the software stores, and — just as importantly — what it
does not.

## What AntiFuzz stores

When a request results in a 404, AntiFuzz needs to know whether the same client
has missed before. To do that it stores **one integer per client**:

- **Identifier:** a SHA-256 hash of the client address, salted with a
  per-instance secret (`ANTIFUZZ_HASH_SALT`, or a random value per process).
  The raw address is never written anywhere by this package.
- **Value:** a counter (`int`).
- **Lifetime:** bounded by `ANTIFUZZ_TTL_SECONDS`, 3600 seconds by default.

Storage is either:

- **In memory** (default): a dictionary inside the running process. It disappears
  when the process stops.
- **Redis** (when `RATELIMIT_STORAGE_URI` is set): keys of the form
  `antifuzz:404:<hash>` with `EXPIRE 3600` set on the first hit. The bundled
  Compose sidecar runs Redis with persistence disabled
  (`--save "" --appendonly no`).

## What AntiFuzz does not do

- **No cookies.** Error pages and the health endpoint set no cookies, and nothing
  is written to the browser.
- **No database.** There is no schema, no migration, no user table, no historical
  record. Nothing durable is created.
- **No analytics or telemetry.** The package contains no analytics SDK and phones
  nothing home.
- **No third-party assets.** The 404 template loads no fonts, scripts, or images
  from external hosts. It uses system fonts only.
- **No access to request bodies or user data.** Only the path and the client
  address are read; the body, headers, and identity of the user are ignored.
- **No data written to logs.** A client address is not logged, and hashes are not
  logged either. Failures in Redis or in the joke API are logged as warnings or
  debug messages without request details.

## The optional dad joke

If `ANTIFUZZ_ENABLE_JOKE=true`, first-time HTML 404s may include a joke fetched
from `https://icanhazdadjoke.com/`.

- The request sends only an `Accept` header and a `User-Agent`.
- **No client address, path, header, or user data is sent.**
- The call has a 2.5s timeout and fails closed: if the API is slow or down, the
  page renders without a joke.

Leave the flag at its default (`false`) if you want zero outbound requests.

## What lives outside this package

Infrastructure you run around AntiFuzz has its own behaviour:

- **Access logs.** The bundled container runs gunicorn with
  `--access-logfile -`, which writes request lines including client addresses to
  stdout. That is standard web-server behaviour, not something AntiFuzz records.
  Remove the flag (or switch to a log provider you trust) if that is not
  acceptable for you.
- **Reverse proxies and CDNs** record addresses on their own.
- **Redis** holds only short-lived counters, and only if you enable it.

Whoever deploys AntiFuzz is the data controller for that infrastructure. The
software's contribution is deliberately minimal.

## Data subject requests

Because the package stores no identifiable data and nothing durable, there is no
record to export or erase. A client's counter is gone within the TTL, and its key
cannot be reversed to an address without the salt.

## Changes

Material changes to this policy are recorded in the repository history and, for
releases, in the release notes.

## Contact

Open an issue at <https://github.com/EranGoldman/AntiFuzz/issues> for questions
about this policy. Do not include client addresses or other personal data in
issues.
