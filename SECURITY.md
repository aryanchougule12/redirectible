# Security & responsible use

## Authorized testing only

`redirectible` is an active scanner: it sends live requests to find open
redirects. Use it **only** against systems you own or are explicitly authorized
to test — an in-scope bug-bounty (BBP) or vulnerability-disclosure (VDP)
program, your own application, or the bundled lab. Scanning systems without
authorization may be illegal and is not a supported use.

The tool is built to help you stay in bounds:

- **Scope lock** — every request passes a host allowlist; with no scope file it
  locks to the single target host, and an off-scope host is refused before the
  request is sent.
- **Rate limiting** — `--rate` and `--concurrency` bound the load you place on a
  target.
- **Authorization acknowledgement** — the first active scan on a machine must
  acknowledge authorized use.

These are guardrails, not a licence. You are responsible for having permission
for every host you scan.

## Handling findings

Evidence bundles can contain sensitive details about a target (URLs, headers,
tokens that appeared in a redirect chain). Treat a `report/` directory as
sensitive: don't commit it to a public repo, and share it only through the
program's disclosure channel.

## Reporting a vulnerability in redirectible itself

If you find a security issue in this project, please open a private report
rather than a public issue, and give maintainers reasonable time to respond
before any disclosure.
