# check_ssl_certificate2

A lightweight Nagios/Icinga-compatible monitoring plugin written in Go that checks TLS/SSL certificate expiration and validates certificate chains and SNI hostnames.

## Features

- Check how many days remain until a certificate expires
- Detect already-expired certificates
- Validate that the certificate matches the SNI hostname
- Optionally verify the full certificate chain against the system trust store
- Force IPv4 (`-4`) or IPv6 (`-6`) connections
- Reject local and private connection addresses with `--paranoid`
- Configurable connection timeout and critical threshold
- Includes performance data (`time=...`) for monitoring systems

## Installation

Please download from packages.

## Usage

```
Usage:
  check_ssl_certificate2 [OPTIONS]

Application Options:
      --timeout=       Timeout to wait for connection (default: 10s)
  -H, --hostname=      IP address or Host name (default: 127.0.0.1)
  -p, --port=          Port number (default: 443)
      --sni=           Specify hostname for SNI
      --verify-sni     Verify the SNI hostname against the certificate
      --verify-chains  Verify all certificate chains against the system trust store
  -c, --critical=      The critical threshold in days before expiry (default: 14)
  -4                   Use tcp4 only
  -6                   Use tcp6 only
      --paranoid       Reject local and private connection addresses
  -v, --version        Show version

Help Options:
  -h, --help           Show this help message
```

## Examples

### OK — certificate is still valid

```bash
./check_ssl_certificate2 -H 104.154.89.105 -p 443 --sni badssl.com
```

```
SSL CERTIFICATE OK - 218 day(s) left for this certificate. end date is [2022-05-17 12:00:00 +0000 UTC] on 104.154.89.105 port 443 sni badssl.com|time=0.598756s;;;0.000000;10.000000
```

### CRITICAL — certificate has expired

```bash
./check_ssl_certificate2 -H expired.badssl.com -p 443 --sni expired.badssl.com
```

```
SSL CERTIFICATE CRITICAL: this certificate expired 2373 day(s) ago. end date is [2015-04-12 23:59:59 +0000 UTC] on expired.badssl.com port 443 sni expired.badssl.com
```

### CRITICAL — SNI hostname does not match the certificate

```bash
./check_ssl_certificate2 -H badssl.com -p 443 --sni wrong.host.badssl.com --verify-sni
```

```
SSL CERTIFICATE CRITICAL: failed verify hostname [x509: certificate is valid for *.badssl.com, badssl.com, not wrong.host.badssl.com] on badssl.com port 443 sni wrong.host.badssl.com
```

### CRITICAL — certificate chain cannot be verified

```bash
./check_ssl_certificate2 -H self-signed.badssl.com -p 443 --sni self-signed.badssl.com --verify-chains
```

This returns an error because the server certificate is self-signed and cannot be validated against the system trust store.

### Restrict connection addresses

```bash
./check_ssl_certificate2 -H example.com --paranoid
```

Paranoid mode checks each resolved IP immediately before connecting and rejects
loopback, private, link-local, shared carrier-grade NAT, multicast, unspecified,
and other non-public addresses. Addresses assigned to the host's own network
interfaces are rejected as well, even when they are globally routable.
The [egressguard](https://github.com/monitoring-forge/egressguard) package also
rejects additional special-use ranges. NAT64 addresses in `64:ff9b::/96` are
checked against the policy for their embedded IPv4 address. A rejected
connection returns CRITICAL:

```
SSL CERTIFICATE CRITICAL: dial tcp 127.0.0.1:443: egressguard: destination address is blocked: 127.0.0.1 (tcp4) on 127.0.0.1 port 443 sni -
```

If the interface addresses cannot be listed, the connection is rejected as
CRITICAL. It is disabled by default; in particular, the default hostname
`127.0.0.1` is rejected when enabled. Network-level controls are still needed
where address translation or routing can map public addresses to internal
services.

## Exit codes

| Code | Status   | Meaning                               |
|-----:|:---------|:--------------------------------------|
|    0 | OK       | Certificate is valid and not expired  |
|    1 | WARNING  | (reserved, currently unused)          |
|    2 | CRITICAL | Connection failure or rejected address, expired certificate, invalid chain, or SNI mismatch |
|    3 | UNKNOWN  | Usage error or unexpected failure     |


## License

See [LICENSE](LICENSE).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## Verify release archives

Verify the build provenance of a downloaded release archive with the GitHub CLI:

```sh
gh attestation verify check_ssl_certificate2_linux_amd64.zip --repo monitoring-forge/check_ssl_certificate2
```

Use the downloaded archive name for other platforms. Attestations are available for releases published after this workflow was introduced.
