# DNS Guardian

DNS Guardian is a defensive CLI for inventorying trusted DNS records and
detecting unexpected changes during the Pros v Joes CTF.

It supports manual baseline creation, approved live capture, standing-data
imports, integrity validation, and checks through multiple explicit resolvers.

## Install

DNS Guardian requires Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --editable .
```

## Manual baseline inventory

Create a baseline containing one approved DNS record set:

```bash
dns-guardian baseline create www.example.com A \
    --value 192.0.2.20 \
    --value 192.0.2.21 \
    --output baseline.json
```

## Capture live DNS

Preview a live response without trusting or saving it:

```bash
dns-guardian baseline capture www.example.com A \
    --resolver 10.0.0.53
```

After reviewing the displayed response, explicitly approve and save it:

```bash
dns-guardian baseline capture www.example.com A \
    --resolver 10.0.0.53 \
    --approve \
    --output captured-baseline.json
```

A captured response may already be compromised. Capture never writes a trusted
baseline unless the operator supplies `--approve`.

## Expand and validate a baseline

Add another approved record set:

```bash
dns-guardian baseline add baseline.json mail.example.com MX \
    --value "10 mx1.example.com." \
    --value "20 mx2.example.com."
```

Validate the baseline schema and integrity seal:

```bash
dns-guardian baseline validate baseline.json
```

DNS names are normalized to lowercase absolute names. Multiple values belonging
to the same name and type are stored as one unordered record set. TTL values are
not compared exactly because cached TTLs naturally count down.

## Check for drift

Check every baseline object through one resolver:

```bash
dns-guardian baseline check baseline.json \
    --resolver 10.0.0.53
```

Keep multiple DNS viewpoints visible by repeating the resolver option:

```bash
dns-guardian baseline check baseline.json \
    --resolver 10.0.0.53 \
    --resolver 10.0.0.54
```

Produce a machine-readable report:

```bash
dns-guardian baseline check baseline.json \
    --resolver 10.0.0.53 \
    --json
```

Results are reported separately as `CLEAN`, `DRIFT`, or `ERROR`. Resolver
failures never count as clean results.

## Import standing data

Standing JSON can contain a list of approved DNS observations:

```json
[
  {
    "name": "www.example.com.",
    "type": "A",
    "rcode": "NOERROR",
    "answers": [
      {
        "name": "www.example.com.",
        "type": "A",
        "value": "192.0.2.20"
      }
    ]
  }
]
```

Import it into a new normalized and sealed baseline:

```bash
dns-guardian baseline import standing.json \
    --output imported-baseline.json
```

The source file is read-only. Import refuses to replace an existing output file.

## Direct query

Query one record without using a baseline:

```bash
dns-guardian query example.com A \
    --resolver 10.0.0.53
```

Add `--json` for machine-readable output.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Command completed or every checked object was clean |
| 1 | Confirmed DNS drift |
| 2 | Invalid command, input, or baseline |
| 3 | DNS query failed or the result was inconclusive |
| 4 | Baseline could not be created or updated |

## Security boundaries

DNS Guardian is an observation and comparison tool. It does not modify DNS,
flush caches, change resolver settings, or automatically remediate drift.

The SHA-256 integrity seal detects accidental baseline changes. Because the
digest is stored in the same file, it does not prevent an attacker from
replacing both the baseline and its digest. The current CLI does not provide
authenticated baseline signing. Protect baseline files with filesystem
permissions, restricted access, and trusted backups.

A captured baseline is only as trustworthy as the resolver and network at
capture time. Review captured answers before using `--approve`.

The DNSSEC authenticated-data flag is meaningful only when the selected
resolver is trusted to perform validation