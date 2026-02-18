# mnmap (Masini's Nmap) ⚡

A fast TCP port scanner + inventory + diff + alerts CLI tool. Inspired by nmap but focused on **storing scan results in SQLite** and **detecting changes between scans**.

## Features

- **TCP connect scan** — configurable ports, concurrency, rate limiting, per-connection timeout
- **SQLite storage** — every scan is persisted locally; schema created automatically
- **Diff** — compare any two scans to detect newly opened ports, closed ports, and fingerprint changes
- **Report** — terminal table or JSON output
- **Watch mode** — repeated scan → diff → report → optional webhook alert
- **Minimal probes** — TLS cert info (443/8443), HTTP HEAD (80/8080), SSH banner (22)
- **Webhook alerts** — POST JSON payload on changes (Slack-friendly endpoint)

## Install

```bash
go install github.com/nicholas-masini/mnmap@latest
```

Or build from source:

```bash
git clone https://github.com/nicholas-masini/mnmap.git
cd mnmap
go build -o mnmap .
```

## Quick Start

### Scan

```bash
# Scan a single host on the top 100 ports
mnmap scan --target 192.168.1.1

# Scan a CIDR range on specific ports
mnmap scan --target 10.0.0.0/24 --ports "22,80,443,3000-3010"

# Scan with probes enabled and a tag
mnmap scan --target example.com --ports top1000 --probe --tag "prod"

# Scan from a targets file with rate limiting
mnmap scan --targets hosts.txt --ports "80,443" --rate 500 --concurrency 100
```

### Report

```bash
# Show the latest scan as a table
mnmap report

# Show a specific scan as JSON
mnmap report --scan <scan-id> --format json
```

### Diff

```bash
# Compare latest scan with previous
mnmap diff

# Compare specific scans
mnmap diff --from <scan-id-1> --to <scan-id-2>

# JSON output
mnmap diff --format json
```

### Watch

```bash
# Scan every 10 minutes, alert on changes
mnmap watch --target 192.168.1.0/24 --ports "22,80,443" --every 10m

# With webhook alerts
mnmap watch --target example.com --ports top100 --every 5m --webhook https://hooks.slack.com/...
```

## Commands & Flags

### `scan`

| Flag            | Default    | Description                                              |
| --------------- | ---------- | -------------------------------------------------------- |
| `--target`      |            | Host, IP, or CIDR (repeatable)                           |
| `--targets`     |            | File with targets, one per line                          |
| `--ports`       | `top100`   | Port spec: `22,80,443`, `3000-3010`, `top100`, `top1000` |
| `--concurrency` | `200`      | Max concurrent connections                               |
| `--rate`        | `0`        | Tokens/sec rate limit (0 = unlimited)                    |
| `--timeout`     | `800ms`    | Per-connection timeout                                   |
| `--retries`     | `0`        | Retry count (0–2)                                        |
| `--store`       | `scans.db` | SQLite database path                                     |
| `--tag`         |            | Optional scan tag                                        |
| `--probe`       | `false`    | Enable minimal service probes                            |

### `diff`

| Flag       | Default    | Description                              |
| ---------- | ---------- | ---------------------------------------- |
| `--store`  | `scans.db` | SQLite database path                     |
| `--from`   | `previous` | Source scan: ID, `latest`, or `previous` |
| `--to`     | `latest`   | Target scan: ID, `latest`, or `previous` |
| `--format` | `table`    | Output: `table` or `json`                |

### `report`

| Flag       | Default    | Description               |
| ---------- | ---------- | ------------------------- |
| `--store`  | `scans.db` | SQLite database path      |
| `--scan`   | `latest`   | Scan ID or `latest`       |
| `--format` | `table`    | Output: `table` or `json` |

### `watch`

Inherits all `scan` flags plus:

| Flag        | Default | Description                  |
| ----------- | ------- | ---------------------------- |
| `--every`   | `10m`   | Interval between scans       |
| `--webhook` |         | URL to POST change alerts to |

## Database

All data is stored in a local SQLite file (default `scans.db`). The schema is created automatically on first use. Tables:

- **scans** — scan metadata (ID, timestamps, config, tag)
- **hosts** — resolved targets per scan
- **ports** — port states per host per scan
- **fingerprints** — probe results (TLS certs, HTTP headers, SSH banners)

## Webhook Payload

When changes are detected and `--webhook` is set, mnmap POSTs:

```json
{
  "scan_id": "...",
  "timestamp": "2025-01-15T10:30:00Z",
  "summary": { "opened": 2, "closed": 1, "changed": 0 },
  "changes": [
    {
      "ip": "10.0.0.1",
      "port": 443,
      "proto": "tcp",
      "type": "opened",
      "details": { "state": "open" }
    },
    {
      "ip": "10.0.0.1",
      "port": 8080,
      "proto": "tcp",
      "type": "opened",
      "details": { "state": "open" }
    },
    {
      "ip": "10.0.0.2",
      "port": 22,
      "proto": "tcp",
      "type": "closed",
      "details": { "previous_state": "open" }
    }
  ]
}
```

## Project Structure

```
mnmap/
├── main.go                  # Entry point
├── cmd/                     # CLI commands (cobra)
│   ├── root.go
│   ├── scan.go
│   ├── diff.go
│   ├── report.go
│   └── watch.go
└── internal/
    ├── scan/                # Target expansion, port parsing, scanner engine
    ├── store/               # SQLite schema, models, queries
    ├── diff/                # Diff logic between two scans
    ├── report/              # Table and JSON formatters
    ├── alert/               # Webhook alerting
    └── probe/               # Minimal service probes (TLS, HTTP, SSH)
```

## Running Tests

```bash
go test ./... -v
```

## License

MIT
