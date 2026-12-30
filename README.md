# Artifact & Shell Hunter (ASH)

## Overview
ASH is a production-grade forensic triage tool built for SOC analysts to investigate compromises in edge appliances. It focuses on identifying specific indicators of compromise (IoCs) related to:
- **CVE-2020-29583**: Hard-coded credentials in Zyxel firewalls and AP controllers.
- **CVE-2019-8394 / CVE-2020-10189**: Unauthorized file uploads and webshell persistence in Zoho ManageEngine products.

## Features
- **Credential Auditor**: Scans configuration dumps and `/etc/shadow` clones for known hard-coded hashes (e.g., the `zyfwp` account).
- **Shell Hunter**: Analyzes web application directories for suspicious `.jsp`, `.jar`, and `.war` files using entropy analysis and keyword matching.
- **Log Correlator**: Matches file creation timestamps in upload directories against web access logs to identify the ingress point.
- **JSON/Markdown Reporting**: Generates actionable reports for incident response teams.

## Setup
```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
python src/cli.py --path /mnt/forensic_image/rootfs --output report.json
```

## Docker Usage
```bash
docker build -t ash-triage .
docker run -v /path/to/evidence:/data ash-triage --path /data --output /data/report.json
```