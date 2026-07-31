# Wazuh Deployment Kit

A fully self-contained, offline deployment package designed for rapid setup in hostile or air-gapped environments.

* **Offline-Ready:** Pre-packaged with all required Docker containers and binary dependencies.
* **Fast Deployment:** Engineered for tight time constraints and unstable hosts.

Here is the complete blueprint for the `wazuh-field-kit` structure, deployment automation, and hardening runbook.

## Directory & File Layout

```Plaintext
wazuh-field-kit/
├── agents/                     # Pre-downloaded agent installers
│   ├── wazuh-agent-4.7.2-1.msi
│   ├── wazuh-agent-4.7.2-1.x86_64.rpm
│   └── wazuh-agent_4.7.2-1_amd64.deb
├── bin/                        # Local offline binary utilities
│   ├── curl
│   ├── docker-compose          # Standalone compose binary
│   ├── jq
│   ├── ncat
│   └── yq
├── certs/                      # SSL/TLS certificates & generation tools
│   ├── admin-key.pem
│   ├── admin.pem               # Indexer security admin cert & key
│   ├── certs.tar.gz            # Pre-generated bundle for nodes
│   ├── root-ca.pem             # Internal CA cert
│   └── wazuh-certs-tool.sh     # Offline cert generator script
├── checksums.txt               # SHA256 integrity signatures
├── compose/                    # Offline-adapted docker-compose stack
│   ├── config/                 # Mounted container configurations & certificates
│   │   ├── config.yml
│   │   ├── wazuh-certs-tool.sh
│   │   └── wazuh_indexer_certs/
│   │       ├── admin-key.pem
│   │       ├── admin.pem
│   │       ├── indexer-key.pem
│   │       ├── indexer.pem
│   │       ├── root-ca.key
│   │       ├── root-ca.pem
│   │       ├── wazuh.dashboard-key.pem
│   │       ├── wazuh.dashboard.pem
│   │       ├── wazuh.indexer-key.pem
│   │       └── wazuh.indexer.pem
│   └── docker-compose.yml
├── configs/                    # Hardened rules, decoders & agent policies
│   ├── local_decoder.xml
│   ├── local_rules.xml
│   └── shared_agent.conf
├── docs/                       # Quick runbook & fast troubleshooting commands
│   └── RUNBOOK.md
├── images/                     # Pre-pulled image tarballs (.tar / .tar.gz)
│   ├── wazuh-certs-generator_v0.0.4.tar
│   ├── wazuh-dashboard.tar
│   ├── wazuh-indexer.tar
│   └── wazuh-manager.tar
└── scripts/
    ├── 00-preflight.sh
    ├── 01-load-images.sh
    ├── 02-deploy.sh
    ├── 03-healthcheck.sh
    ├── enroll-helper.ps1
    └── enroll-helper.sh
```

> **Note on Certificate Symlinks:**
> `indexer.pem` and `indexer-key.pem` inside `compose/config/wazuh_indexer_certs/` are symlinked (or aliased) directly from `wazuh.indexer.pem` and `wazuh.indexer-key.pem`.
> This ensures OpenSearch/Wazuh Indexer can load generic cert paths in `opensearch.yml` without needing hardcoded host-specific filenames.

---

## Competition Runbook: Field-Kit Operation

### Setup
Load the Kit onto the Wazuh Host VM

Mount your `wazuh-field-kit` directory as a ISO file, shared folder, or drag-and-drop it into your **Wazuh Host VM**.

### Run the Deployment Scripts

Log into your Wazuh Host VM via terminal and run the sequence:

```BASH
cd wazuh-field-kit/

# 1. Run host checks
sudo ./scripts/00-preflight.sh

# 2. Test offline image loading
sudo ./scripts/01-load-images.sh

# 3. Deploy the stack (Cert generation + Docker Compose)
sudo ./scripts/02-deploy.sh

# 4. Verify stack readiness
sudo ./scripts/03-healthcheck.sh
```
## Configuration

### Phase 1: Pre-Execution Hardening

1. **Change all default passwords instantly** before enrolling endpoints:
```bash
docker exec -it wazuh.indexer /usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh -a
```

2. **Enable an Enrollment Password** to block hostile nodes from registering as rogue agents:
* Set the authorization secret inside `wazuh.manager`:
```bash
docker exec -it wazuh.manager sh -c 'echo "CompSecretPass123!" > /var/ossec/etc/authd.pass'
docker exec -it wazuh.manager sh -c 'chmod 640 /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass'
```

* Enable authorization password checking in `/var/ossec/etc/ossec.conf`:
```xml
<auth>
  <use_password>yes</use_password>
</auth>
```

---

### Phase 2: Rapid Agent Deployment

#### Method A: Automated Helper Scripts (Recommended)

* **Linux:**
```bash
# Optional: Host the kit over HTTP from your Wazuh host for fast network pulls
# python3 -m http.server 8000 --directory wazuh-field-kit/

sudo ./scripts/enroll-helper.sh 10.0.0.5
```


* **Windows (PowerShell Administrator):**
```powershell
.\scripts\enroll-helper.ps1 -ManagerIP "10.0.0.5" -RegistrationPassword "CompSecretPass123!"
```



#### Method B: Manual Fallback Execution

* **Linux (Debian/Ubuntu):**
```bash
WAZUH_MANAGER='10.0.0.5' WAZUH_REGISTRATION_PASSWORD='CompSecretPass123!' dpkg -i agents/wazuh-agent_4.7.2-1_amd64.deb
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

* **Windows (PowerShell Administrator):**
```powershell
msiexec.exe /i agents\wazuh-agent-4.7.2-1.msi /q WAZUH_MANAGER="10.0.0.5" WAZUH_REGISTRATION_PASSWORD="CompSecretPass123!"
net start WazuhSvc
```

---

### Phase 3: Post-Enrollment Lockout

Once your targeted endpoints show as connected in the dashboard, close enrollment capabilities so red teams cannot exploit port 1515:

```bash
# Option 1: Restrict port 1515 on host firewall (UFW example)
ufw deny 1515/tcp

# Option 2: Comment out port 1515 binding in compose/docker-compose.yml and restart manager
docker compose -f compose/docker-compose.yml up -d --force-recreate wazuh.manager
```

---

### Phase 4: Emergency Troubleshooting Commands

* **Manager dropping events / queue full:**
```bash
docker exec -it wazuh.manager /var/ossec/bin/wazuh-control status
docker exec -it wazuh.manager tail -n 100 /var/ossec/logs/ossec.log
```


* **Verify agent status from CLI:**
```bash
docker exec -it wazuh.manager /var/ossec/bin/manage_agents -l
```


* **Verify rules are parsing correctly:**
```bash
docker exec -it wazuh.manager /var/ossec/bin/wazuh-logtest
```


* **Reset Elastic/Indexer credentials on manager:**
```bash
docker exec -it wazuh.manager /var/ossec/bin/wazuh-keystore -f indexer -k daemon -v <password>
```



---

## Proxy & Cert Generator Configuration

When running certificate generation behind an enterprise or competition proxy, use this compose snippet:

```yaml
# Wazuh App Copyright (C) 2017, Wazuh Inc. (License GPLv2)
services:
  generator:
    image: wazuh/wazuh-certs-generator:0.0.4
    hostname: wazuh-certs-generator
    volumes:
      - ./config/wazuh_indexer_certs/:/certificates/
      - ./config/config.yml:/config/certs.yml
    environment:
      - HTTP_PROXY=<YOUR_PROXY_ADDRESS_OR_DNS>

# Command to generate certs offline:
# docker compose -f generate-indexer-certs.yml run --rm generator
```