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

# Create Checksum or `02-deploy.sh` will fail
find . -type f ! -name "checksums.txt" -exec sha256sum {} + > checksums.txt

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

---

## Checksum from last update
```Plaintext
91eb852a17ff99b970de82913bc88e59a20123e5fa5473e843919494e29ba212  ./docs/Wazuh Deployment Book.md
57693d3135c366e7ca18e01aed96e808372505bb18215e4e0b2420cf04d9e59f  ./configs/local_decoder.xml
6476750d41315c9903d6d8a649feeb9a8df490b93847500795d087e720c855ef  ./configs/shared_agent.conf
a5c8ebd60cdf05cdd3379f203a7aa9de66fd253c0bf8468a1d243e6be8130cb3  ./configs/local_rules.xml
d889410d70dc1436aa7c23a1277d539c7b703406939d3ad99801be9c3663d425  ./agents/wazuh-agent-4.7.2-1.msi
af3ef12d1105f4191b68497d9d0dbfe7c35279ed6162c99c757b8bf3f85d7a31  ./agents/wazuh-agent-4.7.2-1.x86_64.rpm
07634abcf650370cfc44970c17d2311f58e70b1b3fd2cb1c2610c3a42f44528a  ./agents/wazuh-agent_4.7.2-1_amd64.deb
e5a34d5c48293cb3bd3a317990eb97f71373c6dc24354870ac55c50ffef886e3  ./compose/docker-compose.yml
75744d41386b49bd7bfdc0fc10a53d9f60e1726ed7a09492fc443a3fd97c153c  ./images/wazuh-dashboard.tar.gz
fd8060b1e4412278ccf7b193ceab4ebdf34c72ab1f919f6e7b859a511f006fec  ./images/wazuh-certs-generator.tar.gz
8567b09d2d889da72363c7f8466955ef78dd9426fcf55d07fffcfb94eda467ad  ./images/wazuh-manager.tar.gz
3a7165881cf6a1888e845e8d3827dc6cf31b3f9f42282f8aaee8141197d3af80  ./images/wazuh-indexer.tar.gz
eb947833e922b51f9a5925e33b21cae93a887ef22b32b4e41230674268021665  ./compose/config/wazuh-certs-tool.sh
65b1093a1bfaa363fac7d42b0b6c6bb92a068b7c82969ea3e2eeb01761db2905  ./compose/config/wazuh_indexer_certs/root-ca.pem
254a4beb0efdb0151f5febb2f91e8de8a79ef198637522aee2f765ebeadccbb4  ./compose/config/wazuh_indexer_certs/root-ca.key
3c90bd6afbf9a0491e8b02a96b2646cd3c9a4c7b8db22fc534a9e7f61dd7027a  ./compose/config/wazuh_indexer_certs/wazuh.dashboard.pem
3435fabff2fa003c44a4596b15ebcb6ca01d1a9f9f07b1bbc7a918e4d7481183  ./compose/config/wazuh_indexer_certs/wazuh.indexer.pem
e31a3d8bfd24b16bbe27ac75cbf4c76ebf5532db82fb3aed90b9907bfdd62b39  ./compose/config/wazuh_indexer_certs/admin.pem
065d3b9adb5fe51fa4defa3fe4a68d83df27002114a254e746193837608a4a03  ./compose/config/wazuh_indexer_certs/admin-key.pem
febcf8750e0d1381e64508a053800123fd9a04c4eb52fb315215c6d6775addc6  ./compose/config/wazuh_indexer_certs/indexer-key.pem
3435fabff2fa003c44a4596b15ebcb6ca01d1a9f9f07b1bbc7a918e4d7481183  ./compose/config/wazuh_indexer_certs/indexer.pem
febcf8750e0d1381e64508a053800123fd9a04c4eb52fb315215c6d6775addc6  ./compose/config/wazuh_indexer_certs/wazuh.indexer-key.pem
c1ae208eb2c5e74a459ca3ef6d3e267cba74a84903ab8ae9793b74614160a89f  ./compose/config/wazuh_indexer_certs/wazuh.dashboard-key.pem
612f7cd3224e2118497388b2eb46764473bdd05204ce6f39522751fbe903bffc  ./compose/config/config.yml
e45ae1805ceb3f816e9768fbbaba05d98a2dc9c5577f66395f37660941d88e19  ./bin/curl
94355be1d1d395040bbda1490f98d5c7627c30798a7955e1f2a78fda33a4b3e1  ./bin/docker-compose
fa52a4e758c63d38299163fbdd1edfb4c4963247918bf9c1c5d31d84789eded4  ./bin/yq
5942c9b0934e510ee61eb3e30273f1b3fe2590df93933a93d7c58b81d19c8ff5  ./bin/jq
328a7313830e97685b372ff4de89ee0161abe88c50a2250a0b34de7ff4fc6587  ./bin/ncat
aa63bca3b6ff6138e32c94d6e866d36631fef004d5598c382fe87da1bf88e88a  ./scripts/enroll-helper.ps1
16f1cc19461bc1dafdc4c9d010c1b45d7109f34c15d41c06823d6e58a97a3de4  ./scripts/02-deploy.sh
9cb4c5765bc1b71679b52f027315c475f772d7e590258483d311eef337a2a1a0  ./scripts/enroll-helper.sh
fa463aca3e8e73f00201bd2be8ebefdfb37982bd1fd45d7e62f5b70dd9f912e8  ./scripts/01-load-images.sh
ef69f1f4cc3bc4e030737fd2a2c91811d5ef42d37736177e1f9f782c89199bbe  ./scripts/00-preflight.sh
9242bbad32bec08618b1a4c1781043de4757c6bb84d49bcfb7c2c7b4888d8bbc  ./scripts/03-healthcheck.sh
```