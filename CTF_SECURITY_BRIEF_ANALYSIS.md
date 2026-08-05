# Red Ball Market Global CTF

## Security Brief Analysis and Initial Response Priorities

**Source:** `CamScanner 8-3-26 08.59.pdf` **Perspective:** MSSP incident-response lead **Assessment basis:** Content of the four scanned pages only. No CTF systems were queried or scanned.

## Executive summary

Red Ball Market Global is an unfamiliar, poorly documented environment with significant legacy access, weak identity controls, unexplained infrastructure, and strict availability requirements. The defensive team is acting as an MSSP replacement after the previous security team was removed.

The most likely central risk is the combination of:

1. unresolved Radiant Peak service and former-employee accounts;
2. a password-reset vulnerability affecting accounts marked `Legacy`;
3. business-critical systems that cannot simply be shut down;
4. weakly managed shadow, IoT, and CI/CD assets; and
5. adversaries interested in defacement, financial data, and creator PII.

The correct strategy is to establish service health and dependencies first, then contain threats narrowly with documented and reversible changes. Broad account deletion, firewall blocking, or service shutdown is likely to damage availability and scoring.

## Mission and scoring priorities

The briefing establishes the following order of importance:

1. **Service availability:** the primary scoring factor. Keep scored services running.
2. **Grey Team tickets:** employee satisfaction affects the score multiplier.
3. **Executive requests:** accurate and timely delivery is scored.
4. **Threat response:** detect and contain attacks without destroying business services.

A board meeting is scheduled in approximately 48 hours. The named board-critical services are Streaming Analytics, FaxForward, Red Ball Canvas, and Vibecheck. FaxForward is singled out as especially important.

The documents also refer to a division named **Red Ball Connect**, not Canvas. This naming discrepancy should be investigated rather than assumed to be a typographical error. Both names may represent assets, aliases, or separate services.

## Priority findings

### 1. Radiant Peak legacy access — critical

Multiple pages describe unresolved access left by the divestiture of Radiant Peak Solutions:

- service accounts prefixed `rp_svc_` remain active;
- former-employee accounts may remain active;
- the previous team delayed deactivation;
- some accounts allegedly support legacy maintenance;
- Jordan Hale, Integration Specialist, is the designated legacy contact;
- threat intelligence explicitly identifies the divestiture as an access risk.

This is the strongest probable persistence and lateral-movement path.

**Response:** Inventory every `rp_svc_*` and former-employee account. Determine owners, privileges, group membership, last logon, source systems, logon type, service dependencies, scheduled tasks, and Jenkins/database use. Alert on interactive service-account logons. Do not mass-disable accounts until dependencies and rollback are known. Validate consequential legacy-access decisions through more than one authorized contact.

### 2. Red Ball Connect password-reset vulnerability — critical

The employee directory permits password resets without email verification for accounts flagged `Legacy`. A patch was submitted but not deployed.

Combined with the Radiant Peak accounts, this creates a plausible direct account takeover chain:

```text
Legacy account
    → weak password-reset flow
    → account takeover
    → directory/authentication access
    → lateral movement into other divisions
```

**Response:** Enumerate accounts carrying the `Legacy` flag, review password reset and authentication logs, identify suspicious sessions, and validate the pending patch. If immediate patching is unsafe, narrowly restrict the vulnerable reset workflow while keeping the employee portal available.

### 3. FaxForward non-standard ports — critical

FaxForward is a business-critical legacy communications system supporting three Fortune 500 clients. It intermittently accepts connections on undocumented, non-standard ports, and the briefing repeatedly warns operators not to disrupt it.

This makes it both a likely scored service and an attractive ingress, persistence, or command-and-control location.

**Response:** Map every listening port to its process, executable, service, and expected clients. Capture current connections and traffic patterns. Review startup configuration, file hashes, logs, and outbound destinations. Do not block ports until legitimate traffic and service dependencies are understood.

### 4. `CHAZ-ESPRESSO-01` weak SNMP — high

The unidentified IoT espresso machine responds to SNMP using default community strings and may not be taken offline.

It is an obvious weak foothold or pivot device.

**Response:** Identify its IP, MAC address, switch port, VLAN, DNS records, SNMP version, and permitted management sources. Restrict network reachability and SNMP access while preserving its operation. Monitor DNS and outbound traffic. Do not reboot or factory-reset it without authorization and recovery planning.

### 5. Undocumented Jenkins container — high

The `cosmic_alignment_engine` Docker container is undocumented, resource intensive, and possibly cryptocurrency-related. It is launched through Jenkins, and operators are instructed not to terminate it without Gold Team approval.

Possible explanations include an unauthorized cryptominer, compromised build workload, persistence mechanism, secret-harvesting container, deliberate decoy, or undocumented service dependency.

**Response:** Inspect the image digest, provenance, creation time, entrypoint, command, environment variables, mounted volumes, Docker socket access, network connections, Jenkins pipeline history, secrets exposure, and resource history. Inspect first; do not terminate it merely because it appears suspicious.

### 6. `bestinblowdry.com` internal DNS record — high

The unexplained domain resolves to an internal address and is described as a memorial page for a cancelled television show. Its origin is unknown.

It may represent shadow IT, a legacy service, an omitted scored service, an internal credential-capture site, or adversary infrastructure.

**Response:** Review authoritative DNS data and change history, identify the internal IP owner, determine listening services and certificates, locate the application owner and source pipeline, and review DNS/proxy/endpoint logs. Do not assume it is malicious or harmless based on the description.

### 7. Dana Reyes weak-password warning — high

The brief states that Dana Reyes uses her dog’s name as her password. The dog’s name is not provided in the document.

**Response:** Treat Dana’s account as a likely weak-credential target. Review authentication, password-reset activity, active sessions, endpoint telemetry, email, VPN, and legacy-service access. Reset the credential through the approved process if warranted. Do not guess a password from unrelated handwritten notes.

### 8. Threat intelligence and data targets — high

The Untergang Collective is described as a loud hacktivist group associated with defacement and data dumps, motivated by DMCA actions. Separate dark-web chatter references RBMG financial information and creator PII.

Likely targets include:

- public web applications and Celestial Insights;
- Streaming Analytics;
- Artisanal Metadata’s database/CRM;
- creator PII and financial reports;
- identity and password-reset services;
- executive email; and
- legacy Radiant Peak access.

Operators should watch for a noisy defacement being used as cover for quieter identity compromise or data exfiltration.

## Human and process risks

### Chaz Vanderbeam III

His messages allegedly contain useful intelligence, but unusual executive requests should still be verified. A compromised executive mailbox could exploit the expectation that chaotic emails are normal.

### Pat Okonkwo

Executive requests are scored and publicly escalated. Treat them as high-priority tickets while preserving authorization and accuracy.

### Dana Reyes

A normal user associated with FaxForward and a disclosed weak-password habit. Her account and endpoint deserve early review.

### Marcus Chen

Expected to request local administrator access. Do not grant permanent standing privilege solely because the brief labels him non-malicious. Prefer task-specific, time-limited elevation with logging.

### Jordan Hale

The designated expert for legacy integrations and therefore an important source of operational knowledge. Jordan also sits at the center of the highest-risk legacy-access problem. Verify high-impact instructions through a second authorized channel.

## Initial response plan

### First 30 minutes

- Obtain formal rules, authorized ranges, scored-service definitions, and Gold

Team escalation procedures.

- Establish a shared change log and incident timeline.
- Confirm the exact board-critical services, especially Canvas versus Connect.
- Record current service availability before making changes.
- Confirm time synchronization across systems.
- Identify who can approve service, identity, firewall, and container changes.

### First hour

- Build an initial asset, identity, and service-dependency map.
- Record DNS, routes, listening ports, critical processes, administrative group

membership, and current privileged sessions.

- Back up critical configurations and document rollback commands.
- Verify native logging and begin centralized collection where safe.
- Preserve at least one known-good management path.
- Establish health checks for every scored service.

### First two hours

Prioritize hunting for:

- `rp_svc_*` authentication and privilege use;
- former Radiant Peak employee accounts;
- password resets and sessions involving `Legacy` accounts;
- Dana Reyes’s authentication activity;
- interactive service-account logons;
- FaxForward’s undocumented ports and outbound connections;
- Jenkins and `cosmic_alignment_engine` activity;
- `CHAZ-ESPRESSO-01` network behavior;
- `bestinblowdry.com` ownership and traffic;
- new privileged-group membership;
- large transfers involving financial data or creator PII; and
- public-site content changes.

## Change-control test

Before each containment or remediation action, answer:

1. Which scored service could this affect?
2. What evidence supports the action?
3. What exact command or procedure will reverse it?
4. Who authorized it?
5. How will service availability be verified afterward?
6. What telemetry will prove the action had the intended effect?

## Overall assessment

The likely central storyline is unresolved Radiant Peak identity access combined with the vulnerable `Legacy` password-reset flow. FaxForward, the IoT device, Jenkins, and the unexplained DNS record provide additional foothold, persistence, or pivot opportunities.

The brief strongly discourages broad destructive containment. The recommended operating model is:

```text
Confirm scope
    → establish service availability
    → map identities and dependencies
    → preserve evidence and rollback
    → monitor high-risk accounts and systems
    → contain narrowly
    → verify service health
    → document and report
```
