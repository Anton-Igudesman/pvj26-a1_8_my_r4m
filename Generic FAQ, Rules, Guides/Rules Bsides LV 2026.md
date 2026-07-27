# Pros V Joes CTF Rules

Version: DRAFT 0.1  
Last updated: 2025-10-08  
Authority: Pros V Joes / CTF Factory / BSides Organizers

---

## Table of contents

[Overview and guiding principles](#1-overview-and-guiding-principles)

[Definitions and roles](#2-definitions-and-roles)

[Game timeline and triggers](#3-game-timeline-and-triggers)

[Network and environment](#4-network-and-environment)

[Phase rules and allowed actions](#5-phase-rules-and-allowed-actions)

[Firewalls and traffic rules](#6-firewalls-and-traffic-rules)

[Scorebot, beacons, and scoring](#7-scorebot-beacons-and-scoring)

[Economy and ZenCart storefront](#8-economy-and-zencart-storefront)

[Tools, software, and third-party items](#9-tools-software-and-third-party-items)

[Prohibited actions](#10-prohibited-actions)

[Dispute resolution and appeals](#11-dispute-resolution-and-appeals)

[Safety, ethics, and conduct](#12-safety-ethics-and-conduct)

[Post-game hotwash and disclosures](#13-post-game-hotwash-and-disclosures)

[Appendix: sample scoring table, beacon spec, timeline diagram](#14-appendix)

## 1. Overview and guiding principles

Pros V Joes is a live CTF that combines Blue team practice, Red team realism, and pro mentorship. It is a controlled, private network exercise designed to be educational and fun.
Three priorities, in order:
Learn

Have fun

Win if you can

Short version: this is a training exercise. Treat it like a lab with people inside. Be professional. Do not be malicious.

## 2. Definitions and roles

These are the canonical meanings used throughout the rules.
Gold Team: Central organizers and referees. They run Scorebot, manage the network, arbitrate disputes, and publish rule clarifications. Gold Team may make binding rulings during the event. All rulings must be recorded and posted to Slack.

Red Team: Pro offensive staff whose job is to compromise Blue Team networks, implant persistence, and provide educational debrief. Red Team may also sell items in ZenCart under Gold oversight.

Blue Team (Joe): Participant team defending a designated network. Each Blue Team has a Captain.

Joe Captain: Blue team lead and point of contact with Gold. Responsibilities include approving major changes, coordinating purchases, and submitting appeals for the team.

Blue Pro: On-call mentor assigned to Blue teams. May advise and suggest, but cannot act as the Blue Team operator unless explicitly authorized by Gold.

Scorebot: The scoring engine (Scorebot 3.0) that monitors services, receives beacons, and calculates leaderboard points.

Scored Service: A service or host designated in the Blue Team handout that Scorebot monitors for availability and correctness.

Beacon: A signed telemetry message submitted to Scorebot that indicates Red has control of a host.

Joecoin (JC): In-game currency exchanged for services in ZenCart.

Recon Window: A controlled window before public start when Red can enumerate targets. See section 3 for details.

Phase 0 / Phase 1 / Hotwash / Phase 2 / Scorched Earth: See section 3 for exact meanings and triggers.

## 3. Game timeline and triggers

All times are local to the event and will be posted in the Slack channel. Gold Team will publish an official timeline prior to the event. Below is the canonical flow.
T minus X (Pre-game): All teams receive VPN credentials and Blue handouts.

Recon Window (Red early access): Red receives early, limited access for reconnaissance and pre-positioning. Recon Window is 24 hours prior to the official game start unless Gold publishes otherwise. During Recon, Red may perform both passive and active reconnaissance, as well as limited non-destructive exploitation, as described below.

---

### Phase 1 — Defensive Phase (Official start announced by Gold Team)

Duration: announced pre-game (typical: 3 to 4 hours). Gold will announce start and end times in Slack.

Blue: defend. No offensive operations allowed by Blue.

Red: active offense. Beacons and persistence permitted.

Hotwash (Intermediary checkpoint): Occurs approximately midway through the game. Minimal disclosure from Red to Blue. This is a controlled sync to enable learning and triage. Hotwash length will be announced.

### Phase 2 — Purple / Offensive Phase

Start: declared by Gold at the end of Phase 1 or after Hotwash.

Duration: announced pre-game.

Blue: may perform authorized offensive actions against other Blue teams only. See rules for authorization and limits.

Red: continues offensive operations unless Gold modifies their role.

Scorched Earth (Final combat phase):

Start: explicitly declared by Gold and announced in Slack. This is the last phase. Some destructive actions may be allowed by Gold, but certain actions remain strictly prohibited even during Scorched Earth. See section 10.

Post-game / Debrief: All teams debrief. Red must disclose persistence techniques used. Scorebot finalization and appeals are handled after this stage.

Gold Team will always announce phase transitions through Slack and voice if possible. No unsanctioned or inferred phase changes count.

## 4. Network and environment

Each Blue team receives a dedicated network subnet and one authoritative DNS server. Example subnets will be published pre-game.

Only traffic within the designated aggregate private address space is allowed for offensive actions. The allowed aggregate will be published in handouts and is the only permitted target space.

External network access is simulated and tightly controlled. No internet routable address is a valid target unless Gold explicitly adds it and communicates the change.

Gold maintains backups and the right to restore hosts. Gold will log and announce any restores and refund points as appropriate.

## 5. Phase rules and allowed actions

Recon Window

Red: permitted active reconnaissance and limited exploitation intended to simulate real-world dwell. Red may not deploy destructive payloads or actions that render hosts unusable during Recon. Red must document Recon actions and provide them in the post-game disclosure.

Blue: may not perform offensive actions.

### Phase 1 — Defensive

Blue allowed actions

Hardening, patching, local threat hunting, forensic triage, and configuration changes that do not render hosts unreachable.

No outbound or inbound IP-blocking that prevents Scorebot checks or violates firewall rules (section 6).

Blue prohibited actions

Offensive operations, interdiction of Scorebot, deletion of system files that break remote access or host availability.

Red: permitted full offensive operations within rules; beacons allowed for scoring; persistence allowed within non-destructive bounds.

Hotwash
Red may share limited information. Hotwash is not a full disclosure and does not constitute a forensic data dump unless Gold specifies otherwise.

### Phase 2 — Purple

Blue teams may conduct offensive operations against other Blue teams only after Gold declares Purple open.

Blue may not attack Red team assets unless Gold explicitly authorizes.

Blue offensive actions must conform to the general prohibitions in section 10.

Scorched Earth
Gold will explicitly list any additional permissions for Scorched Earth. Absent explicit permission, actions in section 10 remain prohibited. Gold will also publish any destructive actions that are still banned.

## 6. Firewalls and traffic rules

We aim to preserve the effectiveness of host and network defenses without allowing trivial wins by locking out scoring or network telemetry. These rules apply to both host-based and network firewalls.

### Definitions

Ingress: traffic entering the defended network from outside.

Egress: traffic leaving the defended network to the outside.

Core firewall rules (clear, testable)
No IP source-based blacklisting: Defensive Players may not configure firewalls to block ingress based on a single IP, netblock, or hostname as a means to deny Red access. Blocking the entire internet is not allowed. Exceptions must be preapproved by Gold.

Service-based controls allowed: Blue may allow or deny traffic by port, protocol, or application. For example, allow TCP port 22, deny TCP port 6000. Service-based restrictions are permitted as long as they do not effectively block Scorebot checks.

No egress destination blocking: Blue may not block outbound traffic to entire destinations that prevent Scorebot or standard telemetry. Egress controls can be service-level, but they must include an "any destination" for Scorebot-monitored services.

Symmetric service rules for scoring: If you open ingress port P for inbound client-initiated traffic, do not create asymmetric rules that prevent the corresponding outbound connection required for Scorebot checks. Gold may require sample ACLs during pre-game certification.

Firewall modifications must be logged: Any significant firewall changes must be recorded and made available to Gold upon request.

Gold reserves the right to test: Gold can run verification scans and ask for a temporary rollback of rules if Scorebot scoring is impacted.

Examples
Allowed: Block outbound DNS to a private server, except allow 53/udp to Scorebot. Not allowed unless preapproved.

Not allowed: Block all egress to 100.80.0.0/21 to force Scorebot failures.

The spirit matters. Rule-lawyering to disable Scorebot or create non-obvious network black holes will draw penalties.

## 7. Scorebot, beacons, and scoring

Scorebot is authoritative for scoring. Gold Team publishes a Scorebot API spec prior to the event. Below are operational rules and an illustrative scoring table.

### Scorebot responsibilities

Periodic service checks: DNS lookup, ping, and protocol-specific checks for each scored service.

Beacon ingestion: accepts signed beacons from Red for asset compromise confirmation.

Leaderboard updates: published in near real time. Final results are posted after appeals and reconciliation have been completed.

### Service scoring process

DNS lookup: Scorebot queries the Blue team's authoritative DNS as specified in the handouts. Failure results in scoring penalties for the host.

Ping: Scorebot pings the host. Excessive ping failures trigger full-point docking for that asset.

Service checks: Scorebot attempts to connect to specific service ports and perform a shallow service verification (e.g., HTTP response, SSH banner, SMTP EHLO). Service-specific criteria will be published.

Beacon receipt: Valid beacons reduce Blue points and award Red points according to the beacon type and duration.

Beacon format and policy
Gold will publish the technical beacon spec prior to the game. Minimum elements:

Signed payload with Red member ID

Host identifier (DNS name and IP)

Timestamp and nonce

Minimal standardized format (e.g., HTTP POST JSON with HMAC signature)

Red must use the canonical beacon mechanism. Self-built beacons are permitted if they comply with the specification.

Beacons must uniquely identify the compromised host and not be used for data exfiltration or external attacks.

### Scoring transparency

Gold will publish:

Point values for common events (service up/down, beacon types).

The Joecoin exchange rate at the start of the game, and how often it can be updated.

Red will be told the beacon point values, and Blue will be told the scoring impact of being beaconed. Any secret scoring multipliers must be disclosed in the pre-game materials to avoid unfair surprises.

Example scoring table (illustrative)

| Event | Blue Points | Red Points |
| ------- | ------------- | ------------ |
| Service up for the period | +100 | 0 |
| Service is down full period | -300 | 0 |
| Simple beacon (user shell) | -150 (per interval) | +150 |
| Privilege escalation beacon | -300 (per interval) | +300 |

Restored service by Blue within N minutes
partial recovery credit per policy

Gold will provide the definitive table.

## 8. Economy and ZenCart storefront

The ZenCart storefront is where game points are converted to Joecoins and where teams purchase game resources.
Currency details
Joecoin symbol: JC

Starting exchange rate: The exchange rate is published before the game. Example: 100 leaderboard points = 1 JC. Gold may adjust the rate; any change will be announced and timestamped.

Store items
Blue purchases might include: threat intelligence reports, temporary mitigation tools, off-the-shelf forensics helpers, or insurance for future breaches.

Red purchases might include: temporary credential sets, vulnerability details, or controlled surrender of compromised assets.

Store rules
All transactions are final: Transactions are final unless Gold determines a backend error occurred.

Sync cadence: Scorebot and ZenCart synchronize every 5 minutes. Purchases may take up to the next sync to take effect on Scorebot. Gold will log every transaction.

Purchasing flow: If a team wants to add a new product to the storefront, they must coordinate with Gold and Red, as applicable. Red-provided items must be vetted by Gold before they are listed.

No external payments: All purchases must be via Joecoins in ZenCart. Real money for in-game advantage is strictly banned.

Anti-collusion: Gold monitors for collusion and may reverse transactions if gaming the economy to provide an unfair advantage.

Example store governance edge cases
Red selling a stolen flag back to Blue is allowed as a game mechanic only if Gold has approved the mechanism and it is recorded in storefront logs.

Trading between Blue teams via ZenCart requires Gold oversight.

## 9. Tools, software, and third-party items

Personal tools allowed: Bring your own laptop and single-user software (Wireshark, Event Log Explorer, local IDEs). Gold will not restrict which single-user tools you use.

No external server hosting: Teams may not run servers or persistent services on external cloud providers or external infrastructure. All servers must run inside the game network unless Gold explicitly authorizes otherwise.

Bringing software into the environment: If you want to introduce additional software into the game environment (for host-side installation or networked services), you must:

Notify Gold prior to introduction.

Provide licenses or binaries to Gold in advance when the software is proprietary or limited per licensing.

Install and configure it yourself on your allocated hosts in a manner that does not interfere with Scorebot.

Malware frameworks: Tools intended for vulnerability exploitation are permitted as single-user tools but prohibited from running as self-propagating agents. Self-propagation is banned (see section 10).

## 10. Prohibited actions

These are absolute and non-negotiable. Violations will result in penalties, up to and including expulsion.
Out-of-scope targeting: Attacking any asset outside the designated aggregate address space is forbidden.

Physical attacks: Any attack on physical layer assets or venue infrastructure is forbidden.

Internet routable addresses: Do not target internet routable addresses unless Gold explicitly authorizes. Intentional external attacks will be treated as real-world malicious activity.

Self-propagating malware: Worms and other self-propagating code are forbidden.

Denial of service: Intentional DoS or causing collateral DoS is forbidden. This includes flooding Scorebot or infrastructure components.

Destroying data or availability: Deleting system files, wiping disks, or performing actions that render a host unusable is prohibited until Gold explicitly permits destructive actions in Scorched Earth. Even then, certain destructive actions may remain banned.

Blocking Scorebot: Any action intended to prevent Scorebot from accurately scoring your assets is forbidden.

Unauthorized access to organizer systems: Do not access Gold Team systems, Scorebot internals, or administrative consoles.

External data exfiltration: No sending of real user data outside the game unless Gold gives explicit consent.

Social engineering on staff or other teams outside game scope: No attempts to coerce or socially engineer non-consenting parties, venue staff, or other teams that are not part of the game.

Gold will maintain a short list of “always prohibited even in Scorched Earth” actions in pre-game materials. Violations will result in immediate action.

## 11. Dispute resolution and appeals

Gold decisions are final in real-time, but we provide an appeals pathway.
Immediate contest: If you believe Gold made an incorrect real-time ruling that materially affects play, the Joe Captain can request an immediate review. Gold will log the request and respond within 30 minutes when possible.

Formal appeal: Submit a written appeal within 60 minutes of the incident. Include:

Event time

Team name

Clear description and evidence

Appeal panel: An appeals panel, chaired by Gold and consisting of two rotating senior staff members, will make the final determination within a published timeframe (generally within 24 hours of filing).

Provisional adjustments: Gold may apply provisional point adjustments pending the resolution of the final appeal.

Gold must publish all appeals rulings to Slack with a rationale for transparency.

## 12. Safety, ethics, and conduct

Follow the venue code of conduct. Harassment, threats, or unsafe behavior will result in expulsion.

Privacy: Do not publish personal data discovered during the game outside the post-game disclosure with Gold approval.

Professionalism: Be constructive during hotwashes. Red should avoid humiliating or undermining educational value.

## 13. Post-game hotwash and disclosures

Red must provide a written disclosure of persistence, exploitation paths, and mitigation recommendations in the post-game debrief.

Gold will publish sanitized post-game reports of major incidents and high-level remediation advice.

Teams should expect to participate in a 60- to 90-minute debrief, where both Red and Blue present their findings.

## 14. Appendix

### A. Sample timeline diagram

T-24h: Recon Window opens to Red
T-0: Phase 1 Defensive starts (Gold announces)
T+~3h: Hotwash (mid-game checkpoint)
T+~3.5h: Phase 2 Purple opens (Blue offensive allowed)
T+~7h: Scorched Earth declared (optional)
T+~8h: End of game, Post-game debrief
Actual times set in pre-game materials.

### B. Example scoring table (definitive table will be published pre-game)

Event
Blue impact
Red impact
Notes
Service up per interval
+100
0
Interval = Scorebot check window
Service down per interval
-300
0

Beacon simple
-150
+150
per check window while active
Beacon privilege escalation
-300
+300
per check window
Restore by Blue within 15 min
+50 recovery
0
partial credit

### C. Beacon technical spec (summary)

HTTP POST to Scorebot endpoint

JSON payload with host, IP, timestamp, nonce

HMAC-SHA256 signature using provided Red key

Duplicate detection and replay protection enforced by Scorebot

### D. Blue Team SOW summary (what Blue must do)

Maintain authoritative DNS for your subnet

Keep scored services responsive and properly configured

Triage, hunt, and attempt remediation of compromises

Coordinate purchases and big changes via Joe Captain

Document and log all major actions
