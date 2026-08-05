# RBMG Linux Incident Response Playbook

## Purpose

This is the living, step-by-step response playbook for the Red Ball Market
Global CTF engagement. Build and follow it in order. Do not skip ahead when a
later action could interrupt a scored service or required access.

## Operating principle

Keep the business service functioning while investigating and containing the
threat. Prefer narrow, reversible, evidence-based changes.

---

## Step 1 — Establish and protect service availability

### Objective

Identify what the assigned host must provide, prove that it currently works,
and define how to test it before and after every change.

### Why this is first

Service availability is the primary scoring factor. A defensive action that
breaks a scored service can cause more immediate harm than the condition it was
intended to fix.

### Actions

1. Confirm that the host is assigned to our team.
2. Identify the scored or business-critical service on the host.
3. Record its hostname, IP address, protocol, and port.
4. Identify the process and service unit responsible for it.
5. Run a non-destructive health check and record the expected result.
6. Identify obvious dependencies such as DNS, database, authentication,
   containers, mounted storage, and other local services.
7. Record where the service configuration and logs are located.
8. Record the current service state before making any change.

### Host record

```text
Host name:
IP address:
Operating system:
Assigned owner:

Scored service:
Protocol and port:
Process/PID:
Systemd unit or container:
Configuration path:
Log location:
Dependencies:

Health-check command:
Expected healthy result:
Current result:
Checked at:
```

### Change gate

Do not change SSH, users, firewall rules, packages, services, or application
files until all of these are known:

- the scored service;
- a repeatable health check;
- the likely blast radius of the proposed change; and
- a rollback or recovery path.

### Completion criteria

Step 1 is complete when:

- the host and service are entered in the team tracker;
- the service has a recorded healthy or unhealthy baseline;
- the responsible process and major dependencies are identified; and
- the operator can repeat the health check after every later action.

### Stop and escalate when

- the scored service is unknown;
- the service is already unavailable;
- the host may be outside our assigned scope;
- the health check requires unknown credentials; or
- Gold Team and the handout provide conflicting requirements.
