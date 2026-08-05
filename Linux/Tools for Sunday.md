# Tools for Sunday

## Audit Cloud Init

If a Python script imported this module, Python automatically generates a compiled .pyc file. Check its timestamp:
```BASH
ls -la /usr/lib/python2.7/dist-packages/cloudinit/ssh_util.pyc 2>/dev/null
```

> [!Note]
> If ssh_util.pyc exists, check its modification time (mtime). That timestamp tells you exactly when a script last executed or imported this module.

## Grep for Import

Grep your file system for any custom Python scripts that import this specific library:

```BASH
sudo grep -rn "cloudinit.ssh_util" /tmp /var/tmp /dev/shm /home /root 2>/dev/null
```

## Search for Flags

### Grep

```BASH
grep -EIrn "Flag:\s*[A-Z]{10,}" . 2>/dev/null
```

### Grep (Case-Insensitive / Obfuscated Variant)

```BASH
grep -EIrn "flag:\s*[a-z0-9]{10,}" -i . 2>/dev/null
```

### Find

```BASH
sudo find / \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune \
  -o -type f -exec grep -EIHn "Flag:\s*[A-Z]{10,}" {} + 2>/dev/null
```

## Regex to hunt for SSH keys

### Find
```BASH
sudo find /home /root /etc /var -type f \( -name "id_*" -o -name "authorized_keys*" -o -name "known_hosts*" -o -name "*.pem" \) 2>/dev/null
```

### Grep
```
sudo grep -EIrnl '^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9]+) AAAA[0-9A-Za-z+/]+' /home /root /etc /var 2>/dev/null
```

## Jerries Apache Unmasking
how to deal with red team masking apache and dropping traffic

### Status

```BASH
systemctl status apache2
○ apache2.service
     Loaded: masked (Reason: Unit apache2.service is masked.)
     Active: inactive (dead) since Mon 2026-08-03 23:47:42 UTC; 13min ago
   Main PID: 18490 (code=exited, status=0/SUCCESS)
        CPU: 5.931s
```

### CMDS
```BASH
sudo systemctl unmask apache2
sudo systemctl start apache2
sudo iptables -L INPUT -n -v --line-numbers
sudo iptables -D INPUT -p tcp --dport 80 -j DROP
```

## Beacon Hunting

nc to brute-force a connection to every port and filter for the ones that accept it

```BASH
nc -z -v -w 1 100.80.0.133 1-65535 2>&1 | grep -E "succeeded|open"
```

### Automated Probing Script (Bash)

If you find several open ports and want to automatically test which one is the beacon service by sending a test payload, you can use this quick bash loop.

It takes a list of open ports, sends a blank line (or a dummy command), and prints the response so you can identify the beacon:

```BASH
for port in 22 80 50007; do 
    echo -e "\n[*] Testing port $port..."
    echo "test" | nc -w 2 100.80.0.133 $port
done
```