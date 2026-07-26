### pfSense Commands
```bash
# Emergency firewall control
pfctl -F all                          # Flush all rules
pfctl -t blocked_ips -T add IP         # Block IP
pfctl -s state | grep IP              # Check connections

# Configuration
scp admin@IP:/cf/conf/config.xml ./    # Backup config
pfSsh.php playback config reload      # Apply changes

# Monitoring
tail -f /var/log/filter.log           # Monitor firewall
tcpdump -i em0 -n host IP             # Traffic analysis
```