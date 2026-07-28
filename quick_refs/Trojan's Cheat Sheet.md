
## LD_PRELOAD

Add to bashrc/zshrc
```BASH
# Add to /etc/profile or /etc/bash.bashrc 
unset LD_PRELOAD 
readonly LD_PRELOAD 
export LD_PRELOAD
```

Clear the file and prevent anyone (even root) from writing to it 
```BASH
sudo truncate -s 0 /etc/ld.so.preload 
sudo chattr +i /etc/ld.so.preload
```
> [!NOTE]
> `chatter` makes a file Immutable

## SCP

### Quick Reference Table

|**Task**|**Command**|
|---|---|
|**Local File → Remote Box**|`scp file.txt user@remote_ip:/path/to/dest/`|
|**Remote File → Local Box**|`scp user@remote_ip:/path/to/file.txt /local/path/`|
|**Local Directory → Remote Box**|`scp -r /local/dir/ user@remote_ip:/path/to/dest/`|
|**Remote Directory → Local Box**|`scp -r user@remote_ip:/path/to/dir/ /local/path/`|
|**Use Custom SSH Port**|`scp -P 2222 file.txt user@remote_ip:/path/to/dest/`|
|**Use Specific SSH Key**|`scp -i /path/to/key.pem file.txt user@remote_ip:/path/to/dest/`|


### Essential Flags Cheat Sheet

- **`-r`** : **Recursive** (Required when transferring folders/directories).
    
- **`-P <port>`** : **Port** (Note the _uppercase_ `P` — standard SSH uses lowercase `-p`).
    
- **`-i <keyfile>`** : **Identity file** (Path to private SSH key).
    
- **`-C`** : **Compress** (Enables gzip compression during transit).
    
- **`-q`** : **Quiet mode** (Suppresses progress meter and output — useful inside scripts).
    
- **`-v`** : **Verbose** (Prints debug output to troubleshoot connection/auth failures).

## Grep

### 🚀 Basic Searching

|**Command**|**Description**|
|---|---|
|`grep "pattern" filename`|Search for `pattern` inside a specific file.|
|`grep "pattern" file1 file2`|Search across multiple files.|
|`grep -i "pattern" filename`|**Case-insensitive** search (matches `Pattern`, `PATTERN`, etc.).|
|`grep -w "word" filename`|Match **exact whole word** only (won't match `words` or `sword`).|
|`grep -v "pattern" filename`|**Invert match** (show lines that do _NOT_ contain the pattern).|
### 🔍 Context Lines (Showing Surrounding Code/Logs)

Great for debugging log files or reviewing code structure around a hit:

Bash

```
# Show 3 lines AFTER each match
grep -A 3 "ERROR" /var/log/syslog

# Show 3 lines BEFORE each match
grep -B 3 "ERROR" /var/log/syslog

# Show 3 lines BEFORE and AFTER (Context)
grep -C 3 "ERROR" /var/log/syslog
```

### ⚡ Patterns & Regular Expressions

|**Command**|**Description**|
|---|---|
|`grep "^start" filename`|Find lines that **start with** `start`.|
|`grep "end$" filename`|Find lines that **end with** `end`.|
|`grep "^$" filename`|Find **empty lines**.|
|`grep -E "pattern1|pattern2" file`|
|`grep -e "pattern1" -e "pattern2" file`|Alternative way to match multiple patterns.|


## CHMOD

Max is 777

| Value   | Owner | Group | Publix |
| ------- | ----- | ----- | ------ |
| Read    | 4     | 4     | 4      |
| Write   | 2     | 2     | 2      |
| Execute | 1     | 1     | 1      |
