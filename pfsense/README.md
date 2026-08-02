##### pfsense items



md5 checksums for /usr/local/www for pfsense versions 2.2.1, 2.2.2, and 2.2.3 creatively named so they are hard to identify.

Suggested applications for hash files:

1. Stare at the hashes, be the hashes.

2. A little more practical: These are from a fresh install. Why not use them to find some suspicious stuff?

```
#  look for things not in the checksum file.
cd /usr/local

find ./www -type f | awk 'NR==FNR {a[$2]; next} !($NF in a) {print "UNLISTED: " $0}' checksum-file-name-here.md5 -


# verify checksums of matching files.
cd /usr/local

md5 -c [checksum] file

look over in nix folder for verify-md5.awk it will be easier.

```

[download old versions of pfsense](https://mirror.transip.net/pfsense/downloads/)


