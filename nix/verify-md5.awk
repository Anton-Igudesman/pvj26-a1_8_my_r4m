#!/usr/bin/awk -f
#remember to make it run chmod +x 
# parse line for the 32-character MD5 hash and the full file path string
#  using substr lets the filenames have parenthesis in the filename.
{
    # BSD format: MD5 (filename) = hash
    eq_sign = index($0, " = ")

    # Extract pieces based on known character positions
    file_name = substr($0, 6, eq_sign  - 7 )
    file_hash = substr($0, eq_sign + 3 )
}

# Process each file's integrity
{
    # Skip lines if the file doesn't exist to avoid hanging
    if (system("test -f \"" file_name "\"") != 0) {
        print "GONE : " file_name
        next
    }

    # Generate the actual hash of the file and capture the output in awk
    cmd = "md5 -q \"" file_name "\""
    cmd | getline actual_hash
    close(cmd)

    # Compare hashes and print the results
    if (file_hash == actual_hash) {
        print  "OK  : "  file_name
    } else {
        print  "FAIL : " file_name
    }

# derived from https://daemonforums.org/showthread.php?t=4202 and modified.
