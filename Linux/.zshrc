# ==============================================================================
# Function: sshrun
# Description: Executes a local shell script on a remote SSH host via STDIN 
#              without uploading it, passes optional arguments, and logs all 
#              stdout/stderr locally to ~/.sshrun_logs/ with timestamp headers.
# Usage:       sshrun [-p port] user@host /path/to/script.sh [script_args...]
# Installation: Append to your ~/.zshrc file and run 'source ~/.zshrc'.
# ==============================================================================
sshrun() {
    # Ensures Zsh preserves the exit code of the ssh process through the pipe
    setopt LOCAL_OPTIONS PIPEFAIL

    local port="22"
    local OPTIND=1

    # Parse options (-p <port>)
    while getopts "p:" opt; do
        case "$opt" in
            p) port="$OPTARG" ;;
            *) echo "Usage: sshrun [-p port] user@host /path/to/script.sh [args...]"; return 1 ;;
        esac
    done
    shift $((OPTIND - 1))

    if [ "$#" -lt 2 ]; then
        echo "Usage: sshrun [-p port] user@host /path/to/script.sh [args...]"
        return 1
    fi

    local target="$1"
    local script="$2"
    shift 2

    # Extract target host/IP (removes 'user@' prefix if present)
    local remote_ip="${target#*@}"

    # Setup local log directory and filename timestamp
    local log_dir="$HOME/.sshrun_logs"
    mkdir -p "$log_dir"
    
    local timestamp=$(date +"%Y-%m-%d_%H-%M-%S")
    local script_name=$(basename "$script")
    local log_file="${log_dir}/${timestamp}_${remote_ip}_p${port}_${script_name}.log"

    echo "[+] Executing $script_name on $target (Port: $port)..."
    echo "[+] Log: $log_file"
    echo "--------------------------------------------------"

    # Execute, stream to terminal AND log to local file using tee
    {
        echo "=== SSH RUN EXECUTION LOG ==="
        echo "Timestamp : $(date)"
        echo "Target    : $target (IP/Host: $remote_ip)"
        echo "Port      : $port"
        echo "Script    : $script"
        echo "Args      : $*"
        echo "=========================================="
        echo ""

        ssh -p "$port" "$target" 'bash -s' -- "$@" < "$script"
        local exit_code=$?

        echo ""
        echo "=========================================="
        echo "Finished with exit code: $exit_code"
        return $exit_code
    } 2>&1 | tee "$log_file"
}