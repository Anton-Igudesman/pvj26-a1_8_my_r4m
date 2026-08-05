$token = "016bd0d1-c2c0-4f69-b7a0-6e5828fe3bbe"
$collector = "100.80.0.83"
$ports = @(3389, 445)
$intervalSeconds = 5
$logPath = "C:\Windows\Temp\beacon_client.log"

function Send-Beacon($port) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect($collector, $port)
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($token + "`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        Start-Sleep -Milliseconds 200
        $stream.Close()
        $client.Close()
        return $true
    } catch {
        return $false
    }
}

while ($true) {
    foreach ($p in $ports) {
        $ok = Send-Beacon $p
        $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $status = if ($ok) { "OK" } else { "FAILED" }
        "$ts beacon -> ${collector}:${p} $status" | Out-File -FilePath $logPath -Append
    }
    Start-Sleep -Seconds $intervalSeconds
}
