# Run ONLY with phone in airplane mode, hotspot active, other laptop networks disconnected.
$ErrorActionPreference = 'Stop'
$nonce = [Guid]::NewGuid().ToString('N')
$target = [Net.IPEndPoint]::new([Net.IPAddress]::Parse('198.51.100.42'),41413)
$udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
$udp.Client.ReceiveTimeout = 700
$enc = [Text.Encoding]::ASCII
$deadline = [DateTime]::UtcNow.AddSeconds(100)
$sent=0; $received=0; $unexpected=0; $errors=0; $confirmed=$false
try {
  Write-Host "Start offline Xray test on phone now"
  while ([DateTime]::UtcNow -lt $deadline) {
    $bytes = $enc.GetBytes("IGLA-QA-UDP:$nonce")
    try {
      [void]$udp.Send($bytes,$bytes.Length,$target); $sent++
      $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
      $reply = $enc.GetString($udp.Receive([ref]$from)); $received++
      if ($from.Address.Equals($target.Address) -and $from.Port -eq $target.Port -and $reply -cmatch "^IGLA-QA-ACK:${nonce}:[0-9a-f]{32}$") {
        $done = $enc.GetBytes($reply.Replace('IGLA-QA-ACK:','IGLA-QA-DONE:'))
        1..3 | ForEach-Object { try { [void]$udp.Send($done,$done.Length,$target) } catch {}; Start-Sleep -Milliseconds 100 }
        $confirmed=$true
        Write-Host 'PASS: matching Xray reply received; confirmation sent. Check phone report.'
        return
      }
      $unexpected++
    } catch [Net.Sockets.SocketException] { if($_.Exception.SocketErrorCode -ne [Net.Sockets.SocketError]::TimedOut){$errors++; if($errors -le 3){Write-Host ("Socket error: "+$_.Exception.SocketErrorCode)}}; Start-Sleep -Milliseconds 200 }
  }
  throw 'No matching reply before timeout'
} finally { $udp.Dispose(); Write-Host "sent=$sent received=$received unexpected=$unexpected socketErrors=$errors confirmed=$confirmed" }
