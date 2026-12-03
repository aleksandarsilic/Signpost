<#
.SYNOPSIS
  Sends a signed webhook to Signpost.

.EXAMPLE
  $env:SIGNPOST_WEBHOOK_SECRET = "local-demo-secret-0123456789"
  ./scripts/send-webhook.ps1

.EXAMPLE
  ./scripts/send-webhook.ps1 -Secret "demo-secret-0123456789" -EventType "invoice.paid" `
      -Body '{"type":"invoice.paid","data":{"id":"in_123","amount":4200}}'
#>
param(
  [string]$Url = "http://localhost:8080/webhooks/demo",
  [string]$Secret = $env:SIGNPOST_WEBHOOK_SECRET,
  [string]$EventType = "demo.ping",
  [string]$IdempotencyKey = [guid]::NewGuid().ToString(),
  [string]$Body = '{"type":"demo.ping","message":"hello from PowerShell"}'
)

if ([string]::IsNullOrWhiteSpace($Secret)) {
  throw "Provide -Secret or set SIGNPOST_WEBHOOK_SECRET."
}

$timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$signedPayload = "$timestamp.$Body"

$hmac = [System.Security.Cryptography.HMACSHA256]::new(
  [System.Text.Encoding]::UTF8.GetBytes($Secret)
)
try {
  $digest = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($signedPayload))
} finally {
  $hmac.Dispose()
}
$signature = ($digest | ForEach-Object { $_.ToString("x2") }) -join ""

$headers = @{
  "X-Signpost-Signature" = "t=$timestamp,v1=$signature"
  "X-Event-Type"         = $EventType
  "Idempotency-Key"      = $IdempotencyKey
}

$response = Invoke-RestMethod -Method Post -Uri $Url -Headers $headers `
  -ContentType "application/json" -Body $Body
$response | ConvertTo-Json -Depth 5
