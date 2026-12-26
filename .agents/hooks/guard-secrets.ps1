# PreToolUse hook for rusty-llmproxy: blocks accidental reads/prints of real `.env` files
# while still allowing safe template files like `.env.example`, `.env.sample`, `.env.template`.

$rawInput = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($rawInput)) {
    Write-Output '{"decision":"allow"}'
    exit 0
}

try {
    $payload = $rawInput | ConvertFrom-Json -ErrorAction Stop
} catch {
    # Fail open if input JSON cannot be parsed.
    Write-Output '{"decision":"allow"}'
    exit 0
}

$toolName = [string]$payload.toolCall.name
$argsObj = $payload.toolCall.args

function Deny([string]$reason) {
    $result = @{
        decision = 'deny'
        reason   = $reason
    } | ConvertTo-Json -Compress
    Write-Output $result
    exit 0
}

if ($toolName -eq 'read_file' -and $null -ne $argsObj.Path) {
    $fileName = [System.IO.Path]::GetFileName([string]$argsObj.Path)
    if ($fileName -match '(?i)^\.env(\..+)?$' -and $fileName -notmatch '(?i)^\.env\.(example|sample|template)$') {
        Deny "Blocked by env-secret-guard: do not read real '$fileName' files (use .env.example instead)."
    }
}

if ($toolName -eq 'run_command' -and $null -ne $argsObj.CommandLine) {
    $cmd = [string]$argsObj.CommandLine
    $envReadPattern = '(?i)\b(Get-Content|gc|type|cat|more|head|tail)\b[^\r\n;&|]*?(?<![\w.-])\.env(?!\.(example|sample|template)(?![\w.-]))(\.[\w.-]+)?(?![\w.-])'
    if ($cmd -match $envReadPattern) {
        Deny 'Blocked by env-secret-guard: command appears to read or print a real .env file (use .env.example instead).'
    }
}

Write-Output '{"decision":"allow"}'
