<#
Includes Papyrus [Papyrus] logging keys (bEnableLogging, bEnableTrace, bLoadDebugInformation)
set to 1 in every copy of Fallout4Custom.ini this install actually reads or bakes from.
Requires a full game restart to take effect. Log appears at:
  C:\Users\Victor\OneDrive\Документы\My Games\Fallout4\Logs\Script\Papyrus.0.log
#>

$Value = 1
$Keys = @('bEnableLogging', 'bEnableTrace', 'bLoadDebugInformation')

$Targets = @(
    "D:\Games\Fallout 4\fallout4\Fallout4Custom.ini",
    "C:\Users\Victor\OneDrive\Документы\My Games\Fallout4\Fallout4Custom.ini",
    "C:\Users\Victor\OneDrive\Документы\My Games\Fallout4\Fallout4Custom.ini.base",
    "C:\Users\Victor\OneDrive\Документы\My Games\Fallout4\Fallout4Custom.ini.baked"
)

function Set-PapyrusSection {
    param([string]$Path, [int]$Value, [string[]]$Keys)

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warning "Not found, skipped: $Path"
        return
    }

    $original = Get-Content -LiteralPath $Path -Raw
    if ($null -eq $original) { $original = "" }
    $eol = if ($original -match "`r`n") { "`r`n" } else { "`n" }

    # Normalize to LF while processing, then restore a single consistent EOL style on write.
    $raw = $original -replace "`r`n", "`n"

    $sectionPattern = '(?ms)^\[Papyrus\][ \t]*\n((?:(?!^\[).*\n?)*)'
    $m = [regex]::Match($raw, $sectionPattern)

    if ($m.Success) {
        $body = $m.Groups[1].Value
        foreach ($k in $Keys) {
            $keyPattern = "(?im)^$k\s*=.*$"
            if ([regex]::IsMatch($body, $keyPattern)) {
                $body = [regex]::Replace($body, $keyPattern, "$k=$Value")
            } else {
                if ($body.Length -gt 0 -and -not $body.EndsWith("`n")) { $body += "`n" }
                $body += "$k=$Value`n"
            }
        }
        $raw = $raw.Substring(0, $m.Groups[1].Index) + $body + $raw.Substring($m.Groups[1].Index + $m.Groups[1].Length)
    } else {
        if ($raw.Length -gt 0 -and -not $raw.EndsWith("`n")) { $raw += "`n" }
        $raw += "[Papyrus]`n"
        foreach ($k in $Keys) { $raw += "$k=$Value`n" }
    }

    $raw = $raw -replace "`n", $eol
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $raw, $encoding)
    Write-Host "Updated: $Path"
}

foreach ($t in $Targets) { Set-PapyrusSection -Path $t -Value $Value -Keys $Keys }

Write-Host ""
Write-Host "Papyrus logging ENABLED in all ini copies. Restart the game fully for it to take effect."
