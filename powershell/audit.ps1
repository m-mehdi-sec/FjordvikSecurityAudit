$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$serversFile = Join-Path $projectRoot 'input\servers.csv'
$eventsFile = Join-Path $projectRoot 'input\events.json'
$outputDirectory = Join-Path $projectRoot 'output\powershell'
$findingsFile = Join-Path $outputDirectory 'findings.csv'
$executionLog = Join-Path $outputDirectory 'execution.log'
$executionTimestamp = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
$inputValidationStatus = 'Not run'
$executionStatus = 'FAILED'
$serversAnalyzed = 0
$eventsAnalyzed = 0
$findingsTotal = 0
$highFindings = 0
$warningFindings = 0
$exitCode = 0
$findingsTemp = $null
$logTemp = $null

try {
    New-Item -ItemType Directory -Path $outputDirectory -Force -ErrorAction Stop | Out-Null
    [IO.File]::WriteAllText($executionLog, [string]::Empty, [Text.UTF8Encoding]::new($false))
}
catch {
    [Console]::Error.WriteLine("Error: Could not initialize PowerShell output files: {0}", $_.Exception.Message)
    exit 1
}

try {
    foreach ($inputFile in @($serversFile, $eventsFile)) {
        if (-not (Test-Path -LiteralPath $inputFile -PathType Leaf)) {
            throw "Required input file not found: $inputFile"
        }
    }

    $servers = @(Import-Csv -LiteralPath $serversFile -ErrorAction Stop)
    $eventsJson = Get-Content -LiteralPath $eventsFile -Raw -ErrorAction Stop
    $eventDocument = ConvertFrom-Json -InputObject $eventsJson -ErrorAction Stop
    $eventsProperty = $eventDocument.PSObject.Properties['events']

    if ($null -eq $eventsProperty) {
        throw 'The JSON document must contain an events array.'
    }
    if ($eventsProperty.Value -isnot [System.Array]) {
        throw 'The JSON document must contain an events array.'
    }

    $events = @($eventsProperty.Value)
    $serversAnalyzed = $servers.Count
    $eventsAnalyzed = $events.Count
    $inputValidationStatus = 'Passed'

    Write-Output 'Input validation status: Passed'
    Write-Output "Number of servers: $($servers.Count)"
    Write-Output "Number of authentication events: $($events.Count)"
}
catch {
    $inputValidationStatus = 'Failed'
    Write-Output 'Input validation status: Failed'
    [Console]::Error.WriteLine("Error: {0}", $_.Exception.Message)
    $exitCode = 1
}

function New-Finding {
    param(
        [string]$RuleID,
        [string]$Hostname,
        [string]$Priority,
        [string]$Description
    )

    [PSCustomObject][ordered]@{
        RuleID      = $RuleID
        Hostname    = $Hostname
        Priority    = $Priority
        Description = $Description
    }
}

function Get-R1Findings {
    param($Servers)

    foreach ($server in $Servers) {
        if ($server.endpoint_protection -ceq 'false') {
            New-Finding 'R1' $server.hostname 'HIGH' 'Endpoint protection is disabled.'
        }
    }
}

function Get-R2Findings {
    param($Servers)

    foreach ($server in $Servers) {
        $patchAgeText = [string]$server.patch_age_days
        $patchAge = 0
        if ($server.criticality -ceq 'high' -and
            $patchAgeText -cmatch '^[0-9]+$' -and
            [int]::TryParse($patchAgeText, [ref]$patchAge) -and
            $patchAge -gt 30) {
            New-Finding 'R2' $server.hostname 'HIGH' 'Critical server patch age exceeds 30 days.'
        }
    }
}

function Get-R3Findings {
    param($Events)

    $failedGroups = $Events |
        Where-Object { $_.result -ceq 'failed' -and $_.hostname -is [string] } |
        Group-Object -Property hostname -CaseSensitive

    foreach ($group in $failedGroups) {
        if ($group.Count -ge 3) {
            New-Finding 'R3' $group.Name 'WARNING' 'At least 3 failed events were recorded.'
        }
    }
}

function Get-R4Findings {
    param($Servers, $Events)

    $knownHostnames = @($Servers | ForEach-Object { $_.hostname })
    $eventHostnameGroups = $Events |
        Where-Object { $_.hostname -is [string] } |
        Group-Object -Property hostname -CaseSensitive

    foreach ($group in $eventHostnameGroups) {
        if ($knownHostnames -cnotcontains $group.Name) {
            New-Finding 'R4' $group.Name 'WARNING' 'Hostname from event is not present in servers.csv.'
        }
    }
}

if ($exitCode -eq 0) {
    try {
        $findings = @(
            Get-R1Findings -Servers $servers
            Get-R2Findings -Servers $servers
            Get-R3Findings -Events $events
            Get-R4Findings -Servers $servers -Events $events
        )

        foreach ($finding in $findings) {
            Write-Output "RuleID: $($finding.RuleID)"
            Write-Output "Hostname: $($finding.Hostname)"
            Write-Output "Priority: $($finding.Priority)"
            Write-Output "Description: $($finding.Description)"
            Write-Output ''
        }

        $findingsTotal = $findings.Count
        $highFindings = @($findings | Where-Object { $_.Priority -ceq 'HIGH' }).Count
        $warningFindings = @($findings | Where-Object { $_.Priority -ceq 'WARNING' }).Count

        if (Test-Path -LiteralPath $findingsFile -PathType Container -ErrorAction Stop) {
            throw "Findings export path is a directory: $findingsFile"
        }

        $findingsTemp = Join-Path $outputDirectory ("findings.csv.tmp." + [Guid]::NewGuid().ToString('N'))
        if ($findings.Count -eq 0) {
            $emptyFinding = New-Finding '' '' '' ''
            $emptyFinding | Export-Csv -Path $findingsTemp -NoTypeInformation -Force -ErrorAction Stop
            $csvHeader = Get-Content -LiteralPath $findingsTemp -TotalCount 1 -ErrorAction Stop
            [IO.File]::WriteAllText(
                $findingsTemp,
                $csvHeader + [Environment]::NewLine,
                [Text.UTF8Encoding]::new($false)
            )
        }
        else {
            $findings | Export-Csv -Path $findingsTemp -NoTypeInformation -Force -ErrorAction Stop
        }

        Move-Item -LiteralPath $findingsTemp -Destination $findingsFile -Force -ErrorAction Stop
        $findingsTemp = $null
        $executionStatus = 'SUCCESS'
    }
    catch {
        [Console]::Error.WriteLine("Error: Security analysis or findings export failed: {0}", $_.Exception.Message)
        $executionStatus = 'FAILED'
        $exitCode = 1
    }
}

if ($null -ne $findingsTemp -and (Test-Path -LiteralPath $findingsTemp)) {
    try {
        Remove-Item -LiteralPath $findingsTemp -Force -ErrorAction Stop
    }
    catch {
        [Console]::Error.WriteLine("Error: Could not remove temporary findings file: {0}", $_.Exception.Message)
        $executionStatus = 'FAILED'
        $exitCode = 1
    }
}

$logLines = @(
    "Execution timestamp: $executionTimestamp"
    "Input validation status: $inputValidationStatus"
    "Number of servers analyzed: $serversAnalyzed"
    "Number of authentication events analyzed: $eventsAnalyzed"
    "Total number of findings: $findingsTotal"
    "HIGH findings: $highFindings"
    "WARNING findings: $warningFindings"
    "Execution status: $executionStatus"
)
$logTemp = Join-Path $outputDirectory ("execution.log.tmp." + [Guid]::NewGuid().ToString('N'))

try {
    [IO.File]::WriteAllLines($logTemp, [string[]]$logLines, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $logTemp -Destination $executionLog -Force -ErrorAction Stop
    $logTemp = $null
}
catch {
    [Console]::Error.WriteLine("Error: Could not write execution log: {0}", $_.Exception.Message)
    $executionStatus = 'FAILED'
    $exitCode = 1
}

if ($null -ne $logTemp -and (Test-Path -LiteralPath $logTemp)) {
    try {
        Remove-Item -LiteralPath $logTemp -Force -ErrorAction Stop
    }
    catch {
        [Console]::Error.WriteLine("Error: Could not remove temporary execution log: {0}", $_.Exception.Message)
        $exitCode = 1
    }
}

if ($exitCode -ne 0) {
    exit $exitCode
}
