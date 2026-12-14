#requires -Version 7.2
<#
.SYNOPSIS
Generates one or six real failed SQL authentication attempts for cases 02/04/05/06.
.DESCRIPTION
Run the corresponding numbered SQL setup file first. Requires network access to
the selected instance and SQL authentication. Does not configure networking,
disable password policy, or modify SQL objects. Uses fresh non-pooled connections.
An expected client error is not proof of audit ingestion or a Sentinel alert.
.EXAMPLE
.\Invoke-Sql14FailedAuthentication.ps1 -Server "example.database.windows.net,1433" -Case 05 -AllowTest
.EXAMPLE
.\Invoke-Sql14FailedAuthentication.ps1 -Server "example.database.windows.net,1433" -Case 02 -AllowTest -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Server,

    [Parameter(Mandatory)]
    [ValidateSet('02', '04', '05', '06')]
    [string]$Case,

    [switch]$AllowTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $AllowTest) {
    throw 'Explicit authorization required. Use -AllowTest only on the prepared disposable test account.'
}
if (-not ('System.Data.SqlClient.SqlConnection' -as [type])) {
    throw 'System.Data.SqlClient is unavailable in this PowerShell runtime. Use PowerShell 7 with this provider installed; no attempts were made.'
}

$database = if ($Case -eq '02') { 'SentinelSql14_Case02' } else { 'master' }
$userName = if ($Case -eq '02') { 'SentinelSql14_User02' } else { "SentinelSql14_Login$Case" }
$attempts = if ($Case -in @('05', '06')) { 6 } else { 1 }
$builder = [System.Data.SqlClient.SqlConnectionStringBuilder]::new()
$builder['Data Source'] = $Server
$builder['Initial Catalog'] = $database
$builder['Encrypt'] = $true
$builder['TrustServerCertificate'] = $false
$builder['Pooling'] = $false
$builder['ConnectRetryCount'] = 0
$builder['Connect Timeout'] = 10
$builder['Application Name'] = "SentinelSql14_Case$Case"
$builder['Enlist'] = $false

if (-not $PSCmdlet.ShouldProcess("$Server / $database / $userName", "Attempt $attempts deliberately incorrect SQL authentications")) {
    return
}

$started = [datetime]::UtcNow
$results = @()
for ($attempt = 1; $attempt -le $attempts; $attempt++) {
    $password = ConvertTo-SecureString ("WrongSql14!" + [guid]::NewGuid().ToString() + 'aA9') -AsPlainText -Force
    $password.MakeReadOnly()
    $credential = [System.Data.SqlClient.SqlCredential]::new($userName, $password)
    $connection = [System.Data.SqlClient.SqlConnection]::new($builder.ConnectionString, $credential)
    try {
        try {
            $connection.Open()
            throw 'Unexpected successful authentication. Stop and investigate the test-account setup.'
        }
        catch {
            $exception = $_.Exception.GetBaseException()
            if ($exception -isnot [System.Data.SqlClient.SqlException]) {
                throw
            }
            $numbers = @($exception.Errors | ForEach-Object Number)
            if (-not ($numbers | Where-Object { $_ -in @(18456, 18486) })) {
                throw "Attempt $attempt failed for a non-test reason (SQL errors: $($numbers -join ', ')): $($exception.Message)"
            }
            if ($numbers | Where-Object { $_ -notin @(18456, 18486, 3621) }) {
                throw "Attempt $attempt returned unexpected additional SQL errors: $($numbers -join ', '). $($exception.Message)"
            }
            $results += [pscustomobject]@{
                Case = $Case
                Attempt = $attempt
                TimeUtc = [datetime]::UtcNow
                TestUser = $userName
                Database = $database
                SqlError = $numbers -join ','
                Result = 'Client authentication rejected; verify audit action and identity in Sentinel'
            }
            Write-Host "Case $Case attempt $attempt/${attempts}: SQL authentication rejected ($($numbers -join ', '))."
        }
    }
    finally {
        $connection.Dispose()
        $password.Dispose()
    }
    if ($attempt -lt $attempts) { Start-Sleep -Seconds 1 }
}

if (([datetime]::UtcNow - $started).TotalMinutes -ge 10) {
    throw 'Attempts exceeded ten minutes; do not claim a threshold-rule test passed.'
}
$results
Write-Warning 'Only client rejection was checked. Confirm audit ingestion, LGIF/DBAF action, valid source IP, populated account, and actual analytics results. SQL authentication disabled or a missing test login can also return error 18456.'
