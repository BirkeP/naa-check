
<#
.SYNOPSIS
    Audits the Configuration Manager Network Access Account policy.

.DESCRIPTION
    Reads CCM_NetworkAccessAccount from the local ConfigMgr policy store.
    Identifies cleartext versus sealed account values and checks cleartext
    domain accounts against Active Directory.

    Does not decrypt or disclose stored credentials.

.NOTES
    Run elevated or as SYSTEM.
    Requires access to the ConfigMgr WMI namespace.
#>

[CmdletBinding()]
param()

function Test-SealedSecret {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $false
    }

    if ($Value -match '(?i)PolicySecret|CDATA|\bDPAPI\b') {
        return $true
    }

    $compact = $Value -replace '\s', ''

    if ($compact.Length -ge 40 -and
        $compact -match '^[0-9A-Fa-f]+$') {
        return $true
    }

    if ($Value.Length -ge 80 -and
        $Value -notmatch '[\\@]') {
        return $true
    }

    return $false
}

function Get-AccountSam {
    param([string]$Name)

    if ($Name -match '^[^\\]+\\(.+)$') {
        return $Matches[1]
    }

    if ($Name -match '^([^@]+)@.+$') {
        return $Matches[1]
    }

    return $Name
}

function Get-AccountDirectoryInfo {
    param([string]$Name)

    try {
        Add-Type -AssemblyName System.DirectoryServices `
            -ErrorAction Stop

        $sam = Get-AccountSam $Name

        $root = [ADSI]'LDAP://RootDSE'
        $domain = [string]$root.defaultNamingContext

        if (-not $domain) {
            throw 'Could not determine default naming context.'
        }

        $escaped = $sam.Replace('\', '\5c').
            Replace('*', '\2a').
            Replace('(', '\28').
            Replace(')', '\29')

        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.SearchRoot = [ADSI]("LDAP://$domain")
        $searcher.Filter = "(&(objectClass=user)(sAMAccountName=$escaped))"

        foreach ($property in @(
            'distinguishedName',
            'sAMAccountName',
            'userAccountControl',
            'adminCount',
            'memberOf'
        )) {
            [void]$searcher.PropertiesToLoad.Add($property)
        }

        $result = $searcher.FindOne()

        if (-not $result) {
            return [PSCustomObject]@{
                Found  = $false
                Account = $Name
                Groups = @()
                Flags = @()
            }
        }

        $flags = @()
        $uac = [int]$result.Properties['useraccountcontrol'][0]

        if ($uac -band 2) {
            $flags += 'Disabled'
        }

        if ($uac -band 65536) {
            $flags += 'Password never expires'
        }

        if ($uac -band 524288) {
            $flags += 'Unconstrained delegation'
        }

        if ($uac -band 16777216) {
            $flags += 'Trusted for delegation'
        }

        if ([int]$result.Properties['admincount'][0] -eq 1) {
            $flags += 'adminCount'
        }

        return [PSCustomObject]@{
            Found   = $true
            Account = $Name
            Groups  = @($result.Properties['memberof'])
            Flags   = $flags
        }
    }
    catch {
        return [PSCustomObject]@{
            Found   = $false
            Account = $Name
            Groups  = @()
            Flags   = @()
            Error   = $_.Exception.Message
        }
    }
}

# Execution context
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$computer = Get-CimInstance Win32_ComputerSystem

Write-Output "Computer: $env:COMPUTERNAME"
Write-Output "Execution identity: $($identity.Name)"
Write-Output "Domain joined: $($computer.PartOfDomain)"
Write-Output ""

# Read ConfigMgr policy
try {
    $instances = @(
        Get-CimInstance `
            -Namespace 'root\ccm\policy\Machine\ActualConfig' `
            -ClassName 'CCM_NetworkAccessAccount' `
            -ErrorAction Stop
    )
}
catch {
    Write-Output "Policy: Could not read ConfigMgr policy."
    Write-Output "Error: $($_.Exception.Message)"
    return
}

Write-Output "NAA policy instances: $($instances.Count)"
Write-Output ""

if ($instances.Count -eq 0) {
    Write-Output "Account: none"
    return
}

# Inspect each policy instance
$index = 0

foreach ($instance in $instances) {
    $index++

    $username = [string]$instance.NetworkAccessUsername
    $password = [string]$instance.NetworkAccessPassword

    Write-Output "----- NAA instance $index -----"

    if ([string]::IsNullOrWhiteSpace($username)) {
        Write-Output "Account: empty"
        Write-Output "Kind: unknown"
    }
    elseif (Test-SealedSecret $username) {
        Write-Output "Account: sealed"
        Write-Output "Kind: not checked"
        Write-Output "Directory: not queried"
    }
    else {
        Write-Output "Account: $username"

        $directory = Get-AccountDirectoryInfo -Name $username

        if ($directory.Found) {
            Write-Output "Kind: domain"
            Write-Output "Directory: found"

            if ($directory.Flags.Count -gt 0) {
                Write-Output "Flags: $($directory.Flags -join '; ')"
            }

            if ($directory.Groups.Count -gt 0) {
                Write-Output "Groups: $($directory.Groups -join '; ')"
            }
        }
        elseif ($directory.Error) {
            Write-Output "Directory: lookup failed"
            Write-Output "Error: $($directory.Error)"
        }
        else {
            Write-Output "Directory: account not found"
        }
    }

    if ([string]::IsNullOrWhiteSpace($password)) {
        Write-Output "Password configured: no"
    }
    else {
        Write-Output "Password configured: yes"
        Write-Output "Password format: $(if (Test-SealedSecret $password) {
            'sealed'
        } else {
            'not identified as sealed'
        })"
    }

    Write-Output ""
}
