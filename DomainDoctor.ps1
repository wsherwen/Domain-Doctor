param(
    [Parameter(Mandatory = $true)]
    [string[]]$Domain,
    [Parameter(Mandatory = $true)]
    [string]$OutputCsv
)

function Get-DnsTool {
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) { return 'Resolve-DnsName' }
    elseif (Get-Command dig -ErrorAction SilentlyContinue) { return 'dig' }
    elseif (Get-Command nslookup -ErrorAction SilentlyContinue) { return 'nslookup' }
    else { throw "No DNS tool available." }
}
$DnsTool = Get-DnsTool

function Get-TxtRecords {
    param([string]$Name)
    switch ($DnsTool) {
        'Resolve-DnsName' {
            $o = @()
            try {
                $r = Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop
                foreach ($rec in $r) {
                    if ($rec.Strings) { $o += ($rec.Strings -join '') }
                    elseif ($rec.Text) { $o += ($rec.Text -join '') }
                }
            }
            catch {}
            return $o
        }
        'dig' {
            $out = & dig $Name TXT +short 2>$null
            if (-not $out) { return @() }
            return ($out | ForEach-Object { ($_ -replace '"', '').Trim() })
        }
        'nslookup' {
            $out = & nslookup -type=TXT $Name 2>$null
            if (-not $out) { return @() }
            $list = @()
            foreach ($line in $out) {
                $matches = [regex]::Matches($line, '"([^"]*)"')
                if ($matches.Count -gt 0) {
                    $list += (($matches | ForEach-Object { $_.Groups[1].Value }) -join '')
                }
            }
            return $list
        }
    }
}

function Get-MxHosts {
    param([string]$Domain)
    switch ($DnsTool) {
        'Resolve-DnsName' {
            try {
                $r = Resolve-DnsName -Name $Domain -Type MX -ErrorAction Stop
                return ($r | ForEach-Object { $_.NameExchange.TrimEnd('.') } | Sort-Object -Unique)
            }
            catch { return @() }
        }
        'dig' {
            $out = & dig $Domain MX +short 2>$null
            if (-not $out) { return @() }
            return ($out | ForEach-Object { ($_ -split '\s+')[-1].TrimEnd('.') } | Sort-Object -Unique)
        }
        'nslookup' {
            $out = & nslookup -type=MX $Domain 2>$null
            if (-not $out) { return @() }
            $hosts = @()
            foreach ($line in $out) {
                if ($line -match 'mail exchanger =\s*(\S+)') { $hosts += $matches[1].TrimEnd('.') }
                elseif ($line -match 'exchanger =\s*(\S+)') { $hosts += $matches[1].TrimEnd('.') }
            }
            return ($hosts | Sort-Object -Unique)
        }
    }
}

function Get-NSHosts {
    param([string]$Domain)
    switch ($DnsTool) {
        'Resolve-DnsName' {
            try {
                $r = Resolve-DnsName -Name $Domain -Type NS -ErrorAction Stop
                return ($r | ForEach-Object { $_.NameHost.TrimEnd('.') } | Sort-Object -Unique)
            }
            catch { return @() }
        }
        'dig' {
            $out = & dig $Domain NS +short 2>$null
            if (-not $out) { return @() }
            return ($out | ForEach-Object { $_.TrimEnd('.') } | Sort-Object -Unique)
        }
        'nslookup' {
            $out = & nslookup -type=NS $Domain 2>$null
            if (-not $out) { return @() }
            $hosts = @()
            foreach ($line in $out) {
                if ($line -match 'nameserver =\s*(\S+)') { $hosts += $matches[1].TrimEnd('.') }
            }
            return ($hosts | Sort-Object -Unique)
        }
    }
}

function Get-CNameTarget {
    param([string]$Name)
    switch ($DnsTool) {
        'Resolve-DnsName' {
            try {
                $r = Resolve-DnsName -Name $Name -Type CNAME -ErrorAction Stop | Select-Object -First 1
                if ($r) { return $r.NameHost.TrimEnd('.') } else { return $null }
            }
            catch { return $null }
        }
        'dig' {
            $out = & dig $Name CNAME +short 2>$null
            if (-not $out) { return $null }
            return ($out | Select-Object -First 1).TrimEnd('.')
        }
        'nslookup' {
            $out = & nslookup -type=CNAME $Name 2>$null
            if (-not $out) { return $null }
            foreach ($line in $out) {
                if ($line -match 'canonical name =\s*(\S+)') { return $matches[1].TrimEnd('.') }
            }
            return $null
        }
    }
}

function Test-DnssecEnabled {
    param([string]$Domain)
    switch ($DnsTool) {
        'Resolve-DnsName' {
            try { return [bool](Resolve-DnsName -Name $Domain -Type DS -ErrorAction Stop) } catch { return $false }
        }
        'dig' {
            $out = & dig $Domain DS +short 2>$null
            return [bool]$out
        }
        'nslookup' {
            try { return $false } catch { return $false }
        }
    }
}

function Get-MtaStsPolicyLines {
    param([string]$Domain)
    try {
        $url = "https://mta-sts.$Domain/.well-known/mta-sts.txt"
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 15
        if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) { return ($resp.Content -split "n" | ForEach-Object { $_.Trim() }) }
        else { return $null }
    }
    catch { return $null }
}

function Parse-MtaSts {
    param([string[]]$Lines)
    $o = [ordered]@{ Version = $null; Mode = $null; MaxAge = $null; Mx = @() }
    if (-not $Lines) { return $o }
    foreach ($line in $Lines) {
        if ($line -match '^version:\s*(.+)$') { $o.Version = $matches[1].Trim() }
        elseif ($line -match '^mode:\s*(enforce|testing|none)') { $o.Mode = $matches[1].Trim().ToLower() }
        elseif ($line -match '^max_age:\s*(\d+)') { $o.MaxAge = [int]$matches[1] }
        elseif ($line -match '^mx:\s*(.+)$') { $o.Mx += $matches[1].Trim() }
    }
    return $o
}

function Add-Row {
    param([ref]$Rows, [string]$Domain, [string]$Control, [int]$Score, [string]$Message)
    $Rows.Value += [pscustomobject]@{
        Domain  = $Domain
        Control = $Control
        Score   = $Score
        Message = ($Message -replace "r?n", ' ')
    }
}

$rows = @()
$allScores = @()

foreach ($d in $Domain) {
    $scores = @()

    $mxHosts = Get-MxHosts -Domain $d
    $nsHosts = Get-NSHosts -Domain $d
    $spfTxts = Get-TxtRecords -Name $d
    $spfRec = $spfTxts | Where-Object { $_ -match '^\s*v=spf1\b' } | Select-Object -First 1
    $dmarcRec = (Get-TxtRecords -Name "_dmarc.$d" | Where-Object { $_ -match '^\s*v=DMARC1\b' } | Select-Object -First 1)
    $dkim1 = Get-CNameTarget -Name "selector1._domainkey.$d"
    $dkim2 = Get-CNameTarget -Name "selector2._domainkey.$d"
    $stsTxt = (Get-TxtRecords -Name "_mta-sts.$d" | Where-Object { $_ -match 'v=STSv1' } | Select-Object -First 1)
    $stsLines = Get-MtaStsPolicyLines -Domain $d
    $sts = Parse-MtaSts -Lines $stsLines
    $stsMx = @($sts.Mx)
    $tlsRpt = (Get-TxtRecords -Name "_smtp._tls.$d" | Where-Object { $_ -match 'v=TLSRPTv1' } | Select-Object -First 1)
    $dnssec = Test-DnssecEnabled -Domain $d

    if (-not $mxHosts) {
        Add-Row ([ref]$rows) $d "MX" 1 "Fail. No MX records. Issue: domain cannot receive mail. Risk: delivery failure and easier brand spoofing. Impact: lost mail, user confusion, fraud exposure."
        $scores += 1
    }
    else {
        Add-Row ([ref]$rows) $d "MX" 4 "Pass. MX records published. Benefit: legitimate inbound routing. Risk reduction: predictable delivery path. Residual risk: does not enforce TLS or authentication."
        $scores += 4
    }

    if (-not $nsHosts) {
        Add-Row ([ref]$rows) $d "Nameservers" 1 "Fail. No NS records. Issue: domain cannot resolve. Impact: mail and services unavailable."
        $scores += 1
    }
    else {
        $isCf = ($nsHosts -match 'cloudflare\.com').Count -gt 0
        if ($isCf -and $dnssec) {
            Add-Row ([ref]$rows) $d "Nameservers" 5 "Strategic. Cloudflare nameservers with DNSSEC. Benefit: anycast resilience and signed DNS. Risk reduction: strong defence against tampering."
            $scores += 5
        }
        elseif ($isCf) {
            Add-Row ([ref]$rows) $d "Nameservers" 4 "Standardised. Cloudflare nameservers. Benefit: DDoS resilience and performance. Residual risk: enable DNSSEC for integrity."
            $scores += 4
        }
        else {
            Add-Row ([ref]$rows) $d "Nameservers" 3 "Defined. Nameservers present. Benefit: domain resolves. Residual risk: resilience and integrity depend on provider features."
            $scores += 3
        }
    }

    if (-not $spfRec) {
        Add-Row ([ref]$rows) $d "SPF" 1 "Fail. No SPF. Issue: receivers cannot validate authorised sending hosts. Risk: direct SMTP spoofing and phishing. Impact: credential theft and fraud."
        $scores += 1
    }
    elseif ($spfRec -match '\+all') {
        Add-Row ([ref]$rows) $d "SPF" 2 "Emerging. SPF present but uses plus all. Issue: any host passes SPF. Risk: nullifies protection. Impact: spoofed messages delivered."
        $scores += 2
    }
    else {
        Add-Row ([ref]$rows) $d "SPF" 4 "Standardised. SPF valid and constrained. Benefit: restricts sending to authorised infrastructure. Risk reduction: blocks direct SMTP spoofing. Residual risk: display From not governed without DMARC."
        $scores += 4
    }

    if (-not $dmarcRec) {
        Add-Row ([ref]$rows) $d "DMARC" 1 "Fail. No DMARC. Issue: SPF and DKIM not enforced against the visible From. Risk: brand impersonation. Impact: phishing and financial loss."
        $scores += 1
    }
    elseif ($dmarcRec -match 'p=none') {
        $hasRua = $dmarcRec -match 'rua='
        if ($hasRua) {
            Add-Row ([ref]$rows) $d "DMARC" 2 "Emerging. DMARC p equals none with reporting. Benefit: visibility. Risk: spoofed mail still delivered. Action: move to quarantine then reject."
        }
        else {
            Add-Row ([ref]$rows) $d "DMARC" 2 "Emerging. DMARC p equals none without reporting. Issue: no enforcement and poor visibility. Action: add rua and plan enforcement."
        }
        $scores += 2
    }
    elseif ($dmarcRec -match 'p=quarantine') {
        $alignS = if ($dmarcRec -match 'aspf=s') { 'strict SPF' } else { 'relaxed SPF' }
        $alignD = if ($dmarcRec -match 'adkim=s') { 'strict DKIM' } else { 'relaxed DKIM' }
        Add-Row ([ref]$rows) $d "DMARC" 3 "Defined. DMARC quarantine with $alignS and $alignD. Benefit: unauthenticated mail diverted to spam. Residual risk: users still see it. Action: progress to reject."
        $scores += 3
    }
    elseif ($dmarcRec -match 'p=reject') {
        $strict = ($dmarcRec -match 'aspf=s') -and ($dmarcRec -match 'adkim=s')
        $hasRua = $dmarcRec -match 'rua='
        if ($strict -and $hasRua) {
            Add-Row ([ref]$rows) $d "DMARC" 5 "Strategic. DMARC reject with strict alignment and reporting. Benefit: strongest anti spoofing and telemetry for tuning. Risk reduction: fraudulent mail blocked."
            $scores += 5
        }
        elseif ($strict) {
            Add-Row ([ref]$rows) $d "DMARC" 4 "Standardised. DMARC reject with strict alignment. Benefit: robust blocking of unauthorised mail. Residual risk: add reporting for visibility."
            $scores += 4
        }
        else {
            Add-Row ([ref]$rows) $d "DMARC" 4 "Standardised. DMARC reject with relaxed alignment. Benefit: strong protection. Residual risk: some indirect flows may pass."
            $scores += 4
        }
    }

    if (-not $dkim1 -and -not $dkim2) {
        Add-Row ([ref]$rows) $d "DKIM" 1 "Fail. No DKIM. Issue: messages unsigned. Risk: integrity and authenticity cannot be verified. Impact: DMARC alignment fails and tampering undetected."
        $scores += 1
    }
    elseif ($dkim1 -and $dkim2) {
        $ms = ($dkim1 -match 'onmicrosoft\.com') -and ($dkim2 -match 'onmicrosoft\.com')
        if ($ms) {
            Add-Row ([ref]$rows) $d "DKIM" 4 "Standardised. Both Microsoft DKIM selectors present. Benefit: cryptographic integrity with safe key rotation. Risk reduction: supports DMARC alignment."
        }
        else {
            Add-Row ([ref]$rows) $d "DKIM" 4 "Standardised. Both DKIM selectors present. Benefit: integrity and rotation. Action: verify targets and rotation schedule."
        }
        $scores += 4
    }
    else {
        Add-Row ([ref]$rows) $d "DKIM" 2 "Emerging. Only one DKIM selector. Issue: rotation fragility and partial coverage. Risk: some messages may be unsigned."
        $scores += 2
    }

    if (-not $stsTxt -and -not $stsLines) {
        Add-Row ([ref]$rows) $d "MTA STS" 1 "Fail. No MTA STS. Issue: SMTP encryption can be downgraded. Risk: interception and manipulation of mail in transit."
        $scores += 1
    }
    elseif ($stsTxt -and -not $stsLines) {
        Add-Row ([ref]$rows) $d "MTA STS" 2 "Emerging. TXT hint present but policy file not reachable. Issue: senders ignore policy. Risk: downgrade persists. Action: publish valid policy."
        $scores += 2
    }
    elseif ($stsLines) {
        $verOk = $sts.Version -eq 'STSv1'
        $mode = $sts.Mode
        if ($verOk -and $mode -eq 'enforce') {
            Add-Row ([ref]$rows) $d "MTA STS" 4 "Standardised. Policy is STSv1 enforce. Benefit: requires TLS to authorised MX endpoints. Risk reduction: prevents downgrade and redirection."
            $scores += 4
        }
        elseif ($verOk -and $mode -eq 'testing') {
            Add-Row ([ref]$rows) $d "MTA STS" 3 "Defined. Policy in testing mode. Benefit: validation without rejection. Residual risk: downgrade still possible. Action: move to enforce."
            $scores += 3
        }
        else {
            Add-Row ([ref]$rows) $d "MTA STS" 2 "Emerging. Policy present but malformed or mode not set. Issue: ineffective. Action: set version STSv1 and a valid mode."
            $scores += 2
        }
    }

    if ($mxHosts -and $stsMx -and $stsMx.Count -gt 0) {
        $missing = $mxHosts | Where-Object { $h = $_; -not ($stsMx | Where-Object { ($h -ieq $_) -or $h.EndsWith($_, [System.StringComparison]::OrdinalIgnoreCase) }) }
        if (-not $missing) {
            Add-Row ([ref]$rows) $d "MTA STS MX Match" 4 "Pass. All published MX are listed in the MTA STS policy file. Benefit: senders deliver only to authorised encrypted endpoints. Risk reduction: closes downgrade and redirect vectors."
            $scores += 4
        }
        elseif ($missing.Count -lt $mxHosts.Count) {
            Add-Row ([ref]$rows) $d "MTA STS MX Match" 3 "Defined. Some MX not listed in the policy file: $($missing -join ', '). Risk: unlisted hosts can be targeted for downgrade or interception. Action: include all MX patterns in policy."
            $scores += 3
        }
        else {
            Add-Row ([ref]$rows) $d "MTA STS MX Match" 2 "Emerging. None of the MX appear in the policy file. Issue: policy does not cover delivery endpoints. Risk: senders cannot enforce TLS to the real hosts."
            $scores += 2
        }
    }
    elseif ($mxHosts -and $stsLines -and ($stsMx.Count -eq 0)) {
        Add-Row ([ref]$rows) $d "MTA STS MX Match" 2 "Emerging. Policy file lacks mx entries. Issue: cannot declare authorised MX. Risk: enforcement is ineffective."
        $scores += 2
    }
    else {
        Add-Row ([ref]$rows) $d "MTA STS MX Match" 1 "Fail. No usable policy or MX to compare. Issue: cannot validate authorised encrypted delivery targets."
        $scores += 1
    }

    if (-not $tlsRpt) {
        Add-Row ([ref]$rows) $d "TLS RPT" 1 "Fail. No TLS reporting. Issue: no telemetry on TLS failures or downgrade attempts. Risk: attacks go undetected. Action: publish v equals TLSRPTv1."
        $scores += 1
    }
    else {
        Add-Row ([ref]$rows) $d "TLS RPT" 4 "Standardised. TLS reporting enabled. Benefit: visibility of TLS negotiation failures across receivers. Risk reduction: faster detection and response."
        $scores += 4
    }

    if ($dnssec) {
        Add-Row ([ref]$rows) $d "DNSSEC" 4 "Standardised. DNSSEC enabled. Benefit: cryptographic validation of DNS answers. Risk reduction: prevents cache poisoning and record tampering that could redirect mail."
        $scores += 4
    }
    else {
        Add-Row ([ref]$rows) $d "DNSSEC" 1 "Fail. DNSSEC not enabled. Issue: DNS answers not validated. Risk: cache poisoning and spoofed records that can reroute mail to attacker hosts."
        $scores += 1
    }

    $allScores += $scores
}

$global = [math]::Round(($allScores | Measure-Object -Average).Average, 0)
$desc = switch ($global) {
    1 { "Reactive. Controls largely absent. High exposure to spoofing, downgrade and tampering." }
    2 { "Emerging. Some controls present but weak or partial. Attackers can bypass with limited effort." }
    3 { "Defined. Baseline controls in place but gaps allow exploitable paths. Prioritise enforcement and alignment." }
    4 { "Standardised. Controls enforced to baseline and resilient. Residual risks remain but are reduced." }
    5 { "Strategic. Controls enforced, monitored and integrated. Strong anti spoofing, encryption and integrity posture." }
}

$rows += [pscustomobject]@{ Domain = "All Domains"; Control = "Overall"; Score = $global; Message = $desc }

# Ensure absolute path
$fullPath = [System.IO.Path]::GetFullPath($OutputCsv)

# Only write if we have data
if ($rows.Count -eq 0) {
    Write-Output "No data collected. CSV not written."
}
else {
    $csvContent = $rows | ConvertTo-Csv -NoTypeInformation
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllLines($fullPath, $csvContent, $utf8Bom)
    Write-Output "CSV written to $fullPath"
}
