#requires -Version 5.1
<#
.SYNOPSIS
    Legge i dati di un utente esistente su OpenLDAP (lettura LDAP SEARCH).

.DESCRIPTION
    Esegue una SEARCH LDAP e restituisce nome, cognome, uid, mail, ecc.
    Modalita':
    - ByContainer: base uid=<UserName>,<UserOU>, scope Base (come New-OpenLdapUser.ps1).
    - ByDn: base = DistinguishedName, scope Base.
    - FindByUid: base = SearchRoot, scope Subtree, filtro (uid=<UserName>) quando il DN completo non e' noto.

.PARAMETER SearchRoot
    DN radice per ricerca subtree (ParameterSet FindByUid), es. dc=mylab,dc=local.

.PARAMETER LdapServer
    Hostname o IP del server OpenLDAP.

.PARAMETER UserName
    Valore uid; usato con UserOU (ByContainer) oppure con SearchRoot (FindByUid).

.PARAMETER UserOU
    DN del contenitore (ParameterSet ByContainer).

.PARAMETER DistinguishedName
    DN completo dell'entry utente (ParameterSet ByDn).

.PARAMETER BindDN
    DN per il bind (deve poter leggere l'entry).

.PARAMETER BindPassword
    Password del bind (preferibile SecureString).

.PARAMETER Port
    Porta (default 389).

.PARAMETER UseSsl
    LDAPS.

.PARAMETER Attributes
    Lista attributi LDAP da richiedere. Default: cn, sn, givenName, uid, mail, displayName, objectClass.

.PARAMETER IncludePasswordAttribute
    Include userPassword nell'elenco (solitamente hash o riservato; da usare solo se necessario).

.PARAMETER SendTimeoutSeconds
    Timeout invio richieste LDAP (Tcp/Socket). 0 = default della libreria. Su connessioni lente imposta es. 30.

.PARAMETER RawEntry
    Aggiunge alla proprieta' AllAttributes una tabella nome -> valori per tutti gli attributi restituiti.

.EXAMPLE
    $b = Read-Host 'Bind password' -AsSecureString
    .\Get-OpenLdapUser.ps1 -LdapServer ldap.contoso.com -UserOU 'ou=Utenti,dc=contoso,dc=com' `
        -UserName mrossi -BindDN 'cn=admin,dc=contoso,dc=com' -BindPassword $b

.EXAMPLE
    .\Get-OpenLdapUser.ps1 -LdapServer localhost -DistinguishedName 'uid=mrossi,ou=Utenti,dc=mylab,dc=local' `
        -BindDN 'cn=admin,dc=mylab,dc=local' -BindPassword $secBind

.EXAMPLE
    # Ricerca subtree se il DN esatto non esiste o non lo conosci:
    .\Get-OpenLdapUser.ps1 -LdapServer 127.0.0.1 -SearchRoot 'dc=mylab,dc=local' -UserName mrossi `
        -BindDN 'cn=admin,dc=mylab,dc=local' -BindPassword $secBind -RawEntry


 .\Get-OpenLdapUser.ps1 -LdapServer 127.0.0.1  -BindDN 'cn=admin,dc=mylab,dc=local' -BindPassword adminpassword -RawEntry -UserOU 'ou=Users,dc=mylab,dc=local' -UserName acafiero



        #>
[CmdletBinding(DefaultParameterSetName = 'ByContainer')]
param(
    [Parameter(Mandatory = $true)]
    [string] $LdapServer,

    [Parameter(Mandatory = $true, ParameterSetName = 'ByContainer')]
    [Parameter(Mandatory = $true, ParameterSetName = 'FindByUid')]
    [ValidateNotNullOrEmpty()]
    [string] $UserName,

    [Parameter(Mandatory = $true, ParameterSetName = 'ByContainer')]
    [string] $UserOU,

    [Parameter(Mandatory = $true, ParameterSetName = 'ByDn')]
    [ValidateNotNullOrEmpty()]
    [string] $DistinguishedName,

    [Parameter(Mandatory = $true, ParameterSetName = 'FindByUid')]
    [ValidateNotNullOrEmpty()]
    [string] $SearchRoot,

    [Parameter(Mandatory = $true)]
    [string] $BindDN,

    [Parameter(Mandatory = $true)]
    $BindPassword,

    [int] $Port = 389,
    [switch] $UseSsl,

    [ValidateRange(0, 3600)]
    [int] $SendTimeoutSeconds = 0,

    [string[]] $Attributes = @('cn', 'sn', 'givenName', 'uid', 'mail', 'displayName', 'objectClass'),

    [switch] $IncludePasswordAttribute,
    [switch] $RawEntry
)

if ($null -eq $BindPassword) {
    throw @"
BindPassword e' null: probabilmente la variabile non esiste o non e' stata assegnata prima della chiamata.

Esempio:
  `$secBind = Read-Host -AsSecureString -Prompt 'Password bind'
  .\Get-OpenLdapUser.ps1 ... -BindPassword `$secBind

Oppure da PSCredential:
  `$cred = Get-Credential -UserName 'cn=admin,dc=esempio,dc=com' -Message 'Bind LDAP'
  .\Get-OpenLdapUser.ps1 ... -BindDN `$cred.UserName -BindPassword `$cred.Password
"@
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.DirectoryServices.Protocols

function ConvertTo-PlainString {
    param([Parameter(Mandatory = $true)] $Value)
    if ($Value -is [System.Security.SecureString]) {
        return ([pscredential]::new('_', $Value)).GetNetworkCredential().Password
    }
    return [string] $Value
}

function Get-EscapedLdapRdnValue {
    param([Parameter(Mandatory = $true)][string] $Value)
    $chars = $Value.ToCharArray()
    $sb = [System.Text.StringBuilder]::new()
    foreach ($c in $chars) {
        if ($c -in @('"', '+', ',', ';', '<', '>', ' ', '\', '#', '=') -or [int][char]$c -le 32) {
            [void] $sb.AppendFormat('\{0:x2}', [int][char]$c)
        }
        else { [void] $sb.Append($c) }
    }
    $sb.ToString()
}

function Get-EscapedLdapFilterValue {
    param([Parameter(Mandatory = $true)][string] $Value)
    # RFC 4515
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -eq 0) {
            [void] $sb.Append('\00')
            continue
        }
        if ($ch -in @('*', '(', ')', '\')) {
            [void] $sb.AppendFormat('\{0:x2}', $code)
            continue
        }
        [void] $sb.Append($ch)
    }
    return $sb.ToString()
}

function Convert-LdapAttrValuesToStrings {
    param([Parameter(Mandatory = $true)] $DirectoryAttribute)
    $list = [System.Collections.Generic.List[string]]::new()
    $da = $DirectoryAttribute -as [System.DirectoryServices.Protocols.DirectoryAttribute]
    if ($null -eq $da) { return , @() }

    # Evita che PowerShell usi indicizzatori LDAP per nome al posto dell'indice numerico
    $vals = $da -as [System.Collections.IList]
    if ($null -eq $vals -or $vals.Count -lt 1) { return , @() }

    for ($vi = 0; $vi -lt $vals.Count; $vi++) {
        $item = $vals[$vi]
        if ($null -eq $item) { continue }
        if ($item -is [byte[]]) {
            [void] $list.Add([System.Text.Encoding]::UTF8.GetString($item))
        }
        else {
            [void] $list.Add("$item")
        }
    }
    return , $list.ToArray()
}

function Get-LdapSingleStringAttr {
    param(
        [hashtable] $AttrTable,
        [Parameter(Mandatory = $true)][string] $Name
    )
    if (-not $AttrTable.ContainsKey($Name)) { return $null }
    $arr = $AttrTable[$Name]
    if ($null -eq $arr -or $arr.Count -lt 1) { return $null }
    return [string] $arr[0]
}

function Get-SearchFailureMessage {
    param(
        [System.DirectoryServices.Protocols.ResultCode] $ResultCode,
        [string] $SearchBase,
        [string] $ErrorMessage = '',
        [string] $MatchedDN = ''
    )
    $R = [System.DirectoryServices.Protocols.ResultCode]
    # Alcuni runtime confrontano meglio il codice numerico LDAP (NoSuchObject = 32)
    $isNoSuchObject = ($ResultCode -eq $R::NoSuchObject) -or ([int]$ResultCode -eq 32)

    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("SEARCH LDAP fallita: risultato=$ResultCode")
    if ($ErrorMessage) { $parts.Add("messaggio server: $ErrorMessage") }
    if ($MatchedDN) { $parts.Add("matchedDN: $MatchedDN") }
    $parts.Add("base DN: $SearchBase")
    $detailLine = $parts -join ' | '

    if ($isNoSuchObject) {
        # Prima riga: molti terminali mostrano solo questa porzione dell'eccezione
        $summary = "LDAP NoSuchObject (32): il DN '$SearchBase' NON esiste come entry sul server."
        if ($MatchedDN -and $SearchBase -and ($SearchBase.Trim() -ne $MatchedDN.Trim())) {
            $sb = $SearchBase.Trim()
            $sm = $MatchedDN.Trim()
            $suf = ',' + $sm
            if ($sb.EndsWith($suf, [StringComparison]::OrdinalIgnoreCase)) {
                $above = $sb.Substring(0, $sb.Length - $suf.Length).Trim().TrimEnd(',')
                if ($above) {
                    $summary += " Esiste '$sm'; manca o non coincide il tratto '$above' (spesso OU non creata, uid/cn sbagliato o DN diverso da quello reale nel DIT)."
                }
            }
            else {
                $summary += " matchedDN='$sm' - confronta il DN con ldapsearch / browser LDAP sul server."
            }
        }
        else {
            $summary += " Verifica ortografia del DN completo."
        }
        $more = "Azioni: (1) Crea OU e utente se mancano. (2) ldapsearch -b '$SearchBase' -s base. (3) Ricerca subtree: .\Get-OpenLdapUser.ps1 ... -SearchRoot '<suffix>' -UserName '<uid>' oppure ldapsearch -b '<suffix>' -s sub '(uid=<uid>)'."
        return "$summary $more Dettaglio tecnico: $detailLine"
    }

    if ($ResultCode -eq $R::InsufficientAccessRights) {
        return "$detailLine Suggerimento: BindDN senza permesso di lettura su questo DN (ACI/ACL)."
    }

    $detailLine
}

function Format-LdapBindFailureMessage {
    param(
        [Parameter(Mandatory = $true)]
        [System.Exception] $Exception,
        [Parameter(Mandatory = $true)][string] $LdapServer,
        [Parameter(Mandatory = $true)][int] $Port,
        [Parameter(Mandatory = $true)][bool] $UseSsl,
        [Parameter(Mandatory = $true)][string] $BindDN
    )
    $scheme = if ($UseSsl) { 'ldaps' } else { 'ldap' }
    $whoamiUrl = "${scheme}://${LdapServer}:${Port}"

    $detail = $Exception.Message
    $cursor = $Exception.InnerException
    while ($null -ne $cursor) {
        $detail += " | $($cursor.Message)"
        $cursor = $cursor.InnerException
    }

    $ldapErr = $Exception
    while ($null -ne $ldapErr -and $ldapErr -isnot [System.DirectoryServices.Protocols.LdapException]) {
        $ldapErr = $ldapErr.InnerException
    }
    if ($ldapErr -is [System.DirectoryServices.Protocols.LdapException]) {
        $detail += " (LDAP ErrorCode=$($ldapErr.ErrorCode))"
    }

    $hints = @()
    $low = $detail.ToLowerInvariant()
    if ($low -match 'unavailable|timed out|timeout|refused|actively refused|could not establish|network is unreachable|host down|no route') {
        $hints += @"
Connessione fallita verso $whoamiUrl .
Cause frequenti:
  • Hostname/IP errato, server LDAP spento, o porta sbagliata (389 LDAP chiaro, 636 LDAPS con -UseSsl).
  • -UseSsl mancante sulla porta 636 (o presente sulla 389 senza TLS nativo): lo script usa LDAPS solo se passi -UseSsl .
  • Firewall / gruppi di sicurezza che bloccano la porta.
  • Docker/Kubernetes: da Mac l'host spesso non raggiunge 'localhost' del container; usa -p host:container e la porta pubblicata (es. localhost:1389).
Verifica rapida: ldapwhoami -x -H '$whoamiUrl' -D '$BindDN' -W (o Test-NetConnection $LdapServer -Port $Port su Windows).
"@
    }

    $body = "Bind LDAP non riuscito: $detail"
    if ($hints.Count -gt 0) {
        $body += "`n`n" + ($hints -join "`n")
    }
    return $body
}




$plainBindPwd = ConvertTo-PlainString -Value $BindPassword
if ([string]::IsNullOrWhiteSpace($plainBindPwd)) {
    throw "BindPassword e' vuota (stringa vuota o SecureString senza caratteri). Reinserisci la password del bind."
}

if ($PSCmdlet.ParameterSetName -eq 'ByContainer') {
    $escUid = Get-EscapedLdapRdnValue -Value $UserName
    $searchBase = "uid=$escUid,$UserOU"
    $searchScope = [System.DirectoryServices.Protocols.SearchScope]::Base
    $ldapFilter = '(objectClass=*)'
}
elseif ($PSCmdlet.ParameterSetName -eq 'FindByUid') {
    $searchBase = $SearchRoot.Trim()
    $searchScope = [System.DirectoryServices.Protocols.SearchScope]::Subtree
    $ldapFilter = '(uid={0})' -f (Get-EscapedLdapFilterValue -Value $UserName)
}
else {
    $searchBase = $DistinguishedName.Trim()
    $searchScope = [System.DirectoryServices.Protocols.SearchScope]::Base
    $ldapFilter = '(objectClass=*)'
}

$attrList = [System.Collections.Generic.List[string]]::new()
foreach ($a in $Attributes) {
    if (-not [string]::IsNullOrWhiteSpace($a)) { $attrList.Add($a.Trim()) }
}
if ($attrList.Count -eq 0) {
    @('cn', 'sn', 'givenName', 'uid', 'mail', 'displayName', 'objectClass') | ForEach-Object { $attrList.Add($_) }
}
if ($IncludePasswordAttribute -and -not ($attrList -contains 'userPassword')) {
    $attrList.Add('userPassword')
}

$ldapId = [System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new(@($LdapServer), $Port, $false, $false)
$conn = [System.DirectoryServices.Protocols.LdapConnection]::new($ldapId)
$conn.SessionOptions.SecureSocketLayer = [bool]$UseSsl
$conn.SessionOptions.ProtocolVersion = 3
if ($SendTimeoutSeconds -gt 0) {
    try {
        $conn.SessionOptions.SendTimeout = [System.TimeSpan]::FromSeconds($SendTimeoutSeconds)
    }
    catch {
        Write-Warning "SendTimeout non impostabile su questo runtime: $($_.Exception.Message)"
    }
}
$conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Basic
$conn.Credential = [System.Net.NetworkCredential]::new($BindDN, $plainBindPwd)

try {
    try {
        $conn.Bind()
    }
    catch {
        throw (Format-LdapBindFailureMessage -Exception $_.Exception -LdapServer $LdapServer -Port $Port -UseSsl ([bool]$UseSsl) -BindDN $BindDN)
    }

    $scope = $searchScope
    $filter = $ldapFilter
    $req = [System.DirectoryServices.Protocols.SearchRequest]::new($searchBase, $filter, $scope, $attrList.ToArray())
    if ($PSCmdlet.ParameterSetName -eq 'FindByUid') {
        $req.SizeLimit = 25
    }

    try {
        $resp = $conn.SendRequest($req)
    }
    catch [System.DirectoryServices.Protocols.DirectoryOperationException] {
        $r = $_.Exception.Response
        if ($r -is [System.DirectoryServices.Protocols.DirectoryResponse]) {
            throw (Get-SearchFailureMessage -ResultCode $r.ResultCode -SearchBase $searchBase `
                    -ErrorMessage $r.ErrorMessage -MatchedDN $r.MatchedDN)
        }
        throw
    }

    $ok = [System.DirectoryServices.Protocols.ResultCode]::Success
    if ($resp.ResultCode -ne $ok) {
        throw (Get-SearchFailureMessage -ResultCode $resp.ResultCode -SearchBase $searchBase `
                -ErrorMessage $resp.ErrorMessage -MatchedDN $resp.MatchedDN)
    }

    if ($resp.Entries.Count -lt 1) {
        $suffix = if ($PSCmdlet.ParameterSetName -eq 'FindByUid') {
            "Nessun entry con attributo uid='$UserName' sotto '$searchBase'. Verifica uid, SearchRoot o crea l'utente."
        }
        else {
            "Nessun risultato per la SEARCH su base '$searchBase'. Verifica DN/uid/UserOU o permessi di lettura."
        }
        throw $suffix
    }

    if (($PSCmdlet.ParameterSetName -eq 'FindByUid') -and ($resp.Entries.Count -gt 1)) {
        $dns = foreach ($e in $resp.Entries) { $e.DistinguishedName }
        throw "Trovati $($resp.Entries.Count) utenti con uid='$UserName' sotto '$searchBase'. DN: $($dns -join '; '). Specifica un contenitore piu' stretto o usa -DistinguishedName."
    }

    $entry = $resp.Entries[0]
    $dn = $entry.DistinguishedName

    # DirectoryAttributeCollection espone anche Item[string]: in PowerShell $col[0] puo' essere risolto come nome "0" -> null.
    # Si usa IList per forzare l'accesso per indice posizionale.
    $byName = @{}
    $attrCol = $entry.Attributes
    $alist = $attrCol -as [System.Collections.IList]
    if ($null -ne $alist -and $alist.Count -gt 0) {
        for ($ai = 0; $ai -lt $alist.Count; $ai++) {
            $dirAttr = $alist[$ai] -as [System.DirectoryServices.Protocols.DirectoryAttribute]
            if ($null -eq $dirAttr) { continue }
            $n = $dirAttr.Name
            if (-not [string]::IsNullOrEmpty($n)) {
                $byName[$n] = Convert-LdapAttrValuesToStrings -DirectoryAttribute $dirAttr
            }
        }
    }

    if ($byName.Count -eq 0) {
        foreach ($item in @($attrCol)) {
            $dirAttr = $null
            $n = $null
            if ($item -is [System.DirectoryServices.Protocols.DirectoryAttribute]) {
                $dirAttr = $item
                $n = $dirAttr.Name
            }
            elseif ($item -is [string]) {
                $n = [string]$item
                try {
                    $dirAttr = $attrCol[$n] -as [System.DirectoryServices.Protocols.DirectoryAttribute]
                }
                catch { }
            }
            if ($null -ne $dirAttr -and -not [string]::IsNullOrEmpty($n)) {
                $byName[$n] = Convert-LdapAttrValuesToStrings -DirectoryAttribute $dirAttr
            }
        }
    }

    if ($byName.Count -eq 0) {
        foreach ($reqAttr in $attrList) {
            try {
                $daTry = $attrCol[$reqAttr] -as [System.DirectoryServices.Protocols.DirectoryAttribute]
                if ($null -ne $daTry) {
                    $byName[$reqAttr] = Convert-LdapAttrValuesToStrings -DirectoryAttribute $daTry
                }
            }
            catch { }
        }
    }

    $out = [pscustomobject]@{
        DistinguishedName = $dn
        UserName          = Get-LdapSingleStringAttr -AttrTable $byName -Name 'uid'
        GivenName         = Get-LdapSingleStringAttr -AttrTable $byName -Name 'givenName'
        Surname           = Get-LdapSingleStringAttr -AttrTable $byName -Name 'sn'
        Email             = Get-LdapSingleStringAttr -AttrTable $byName -Name 'mail'
        CommonName        = Get-LdapSingleStringAttr -AttrTable $byName -Name 'cn'
        DisplayName       = Get-LdapSingleStringAttr -AttrTable $byName -Name 'displayName'
    }

    if ($RawEntry) {
        $out | Add-Member -NotePropertyName 'AllAttributes' -NotePropertyValue $byName -Force
    }

    Write-Output $out
}
finally {
    if ($null -ne $conn) { $conn.Dispose() }
}
