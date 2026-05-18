#requires -Version 5.1
<#
.SYNOPSIS
    Crea un nuovo utente su un server OpenLDAP (schema inetOrgPerson / uid).

.DESCRIPTION
    Esegue un'operazione LDAP ADD con attributi per nome, cognome, username, email e password.
    Richiede credenziali di un bind (es. amministratore) con permesso di scrittura sul contenitore
    (UserOU) indicato.

.PARAMETER LdapServer
    Nome host o indirizzo IP del server OpenLDAP.

.PARAMETER UserOU
    DN del contenitore (organizationalUnit) in cui creare l'utente. Deve coincidere ESATTAMENTE con il DN sul server
    (stesso nome OU: es. ou=Users non e' ou=Utenti). Esempio: OU=Users,DC=mylab,DC=local

.PARAMETER GivenName
    Nome (attributo givenName).

.PARAMETER Surname
    Cognome (attributo sn).

.PARAMETER UserName
    Valore di uid; il DN sara' uid=<UserName>,<UserOU>.

.PARAMETER Email
    Indirizzo email (attributo mail).

.PARAMETER UserPassword
    Password dell'utente (userPassword). Preferibile SecureString.

.PARAMETER BindDN
    DN utilizzato per l'autenticazione verso il server (es. cn=admin,dc=esempio,dc=it).

.PARAMETER BindPassword
    Password per il bind. Preferibile SecureString.

.PARAMETER Port
    Porta LDAP (default 389) o 636 se si usa SSL.

.PARAMETER UseSsl
    Se true, usa LDAPS (tipicamente porta 636).

.PARAMETER SendTimeoutSeconds
    Timeout invio richieste LDAP. 0 = default della libreria.

.PARAMETER CommonName
    Valore per cn. Se omesso, viene usato "Nome Cognome".

.EXAMPLE
    $secUser = Read-Host -AsSecureString
    $secBind = Read-Host -AsSecureString
    .\New-OpenLdapUser.ps1 -LdapServer ldap.esempio.it -UserOU "OU=Utenti,DC=esempio,DC=it" `
        -GivenName "Mario" -Surname "Rossi" -UserName "mrossi" -Email "mario.rossi@esempio.it" `
        -UserPassword $secUser -BindDN "cn=admin,dc=esempio,dc=it" -BindPassword $secBind
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string] $LdapServer,

    [Parameter(Mandatory = $true)]
    [string] $UserOU,

    [Parameter(Mandatory = $true)]
    [string] $GivenName,

    [Parameter(Mandatory = $true)]
    [string] $Surname,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $UserName,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+')]
    [string] $Email,

    [Parameter(Mandatory = $true)]
    $UserPassword, # [securestring] o stringa (evitare in chiaro in produzione)

    [Parameter(Mandatory = $true)]
    [string] $BindDN,

    [Parameter(Mandatory = $true)]
    $BindPassword,

    [int] $Port = 389,
    [switch] $UseSsl,

    [ValidateRange(0, 3600)]
    [int] $SendTimeoutSeconds = 0,

    [string] $CommonName
)

if ($null -eq $UserPassword) {
    throw "UserPassword e' null: assegna prima una variabile (es. Read-Host -AsSecureString) e passala con -UserPassword."
}
if ($null -eq $BindPassword) {
    throw @"
BindPassword e' null: la variabile non esiste o non e' stata assegnata.

Esempio:
  `$secBind = Read-Host -AsSecureString -Prompt 'Password bind'
  .\New-OpenLdapUser.ps1 ... -BindPassword `$secBind
"@
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.DirectoryServices.Protocols

function ConvertTo-PlainString {
    param(
        [Parameter(Mandatory = $true)]
        $Value
    )
    if ($Value -is [System.Security.SecureString]) {
        $c = [pscredential]::new('_', $Value)
        return $c.GetNetworkCredential().Password
    }
    return [string] $Value
}

function Get-EscapedLdapRdnValue {
    param([Parameter(Mandatory = $true)][string] $Value)
    # RFC 4514: caratteri speciali in valore RDN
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

function Get-LdapAddFailureMessage {
    param(
        [System.DirectoryServices.Protocols.ResultCode] $ResultCode,
        [string] $UserDN,
        [string] $UserOU,
        [string] $ErrorMessage = '',
        [string] $MatchedDN = ''
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("Operazione LDAP fallita: risultato=$ResultCode")
    if ($ErrorMessage) { $parts.Add("messaggio server: $ErrorMessage") }
    if ($MatchedDN) { $parts.Add("matchedDN: $MatchedDN") }
    $text = $parts -join ' | '

    $R = [System.DirectoryServices.Protocols.ResultCode]
    $hint = if ($ResultCode -eq $R::NoSuchObject) {
        $base = "L'oggetto padre (UserOU) non esiste, non e' raggiungibile con questo bind, o il DN e' scritto male. UserOU: '$UserOU'. DN utente: '$UserDN'."
        $interpret = $null
        if ($MatchedDN -and $UserOU -and ($UserOU.Trim() -ne $MatchedDN.Trim())) {
            $su = $UserOU.Trim()
            $sm = $MatchedDN.Trim()
            $suf = ',' + $sm
            if ($su.EndsWith($suf, [StringComparison]::OrdinalIgnoreCase)) {
                $above = $su.Substring(0, $su.Length - $suf.Length).Trim().TrimEnd(',')
                if ($above) {
                    $interpret = "Il server ha restituito matchedDN='$sm': quel DN esiste. Manca invece il ramo sopra il suffisso, cioe' l'entry padre richiesta (prima parte di UserOU): '$above'. Crealo con ldapadd (es. organizationalUnit) oppure imposta -UserOU su un contenitore gia' presente nel DIT. Attenzione: il nome dell'OU nel DN deve essere identico a quello sul server (es. ou=Users non e' ou=Utenti). Verifica con: ldapsearch ... -b '$sm' -s one '(objectClass=organizationalUnit)' dn"
                }
            }
        }
        if ($interpret) { "$base`n$interpret" } else { "$base Verifica con client LDAP: base -b uguale a UserOU, scope base." }
    }
    elseif ($ResultCode -eq $R::InsufficientAccessRights) {
        "Il bind (BindDN) non ha diritto di creare sotto l'UserOU oppure l'ACI/slapd disabilita la scrittura."
    }
    elseif ($ResultCode -eq $R::EntryAlreadyExists) {
        "Esiste gia' un entry con lo stesso DN, oppure un vincolo di unicita' (es. uid) e' violato."
    }
    elseif ($ResultCode -eq $R::InvalidDNSyntax) { "Sintassi del DN errata. Controlla caratteri speciali in UserName o UserOU." }
    elseif ($ResultCode -eq $R::ObjectClassViolation) { "Attributi o objectClass incompatibili con lo schema (es. manca posixAccount se richiesto)." }
    else { $null }
    if ($hint) { $text = "$text`nSuggerimento: $hint" }
    $text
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

$plainUserPwd = ConvertTo-PlainString -Value $UserPassword
$plainBindPwd = ConvertTo-PlainString -Value $BindPassword
if ([string]::IsNullOrWhiteSpace($plainBindPwd)) {
    throw "BindPassword e' vuota. Verifica Read-Host -AsSecureString o il PSCredential usato per il bind."
}
if ([string]::IsNullOrWhiteSpace($plainUserPwd)) {
    throw "UserPassword e' vuota."
}
if ([string]::IsNullOrEmpty($CommonName)) {
    $CommonName = "$GivenName $Surname".Trim()
}
if ([string]::IsNullOrEmpty($CommonName)) {
    throw "CommonName e' vuoto: specificare Nome e Cognome oppure -CommonName."
}

$escUid = Get-EscapedLdapRdnValue -Value $UserName
$userDN = "uid=$escUid,$UserOU"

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

# ObjectClass: inetOrgPerson eredita da organizationalPerson, person, top
$attrs = [System.Collections.Generic.List[System.DirectoryServices.Protocols.DirectoryAttribute]]::new()
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('objectClass', @('top', 'person', 'organizationalPerson', 'inetOrgPerson')))
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('uid', $UserName))
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('cn', $CommonName))
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('sn', $Surname))
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('givenName', $GivenName))
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('mail', $Email))
# userPassword: OpenLDAP puo' accettare testo semplice o hash a seconda di olcPasswordHash; documentare in ambiente
$pwdBytes = [System.Text.Encoding]::UTF8.GetBytes($plainUserPwd)
$attrs.Add([System.DirectoryServices.Protocols.DirectoryAttribute]::new('userPassword', $pwdBytes))

$add = [System.DirectoryServices.Protocols.AddRequest]::new($userDN, $attrs)

try {
    try {
        $conn.Bind()
    }
    catch {
        throw (Format-LdapBindFailureMessage -Exception $_.Exception -LdapServer $LdapServer -Port $Port -UseSsl ([bool]$UseSsl) -BindDN $BindDN)
    }

    if ($PSCmdlet.ShouldProcess($userDN, 'LDAP ADD (creazione utente)')) {
        $resp = $conn.SendRequest($add)
        $ok = [System.DirectoryServices.Protocols.ResultCode]::Success
        if ($resp.ResultCode -ne $ok) {
            $msg = Get-LdapAddFailureMessage -ResultCode $resp.ResultCode -UserDN $userDN -UserOU $UserOU `
                -ErrorMessage $resp.ErrorMessage -MatchedDN $resp.MatchedDN
            throw $msg
        }
        Write-Output "Utente creato: $userDN"
    }
}
catch [System.DirectoryServices.Protocols.DirectoryOperationException] {
    $r = $_.Exception.Response
    if ($r -is [System.DirectoryServices.Protocols.DirectoryResponse]) {
        $msg = Get-LdapAddFailureMessage -ResultCode $r.ResultCode -UserDN $userDN -UserOU $UserOU `
            -ErrorMessage $r.ErrorMessage -MatchedDN $r.MatchedDN
        throw $msg
    }
    throw
}
finally {
    if ($null -ne $conn) { $conn.Dispose() }
}
