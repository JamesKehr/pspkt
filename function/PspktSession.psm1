using namespace System.Collections.Generic
using namespace System.Collections.Concurrent

[CmdletBinding()]
param ()

$script:PspktFilterModule = Import-Module "$PSScriptRoot\PspktFilter.psm1" -ErrorAction Stop -PassThru
$script:PspktComponentModule = Import-Module "$PSScriptRoot\PspktComponent.psm1" -ErrorAction Stop -PassThru
$script:PspktParserModule = Import-Module "$PSScriptRoot\..\Parsers\libParser.psm1" -ErrorAction Stop -PassThru

# QTYPE names supported by the in-tree DnsParser. Names match the DnsParser.GetTypeName
# return values so users can reuse what they see on screen.
$script:DnsTypeNameToNumber = @{
    'A'      = 1
    'NS'     = 2
    'CNAME'  = 5
    'SOA'    = 6
    'PTR'    = 12
    'MX'     = 15
    'TXT'    = 16
    'AAAA'   = 28
    'SRV'    = 33
    'NAPTR'  = 35
    'OPT'    = 41
    'DS'     = 43
    'RRSIG'  = 46
    'NSEC'   = 47
    'DNSKEY' = 48
    'HTTPS'  = 65
    'ANY'    = 255
    'CAA'    = 257
}

$script:DnsRcodeNameToNumber = @{
    'NoError'  = 0
    'FormErr'  = 1
    'ServFail' = 2
    'NXDomain' = 3
    'NotImp'   = 4
    'Refused'  = 5
}

<#
.SYNOPSIS
Resolves a DNS QTYPE value supplied to -DnsType (name, integer, or hex string)
to its numeric QTYPE.

.OUTPUTS
System.Int32
#>
function Resolve-PspktDnsType {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "DnsType value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    $upper = $key.ToUpperInvariant()
    if ($script:DnsTypeNameToNumber.ContainsKey($upper)) {
        return [int]$script:DnsTypeNameToNumber[$upper]
    }
    throw "Unknown DNS QTYPE '$Value'. Use a name (A, AAAA, MX, SRV, HTTPS, PTR, CNAME, TXT, SOA, NS, ANY, CAA, OPT, NAPTR, DS, RRSIG, NSEC, DNSKEY), an integer (e.g. 1), or a hex string (e.g. 0x1c)."
}

<#
.SYNOPSIS
Resolves a DNS RCODE value supplied to -DnsRcode (name or integer) to its
numeric RCODE.

.OUTPUTS
System.Int32
#>
function Resolve-PspktDnsRcode {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "DnsRcode value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    foreach ($name in $script:DnsRcodeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [int]$script:DnsRcodeNameToNumber[$name]
        }
    }
    throw "Unknown DNS RCODE '$Value'. Use a name (NoError, FormErr, ServFail, NXDomain, NotImp, Refused) or an integer."
}

# Versions: accept short forms ("1.2"), long forms ("TLS1.2", "TLS 1.2"), and
# numeric / hex inputs (770, 0x0303). Internally stored as the 16-bit wire value.
$script:TlsVersionNameToNumber = @{
    'SSL3.0' = 0x0300
    'TLS1.0' = 0x0301
    'TLS1.1' = 0x0302
    'TLS1.2' = 0x0303
    'TLS1.3' = 0x0304
    '1.0'    = 0x0301
    '1.1'    = 0x0302
    '1.2'    = 0x0303
    '1.3'    = 0x0304
}

$script:TlsContentTypeNameToNumber = @{
    'ChangeCipherSpec' = 20
    'Alert'            = 21
    'Handshake'        = 22
    'ApplicationData'  = 23
    'AppData'          = 23
}

$script:TlsHandshakeTypeNameToNumber = @{
    'HelloRequest'        = 0
    'ClientHello'         = 1
    'ServerHello'         = 2
    'NewSessionTicket'    = 4
    'EncryptedExtensions' = 8
    'Certificate'         = 11
    'ServerKeyExchange'   = 12
    'CertificateRequest'  = 13
    'ServerHelloDone'     = 14
    'CertificateVerify'   = 15
    'ClientKeyExchange'   = 16
    'Finished'            = 20
}

<#
.SYNOPSIS
Resolves a TLS version value supplied to -TlsVersion (e.g. '1.2', 'TLS1.2', '0x0303', 770).

.OUTPUTS
System.Int32
#>
function Resolve-PspktTlsVersion {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "TlsVersion value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    $norm = ($key -replace '\s+', '').ToUpperInvariant()
    if ($script:TlsVersionNameToNumber.ContainsKey($norm)) {
        return [int]$script:TlsVersionNameToNumber[$norm]
    }
    throw "Unknown TLS version '$Value'. Use a short form ('1.0','1.1','1.2','1.3'), a long form ('TLS1.2','SSL3.0'), an integer (770), or a hex string ('0x0303')."
}

<#
.SYNOPSIS
Resolves a TLS content-type value supplied to -TlsContentType
('Handshake', 'Alert', 'ChangeCipherSpec', 'ApplicationData'/'AppData', integer 20-23).

.OUTPUTS
System.Int32
#>
function Resolve-PspktTlsContentType {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "TlsContentType value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    foreach ($name in $script:TlsContentTypeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [int]$script:TlsContentTypeNameToNumber[$name]
        }
    }
    throw "Unknown TLS content type '$Value'. Use a name (ChangeCipherSpec, Alert, Handshake, ApplicationData/AppData) or an integer (20-23)."
}

<#
.SYNOPSIS
Resolves a TLS handshake-type value supplied to -TlsHandshakeType
('ClientHello', 'ServerHello', 'Certificate', 'Finished', etc., or integer).

.OUTPUTS
System.Int32
#>
function Resolve-PspktTlsHandshakeType {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "TlsHandshakeType value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    foreach ($name in $script:TlsHandshakeTypeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [int]$script:TlsHandshakeTypeNameToNumber[$name]
        }
    }
    throw "Unknown TLS handshake type '$Value'. Use a name (ClientHello, ServerHello, Certificate, ServerKeyExchange, ServerHelloDone, ClientKeyExchange, CertificateVerify, CertificateRequest, EncryptedExtensions, NewSessionTicket, Finished, HelloRequest) or an integer."
}

# Standard HTTP/1.1 methods (RFC 7231) plus PATCH (RFC 5789). Used only as a
# soft sanity-check for -HttpMethod values; non-standard methods are still
# accepted (uppercased) so users can filter on custom verbs (e.g. WebDAV).
$script:HttpStandardMethods = @{
    'GET'     = $true
    'POST'    = $true
    'PUT'     = $true
    'DELETE'  = $true
    'HEAD'    = $true
    'OPTIONS' = $true
    'PATCH'   = $true
    'CONNECT' = $true
    'TRACE'   = $true
}

<#
.SYNOPSIS
Normalises an HTTP method value supplied to -HttpMethod. Returns the uppercased
method name. Non-standard methods are accepted (no validation against the
known set) since users may need to filter on custom verbs.

.OUTPUTS
System.String
#>
function Resolve-PspktHttpMethod {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "HttpMethod value cannot be empty."
    }
    if ($key -match '\s') {
        throw "HttpMethod value cannot contain whitespace: '$Value'."
    }
    return $key.ToUpperInvariant()
}

<#
.SYNOPSIS
Resolves an HTTP status value supplied to -HttpStatus. Accepts exact codes
(200, 404), class patterns ('1xx'..'5xx'), or hex strings.

Returns a PSCustomObject with -Code (or 0 if class match) and -Class (1-5,
or 0 if exact-code match).

.OUTPUTS
PSCustomObject
#>
function Resolve-PspktHttpStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "HttpStatus value cannot be empty."
    }

    if ($key -match '^([1-5])[xX][xX]$') {
        return [PSCustomObject]@{ Code = 0; Class = [int]$Matches[1] }
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [PSCustomObject]@{ Code = [Convert]::ToInt32($key.Substring(2), 16); Class = 0 }
    }

    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        if ($parsed -lt 100 -or $parsed -gt 599) {
            throw "HttpStatus '$Value' is out of range (100-599)."
        }
        return [PSCustomObject]@{ Code = $parsed; Class = 0 }
    }

    throw "Unknown HTTP status '$Value'. Use a 3-digit code (200, 404, 503), a class pattern ('2xx','4xx','5xx'), or a hex string."
}

# DHCPv4 and DHCPv6 use overlapping numeric spaces. A name unique to one
# family resolves to that family only; a name shared by both (e.g. "Request")
# resolves to both; an integer also resolves to both.

# DHCPv4 message types (option 53 values).
$script:DhcpV4MessageTypeNameToNumber = @{
    'Discover' = 1
    'Offer'    = 2
    'Request'  = 3
    'Decline'  = 4
    'Ack'      = 5
    'Nak'      = 6
    'Release'  = 7
    'Inform'   = 8
}

# DHCPv6 message types (first payload byte).
$script:DhcpV6MessageTypeNameToNumber = @{
    'Solicit'             = 1
    'Advertise'           = 2
    'Request'             = 3
    'Confirm'             = 4
    'Renew'               = 5
    'Rebind'              = 6
    'Reply'               = 7
    'Release'             = 8
    'Decline'             = 9
    'Reconfigure'         = 10
    'Information-request' = 11
    'InformationRequest'  = 11
    'Relay-forward'       = 12
    'RelayForward'        = 12
    'Relay-reply'         = 13
    'RelayReply'          = 13
}

<#
.SYNOPSIS
Resolves a DHCP message-type value supplied to -DhcpMessageType. Returns a
PSCustomObject with -V4 and -V6 properties; each is null when the value
doesn't apply to that family or a numeric value when it does.

A name unique to one family (e.g. 'Discover') sets only that family's
property. A name shared by both (e.g. 'Request') sets both. An integer
or hex value sets both because the same number means different messages
in each family.

.OUTPUTS
PSCustomObject
#>
function Resolve-PspktDhcpMessageType {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "DhcpMessageType value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        $n = [Convert]::ToInt32($key.Substring(2), 16)
        return [PSCustomObject]@{ V4 = $n; V6 = $n }
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return [PSCustomObject]@{ V4 = $parsed; V6 = $parsed }
    }

    $v4 = $null
    foreach ($name in $script:DhcpV4MessageTypeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            $v4 = [int]$script:DhcpV4MessageTypeNameToNumber[$name]
            break
        }
    }
    $v6 = $null
    foreach ($name in $script:DhcpV6MessageTypeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            $v6 = [int]$script:DhcpV6MessageTypeNameToNumber[$name]
            break
        }
    }
    if ($null -eq $v4 -and $null -eq $v6) {
        throw "Unknown DHCP message type '$Value'. Use a DHCPv4 name (Discover, Offer, Request, Decline, Ack, Nak, Release, Inform), a DHCPv6 name (Solicit, Advertise, Request, Confirm, Renew, Rebind, Reply, Release, Decline, Reconfigure, Information-request, Relay-forward, Relay-reply), or an integer / hex value."
    }
    return [PSCustomObject]@{ V4 = $v4; V6 = $v6 }
}

# SMB2 command codes (per [MS-SMB2] section 2.2.1).
$script:Smb2CommandNameToNumber = @{
    'Negotiate'       = 0x00
    'SessionSetup'    = 0x01
    'Logoff'          = 0x02
    'TreeConnect'     = 0x03
    'TreeDisconnect'  = 0x04
    'Create'          = 0x05
    'Close'           = 0x06
    'Flush'           = 0x07
    'Read'            = 0x08
    'Write'           = 0x09
    'Lock'            = 0x0A
    'Ioctl'           = 0x0B
    'Cancel'          = 0x0C
    'Echo'            = 0x0D
    'QueryDirectory'  = 0x0E
    'ChangeNotify'    = 0x0F
    'QueryInfo'       = 0x10
    'SetInfo'         = 0x11
    'OplockBreak'     = 0x12
}

# Common NT status codes most useful as SMB2 filter values. Names match
# Smb2Parser.StatusNames; full list is too long for the resolver - users can
# always pass hex (0xC0000022) or integer values for codes not listed here.
$script:Smb2StatusNameToCode = @{
    'SUCCESS'                = 0x00000000
    'PENDING'                = 0x00000103
    'BUFFER_OVERFLOW'        = 0x80000005
    'NO_MORE_FILES'          = 0x80000006
    'UNSUCCESSFUL'           = 0xC0000001
    'NOT_IMPLEMENTED'        = 0xC0000002
    'INVALID_PARAMETER'      = 0xC000000D
    'NO_SUCH_FILE'           = 0xC000000F
    'END_OF_FILE'            = 0xC0000011
    'MORE_PROCESSING_REQUIRED' = 0xC0000016
    'ACCESS_DENIED'          = 0xC0000022
    'BUFFER_TOO_SMALL'       = 0xC0000023
    'OBJECT_NAME_INVALID'    = 0xC0000033
    'OBJECT_NAME_NOT_FOUND'  = 0xC0000034
    'OBJECT_NAME_COLLISION'  = 0xC0000035
    'OBJECT_PATH_NOT_FOUND'  = 0xC000003A
    'OBJECT_PATH_SYNTAX_BAD' = 0xC000003B
    'SHARING_VIOLATION'      = 0xC0000043
    'LOGON_FAILURE'          = 0xC000006D
    'FILE_IS_A_DIRECTORY'    = 0xC00000BA
    'NOT_SUPPORTED'          = 0xC00000BB
    'BAD_NETWORK_NAME'       = 0xC00000CC
    'NETWORK_ACCESS_DENIED'  = 0xC00000D5
    'DIRECTORY_NOT_EMPTY'    = 0xC0000101
    'CANCELLED'              = 0xC0000120
    'FILE_CLOSED'            = 0xC0000128
    'USER_SESSION_DELETED'   = 0xC0000203
    'CONNECTION_DISCONNECTED' = 0xC000020C
    'NETWORK_SESSION_EXPIRED' = 0xC000035C
}

# NT status code class names (top 2 bits of the 32-bit code).
$script:Smb2StatusClassNameToNumber = @{
    'Success'        = 0
    'Informational'  = 1
    'Info'           = 1
    'Warning'        = 2
    'Error'          = 3
}

<#
.SYNOPSIS
Resolves an SMB2 command value supplied to -SmbCommand (name, integer, or hex).

.OUTPUTS
System.Int32
#>
function Resolve-PspktSmb2Command {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "SmbCommand value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    foreach ($name in $script:Smb2CommandNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [int]$script:Smb2CommandNameToNumber[$name]
        }
    }
    throw "Unknown SMB2 command '$Value'. Use a name (Negotiate, SessionSetup, Logoff, TreeConnect, TreeDisconnect, Create, Close, Flush, Read, Write, Lock, Ioctl, Cancel, Echo, QueryDirectory, ChangeNotify, QueryInfo, SetInfo, OplockBreak) or an integer / hex value."
}

<#
.SYNOPSIS
Resolves an SMB2 status value supplied to -SmbStatus. Returns a PSCustomObject
with -Code (or 0 for a class match) and -Class (0-3 for class-only inputs,
-1 for exact-code inputs).

Accepts:
- Class names: 'Success', 'Informational' / 'Info', 'Warning', 'Error'
- Status names: 'ACCESS_DENIED', 'NO_SUCH_FILE', etc. (case-insensitive)
- Hex strings: '0xC0000022'
- Integers: 3221225506

.OUTPUTS
PSCustomObject
#>
function Resolve-PspktSmb2Status {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "SmbStatus value cannot be empty."
    }

    foreach ($name in $script:Smb2StatusClassNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [PSCustomObject]@{ Code = ([uint32]0); Class = [int]$script:Smb2StatusClassNameToNumber[$name] }
        }
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [PSCustomObject]@{ Code = [Convert]::ToUInt32($key.Substring(2), 16); Class = -1 }
    }
    $parsedUInt = [uint32]0
    if ([uint32]::TryParse($key, [ref]$parsedUInt)) {
        return [PSCustomObject]@{ Code = $parsedUInt; Class = -1 }
    }

    foreach ($name in $script:Smb2StatusNameToCode.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [PSCustomObject]@{ Code = [uint32]$script:Smb2StatusNameToCode[$name]; Class = -1 }
        }
    }

    throw "Unknown SMB2 status '$Value'. Use a class name (Success, Informational, Warning, Error), a status name (ACCESS_DENIED, NO_SUCH_FILE, OBJECT_NAME_NOT_FOUND, LOGON_FAILURE, SHARING_VIOLATION, BAD_NETWORK_NAME, NETWORK_ACCESS_DENIED, ...), or an integer / hex value."
}

# ICMPv6 type names - short and long forms accepted, case-insensitive on input.
# Sources: RFC 4443 (core), RFC 4861 (NDP), RFC 2710 (MLD).
$script:Icmpv6TypeNameToNumber = @{
    'DestinationUnreachable'   = 1
    'DestUnreach'              = 1
    'PacketTooBig'             = 2
    'TimeExceeded'             = 3
    'ParameterProblem'         = 4
    'EchoRequest'              = 128
    'EchoReply'                = 129
    'MulticastListenerQuery'   = 130
    'MulticastListenerReport'  = 131
    'MulticastListenerDone'    = 132
    'RouterSolicitation'       = 133
    'RouterSolicit'            = 133
    'RS'                       = 133
    'RouterAdvertisement'      = 134
    'RouterAdvert'             = 134
    'RA'                       = 134
    'NeighborSolicitation'     = 135
    'NeighborSolicit'          = 135
    'NS'                       = 135
    'NeighborAdvertisement'    = 136
    'NeighborAdvert'           = 136
    'NA'                       = 136
    'RedirectMessage'          = 137
    'Redirect'                 = 137
    'RouterRenumbering'        = 138
    'InverseND_Solicit'        = 141
    'InverseND_Advert'         = 142
    'MLDv2Report'              = 143
}

<#
.SYNOPSIS
Resolves an ICMPv4 type value supplied to -IcmpType. Accepts ICMP4_TYPE enum
names (full 'ICMP4_ECHO_REQUEST' or short 'EchoRequest' / 'ECHO_REQUEST'),
integers, or hex strings.

.OUTPUTS
System.Int32
#>
function Resolve-PspktIcmp4Type {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "IcmpType value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }

    # Match against ICMP4_TYPE enum names. Accept ICMP4_<NAME>, <NAME>, or the
    # CamelCase short form (EchoRequest <-> ICMP4_ECHO_REQUEST).
    $normalized = $key.ToUpperInvariant() -replace '[\s_-]', ''
    foreach ($name in [ICMP4_TYPE].GetEnumNames()) {
        $nameNoUnder = $name -replace '_', ''
        $shortNoUnder = ($name -replace '^ICMP4_', '') -replace '_', ''
        if ($normalized -eq $nameNoUnder.ToUpperInvariant() -or $normalized -eq $shortNoUnder.ToUpperInvariant()) {
            return [int][ICMP4_TYPE]::$name
        }
    }

    throw "Unknown ICMPv4 type '$Value'. Use an ICMP4_TYPE name (ICMP4_ECHO_REQUEST or EchoRequest, ICMP4_DST_UNREACH or DstUnreach, ICMP4_REDIRECT, ICMP4_TIME_EXCEEDED, ...), or an integer / hex value."
}

<#
.SYNOPSIS
Resolves an ICMPv6 type value supplied to -Icmpv6Type. Accepts long names
('NeighborSolicitation'), short names ('NS','NA','RA','RS','Redirect',
'EchoRequest', etc.), integers, or hex strings.

.OUTPUTS
System.Int32
#>
function Resolve-PspktIcmpv6Type {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]
        $Value
    )

    $key = $Value.Trim()
    if ([string]::IsNullOrEmpty($key)) {
        throw "Icmpv6Type value cannot be empty."
    }

    if ($key -match '^0[xX][0-9A-Fa-f]+$') {
        return [Convert]::ToInt32($key.Substring(2), 16)
    }
    $parsed = 0
    if ([int]::TryParse($key, [ref]$parsed)) {
        return $parsed
    }
    foreach ($name in $script:Icmpv6TypeNameToNumber.Keys) {
        if ([string]::Equals($name, $key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [int]$script:Icmpv6TypeNameToNumber[$name]
        }
    }
    throw "Unknown ICMPv6 type '$Value'. Use a name (EchoRequest, EchoReply, RouterSolicitation/RS, RouterAdvertisement/RA, NeighborSolicitation/NS, NeighborAdvertisement/NA, Redirect, DestinationUnreachable, PacketTooBig, TimeExceeded, ParameterProblem, ...), or an integer / hex value."
}

<#
.SYNOPSIS
Returns $true when at least one filter in $Filters already lets packets matching
(EtherType, TransportProtocol, Port) reach the consumer.

.DESCRIPTION
Used by Start-Pspkt's predicate auto-imply blocks to decide whether to add a
capture filter for the predicate's target protocol. A filter "covers" the target
when each of EtherType / TransportProtocol / Port1 is either unset on the
filter (meaning "no constraint") OR equal to the target value.

Pktmon's kernel-side filters OR-combine across the filter list, so as long as
one filter would let the target through, the auto-imply is redundant. When no
filter covers the target - for example combining -ARP (EtherType=ARP only)
with -Icmpv6Type (needs IPv6 ICMPv6) - the auto-imply must fire so the
predicate has packets to evaluate.

.PARAMETER Filters
The quick-filter ArrayList being assembled.

.PARAMETER EtherType
Target EtherType name (e.g. 'IPv4', 'IPv6') or empty string for "any".

.PARAMETER TransportProtocol
Target IPv4Protocol name (e.g. 'TCP', 'UDP', 'ICMP', 'IPv6_ICMP') or empty string for "any".

.PARAMETER Port
Target port number (1-65535) or 0 for "any".

.OUTPUTS
System.Boolean
#>
function Test-PspktQuickFilterCoverage {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        $Filters,

        [Parameter(Mandatory = $false)]
        [string]
        $EtherType = '',

        [Parameter(Mandatory = $false)]
        [string]
        $TransportProtocol = '',

        [Parameter(Mandatory = $false)]
        [uint16]
        $Port = 0
    )

    if ($null -eq $Filters -or $Filters.Count -eq 0) { return $false }

    $expectedEt = if ([string]::IsNullOrEmpty($EtherType)) { [uint16]0 }
                  else { [uint16][ETHERTYPE]::$EtherType }
    $expectedTp = if ([string]::IsNullOrEmpty($TransportProtocol)) { [int16][IPv4Protocol]::ANY }
                  else { [int16][IPv4Protocol]::$TransportProtocol }
    $expectedPort = [uint16]$Port
    $anyTp = [int16][IPv4Protocol]::ANY

    foreach ($f in $Filters) {
        if ($null -eq $f) { continue }
        # Coverage relation: T subset of F. A filter F covers target T if every T-packet
        # satisfies F's constraints. So when F constrains an axis but T leaves
        # it open (= "any"), F EXCLUDES most T-packets and therefore does NOT
        # cover T - the early-skip below catches that case via the
        # `$expectedX -eq <unset>` clause. When both F and T constrain an axis,
        # they must agree.
        if ($f.EtherType -ne 0 -and ($expectedEt -eq 0 -or $f.EtherType -ne $expectedEt)) {
            continue
        }
        if ($f.TransportProtocol -ne $anyTp -and ($expectedTp -eq $anyTp -or $f.TransportProtocol -ne $expectedTp)) {
            continue
        }
        if ($f.Port1 -ne 0 -and ($expectedPort -eq 0 -or $f.Port1 -ne $expectedPort)) {
            continue
        }
        return $true
    }
    return $false
}

<#
.SYNOPSIS
Returns the list of MAC addresses for a Hyper-V VM's vmNICs, including
VMs that are powered off, saved, or paused.

.DESCRIPTION
Used by Start-Pspkt to AND-combine each vmNIC MAC with every quick / app-
imply filter when -VM / -VMName is supplied. The Hyper-V cmdlets used
here read MACs directly from the VM configuration (not from pktmon), so
the lookup succeeds regardless of the VM's power state - Off, Saved,
Paused, Running, or Starting all work.

Layered fallbacks are attempted in order until one returns adapters:
    1. Get-VMNetworkAdapter -VM <obj> / -VMName <string>      (primary)
    2. <vmObject> | Get-VMNetworkAdapter                       (works when
       the parameter form fails due to remoting / cluster quirks; matches
       the canonical Hyper-V usage: Get-VM Foo | Get-VMNetworkAdapter |
       ForEach-Object MacAddress)
    3. <vmObject>.NetworkAdapters                              (last resort
       - read the property directly off the VM object)

When -VMName is supplied the function first resolves the name to a VM
object via Get-VM so fallbacks 2 and 3 are available.

Hyper-V returns '000000000000' for dynamic MACs that have never been
allocated (a brand-new VM that has never been started); those NICs are
skipped with a warning (suppress via -NoWarning) so callers don't add a
useless all-zeroes filter. If no usable MAC remains, Start-Pspkt setup
fails instead of starting an unscoped capture.

If the Hyper-V PowerShell module is not installed on the host the function
throws - pspkt cannot scope to a VM that the host cannot enumerate.

When neither -VM nor -VMName is supplied the function returns an empty
array.

.PARAMETER VM
Hyper-V VM object (from Get-VM).

.PARAMETER VMName
Hyper-V VM name string.

.PARAMETER NoWarning
Suppress the per-NIC "no assigned MAC" warning.

.OUTPUTS
System.String[]
#>
function Get-PspktVMMacList {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $false)]
        [object]
        $VM,

        [Parameter(Mandatory = $false)]
        [string]
        $VMName,

        [Parameter(Mandatory = $false)]
        [switch]
        $NoWarning
    )

    $macs = [System.Collections.ArrayList]::new()

    if ($null -eq $VM -and [string]::IsNullOrEmpty($VMName)) {
        return @()
    }

    # Hyper-V module sanity check. Get-VMNetworkAdapter is the canonical
    # source for vmNIC MAC addresses across all VM power states.
    if (-not (Get-Command Get-VMNetworkAdapter -ErrorAction SilentlyContinue)) {
        throw "The Hyper-V PowerShell module is not installed. Install RSAT-Hyper-V-Tools or enable the Hyper-V role to use -VM / -VMName."
    }

    # Resolve the VM object up front so the fallback chain can use it
    # regardless of whether the caller passed -VM or -VMName.
    $vmObj  = $null
    $label  = $null

    if ($null -ne $VM) {
        $vmObj = $VM
        $label = "$($VM.Name)"
    } else {
        $label = $VMName
        try {
            $vmObj = Get-VM -Name $VMName -ErrorAction Stop
        } catch {
            throw "Failed to resolve VM '$VMName' via Get-VM. Verify the VM name is spelled correctly and accessible to the current user."
        }
    }

    # Fallback chain. Each step is independent - we stop on the first one
    # that yields adapters (even adapters with all-zero MACs count: those
    # still tell us "the VM has a vmNIC, the MAC just isn't allocated").
    $adapters = $null

    if ($null -ne $vmObj) {
        $adapters = Get-VMNetworkAdapter -VM $vmObj -ErrorAction SilentlyContinue
    }
    if (($null -eq $adapters -or @($adapters).Count -eq 0) -and -not [string]::IsNullOrEmpty($VMName)) {
        $adapters = Get-VMNetworkAdapter -VMName $VMName -ErrorAction SilentlyContinue
    }

    # Step 2: pipeline form (matches the user-facing example
    # `Get-VM Foo | Get-VMNetworkAdapter | ForEach-Object MacAddress`).
    # Some remoting / cluster configurations surface adapters only via the
    # pipeline binder, so try that explicitly before giving up.
    if (($null -eq $adapters -or @($adapters).Count -eq 0) -and $null -ne $vmObj) {
        $adapters = $vmObj | Get-VMNetworkAdapter -ErrorAction SilentlyContinue
    }

    # Step 3: read the NetworkAdapters collection directly off the VM
    # object. Works even when the cmdlet path fails entirely (eg. partial
    # WMI namespace damage), provided the VM object is a real Hyper-V
    # VirtualMachine PSObject.
    if (($null -eq $adapters -or @($adapters).Count -eq 0) -and $null -ne $vmObj -and $null -ne $vmObj.NetworkAdapters) {
        $adapters = @($vmObj.NetworkAdapters)
    }

    if ($null -eq $adapters -or @($adapters).Count -eq 0) {
        if (-not $NoWarning.IsPresent) {
            Write-Warning "VM '$label' has no virtual network adapters discoverable via Get-VMNetworkAdapter. VM-scoped capture cannot start without a usable vmNIC MAC address."
        }
        return @()
    }

    foreach ($adapter in $adapters) {
        $rawMac = "$($adapter.MacAddress)"
        if ([string]::IsNullOrEmpty($rawMac) -or $rawMac -eq '000000000000') {
            if (-not $NoWarning.IsPresent) {
                Write-Warning "VM '$label' vmNIC '$($adapter.Name)' has no assigned MAC address (dynamic-MAC VM that has never been started?). Skipping per-NIC MAC filter."
            }
            continue
        }
        $macStr = $rawMac -replace '(.{2})(?=.)', '$1-'
        $null = $macs.Add($macStr)
    }

    return ,([string[]]$macs.ToArray())
}

<#
.SYNOPSIS
Returns a new pspktFilter that is a deep copy of the supplied filter.

.DESCRIPTION
Used by Start-Pspkt to expand quick / app-imply filters across each VM-NIC
MAC when -VM / -VMName is active. Pktmon filters OR-combine across the
session's filter list, so AND-combining the VM MAC scope with a quick
filter's protocol scope must happen inside a single filter object - which
in turn means we need a clone per (filter, MAC) pair instead of mutating the
original.

.PARAMETER Filter
The pspktFilter to clone.

.PARAMETER NameSuffix
Optional string appended to the clone's Name property for traceability
(e.g. '-VM-AA-BB-CC-DD-EE-FF').

.OUTPUTS
pspktFilter
#>
function Copy-PspktFilter {
    [CmdletBinding()]
    [OutputType([pspktFilter])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [pspktFilter]
        $Filter,

        [Parameter(Mandatory = $false)]
        [string]
        $NameSuffix
    )

    $clone = [pspktFilter]::new()
    $clone.Name              = if ([string]::IsNullOrEmpty($NameSuffix)) { $Filter.Name } else { "$($Filter.Name)$NameSuffix" }
    if ($null -ne $Filter.Mac1) { $clone.Mac1 = [byte[]]$Filter.Mac1.Clone() }
    if ($null -ne $Filter.Mac2) { $clone.Mac2 = [byte[]]$Filter.Mac2.Clone() }
    $clone.VlanId            = $Filter.VlanId
    $clone.EtherType         = $Filter.EtherType
    $clone.DSCP              = $Filter.DSCP
    $clone.TransportProtocol = $Filter.TransportProtocol
    if ($null -ne $Filter.Ip1) { $clone.Ip1 = $Filter.Ip1 }
    if ($null -ne $Filter.Ip2) { $clone.Ip2 = $Filter.Ip2 }
    $clone.PrefixLength1     = $Filter.PrefixLength1
    $clone.PrefixLength2     = $Filter.PrefixLength2
    $clone.Port1             = $Filter.Port1
    $clone.Port2             = $Filter.Port2
    $clone.TCPFlags          = $Filter.TCPFlags
    $clone.VxLanPort         = $Filter.VxLanPort
    $clone.EncapType         = $Filter.EncapType
    return $clone
}

<#
.SYNOPSIS
Applies bound values to an existing pspktSession.

.DESCRIPTION
Internal helper used by Set-PspktSession.

.PARAMETER Session
Session object to update.
#>
function Update-PspktSessionInternal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)]
        [ValidateNotNull()]
        [pspktSession]
        $Session,

        [Parameter(Mandatory = $false)]
        [string]
        $Name,

        [Parameter(Mandatory = $false)]
        [bool]
        $Active,

        [Parameter(Mandatory = $false)]
        [PspktCaptureType]
        $CaptureType,

        [Parameter(Mandatory = $false)]
        [PspktLogMode]
        $LogMode,

        [Parameter(Mandatory = $false)]
        [uint32]
        $EventFlags,

        [Parameter(Mandatory = $false)]
        [uint32]
        $PacketSize,

        [Parameter(Mandatory = $false)]
        [uint32]
        $FileSize,

        [Parameter(Mandatory = $false)]
        [string]
        $FileName,

        [Parameter(Mandatory = $false)]
        [bool]
        $CountersOnly
    )

    if ($PSBoundParameters.ContainsKey('Active')) {
        throw "Active cannot be changed through Set-PspktSession. Use Start-Pspkt or Stop-Pspkt."
    }

    if ($PSBoundParameters.ContainsKey('Name')) {
        $Session.Name = $Name
    }

    if ($PSBoundParameters.ContainsKey('CaptureType')) {
        $Session.CaptureType = $CaptureType
    }

    if ($PSBoundParameters.ContainsKey('LogMode')) {
        $Session.LogMode = $LogMode
    }

    if ($PSBoundParameters.ContainsKey('EventFlags')) {
        $Session.EventFlags = $EventFlags
    }

    if ($PSBoundParameters.ContainsKey('PacketSize')) {
        $Session.PacketSize = $PacketSize
    }

    if ($PSBoundParameters.ContainsKey('FileSize')) {
        $Session.FileSize = $FileSize
    }

    if ($PSBoundParameters.ContainsKey('FileName')) {
        $Session.FileName = $FileName
    }

    if ($PSBoundParameters.ContainsKey('CountersOnly')) {
        $Session.CountersOnly = $CountersOnly
    }

    return $Session
}

<#
.SYNOPSIS
Creates a new live packet monitor session.

.DESCRIPTION
Initializes a pspkt instance, creates a live session, and returns it.
The pspkt instance is stored on the session for lifecycle management.
The caller is responsible for storing the returned session object.

.PARAMETER Name
Name for the new session.

.OUTPUTS
pspktSession
#>
function New-PspktSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Name
    )

    return New-PspktSessionInternal -Name $Name -PspktInstance ([pspkt]::new())
}

<#
.SYNOPSIS
Creates a live session using a supplied pktmon owner.

.OUTPUTS
pspktSession
#>
function New-PspktSessionInternal {
    [CmdletBinding()]
    [OutputType([pspktSession])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Name,

        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [pspkt]
        $PspktInstance
    )

    $PspktInstance.PacketMonitorInitialize()
    try {
        return $PspktInstance.PacketMonitorCreateLiveSession($Name)
    } catch {
        $createError = $_
        if (
            $PspktInstance.OpenPktmonSessions.Count -eq 0 -and
            $PspktInstance.OpenPktmonRealTimeStreams.Count -eq 0
        ) {
            try {
                $PspktInstance.PacketMonitorUninitialize()
            } catch {
                throw "$($createError.Exception.Message) Cleanup failed: $($_.Exception.Message)"
            }
        }
        throw $createError
    }
}

<#
.SYNOPSIS
Gets the current packet monitor status.

.DESCRIPTION
Parses the output of 'pktmon status' to report whether pktmon is actively
capturing, what filters are configured, and what components are being monitored.
This detects any active pktmon session, including sessions not created by pspkt
or orphaned from a previous run.

.OUTPUTS
PSCustomObject with properties: Active, CaptureType, MonitoredComponents, Filters
#>
function Get-PspktSession {
    [CmdletBinding()]
    param()

    $statusOutput = pktmon status 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "pktmon status failed with exit code $LASTEXITCODE"
    }

    $raw = $statusOutput | Out-String
    $lines = $raw -split "`r?`n"

    $captureType = $null
    $monitoredComponents = $null
    $filters = [System.Collections.ArrayList]::new()

    $section = 'header'
    $inFilterTable = $false

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]

        # Parse "key:value" lines where value may be on the same line or the next
        if ($line -match '^\s*Capture Type:(.*)') {
            $val = $Matches[1].Trim()
            if ([string]::IsNullOrEmpty($val) -and ($i + 1) -lt $lines.Count) {
                $val = $lines[$i + 1].Trim()
                $i++
            }
            $captureType = $val
            continue
        }

        if ($line -match '^\s*Monitored Components:(.*)') {
            $val = $Matches[1].Trim()
            if ([string]::IsNullOrEmpty($val) -and ($i + 1) -lt $lines.Count) {
                $val = $lines[$i + 1].Trim()
                $i++
            }
            $monitoredComponents = $val
            continue
        }

        if ($line -match '^\s*Packet Filters:') {
            $inFilterTable = $true
            continue
        }

        if ($inFilterTable) {
            if ($line -match '^\s*#\s+Name' -or $line -match '^\s*-+\s+-+') {
                continue
            }

            if ($line -match '^\s*(\d+)\s+(.+)') {
                $parts = $line.Trim() -split '\s{2,}'
                $filterObj = [PSCustomObject]@{
                    Number     = $parts[0].Trim()
                    Name       = if ($parts.Count -gt 1) { $parts[1].Trim() } else { '' }
                    MACAddress = if ($parts.Count -gt 2) { $parts[2].Trim() } else { '' }
                    EtherType  = if ($parts.Count -gt 3) { $parts[3].Trim() } else { '' }
                    Protocol   = if ($parts.Count -gt 4) { $parts[4].Trim() } else { '' }
                }
                $null = $filters.Add($filterObj)
            }
        }
    }

    $isActive = -not [string]::IsNullOrEmpty($captureType)

    [PSCustomObject]@{
        Active              = $isActive
        CaptureType         = $captureType
        MonitoredComponents = $monitoredComponents
        Filters             = $filters
    }
}

<#
.SYNOPSIS
Updates an existing session.

.DESCRIPTION
Accepts a session via parameter or pipeline and applies bound values
including capture configuration (CaptureType, LogMode, PacketSize, etc.).

.PARAMETER Session
Session to update.

.PARAMETER Name
New name for the session.

.PARAMETER Active
Reserved for compatibility. Direct active-state changes are rejected; use Start-Pspkt or Stop-Pspkt so capture ownership and file-writer cleanup remain coordinated.

.PARAMETER CaptureType
Capture type: All, Flow, or Drop.

.PARAMETER LogMode
Logging mode: Circular, MultiFile, Memory, or RealTime.

.PARAMETER EventFlags
Event flags bitmask (0x032 default).

.PARAMETER PacketSize
Maximum bytes to log per packet. 0 means full packet.

.PARAMETER FileSize
Maximum log file size in MB.

.PARAMETER FileName
Log file name.

.PARAMETER CountersOnly
Capture counters only without packet logging.

.OUTPUTS
pspktSession
#>
function Set-PspktSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)]
        [ValidateNotNull()]
        [pspktSession]
        $Session,

        [Parameter(Mandatory = $false)]
        [string]
        $Name,

        [Parameter(Mandatory = $false)]
        [bool]
        $Active,

        [Parameter(Mandatory = $false)]
        [PspktCaptureType]
        $CaptureType,

        [Parameter(Mandatory = $false)]
        [PspktLogMode]
        $LogMode,

        [Parameter(Mandatory = $false)]
        [uint32]
        $EventFlags,

        [Parameter(Mandatory = $false)]
        [uint32]
        $PacketSize,

        [Parameter(Mandatory = $false)]
        [uint32]
        $FileSize,

        [Parameter(Mandatory = $false)]
        [string]
        $FileName,

        [Parameter(Mandatory = $false)]
        [bool]
        $CountersOnly
    )

    process {
        Update-PspktSessionInternal @PSBoundParameters
    }
}

<#
.SYNOPSIS
Loads a BoxyBox TUI menu definition (JSON) for a box, honoring user overrides.

.DESCRIPTION
Menus are JSON files of {Name, DisplayName, Hotkey} items rendered as
"[Hotkey]DisplayName". A user copy at $HOME\.pspkt\menus\<Box>.json overrides the
shipped default at TUI\BoxyBox\menus\<Box>.json, allowing custom display text and
localization. Menu hotkeys are presentation-only; runtime bindings remain fixed in
the Analysis input handler. Returns a BoxyBox.MenuDefinition (empty on any load failure).

.PARAMETER Box
Menu name: TextLive, TextFocus, or Details.

.PARAMETER UserMenuRoot
Directory containing optional user menu overrides. Defaults to $HOME\.pspkt\menus.

.OUTPUTS
BoxyBox.MenuDefinition
#>
function Get-PspktTuiMenu {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Box,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [string]
        $UserMenuRoot = (Join-Path $HOME '.pspkt\menus')
    )

    $def = [BoxyBox.MenuDefinition]::new($Box)
    $userPath    = Join-Path $UserMenuRoot "$Box.json"
    $shippedPath = Join-Path $PSScriptRoot "..\TUI\BoxyBox\menus\$Box.json"
    $path = if (Test-Path -LiteralPath $userPath) { $userPath }
            elseif (Test-Path -LiteralPath $shippedPath) { $shippedPath }
            else { $null }

    if ($null -ne $path) {
        try {
            $json = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -ne $json.Box) { $def.Box = $json.Box }
            foreach ($m in $json.Menu) {
                $null = $def.AddItem([string]$m.Name, [string]$m.DisplayName, [string]$m.Hotkey)
            }
        } catch {
            Write-Verbose "Failed to load TUI menu '$Box' from $path : $_"
        }
    }
    return $def
}

<#
.SYNOPSIS
Loads and validates the shipped Analysis Help content.

.OUTPUTS
A PSCustomObject containing Title, Lines, and Sections.
#>
function Get-PspktTuiHelpContent {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $helpPath = Join-Path $PSScriptRoot '..\TUI\AnalysisHelp.json'
    if (-not (Test-Path -LiteralPath $helpPath)) {
        throw [System.IO.InvalidDataException]::new(
            "The shipped Analysis Help file was not found: $helpPath"
        )
    }

    try {
        $json = Get-Content -LiteralPath $helpPath -Raw -Encoding UTF8 |
            ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw [System.IO.InvalidDataException]::new(
            "The shipped Analysis Help file is not valid JSON: $helpPath",
            $_.Exception
        )
    }

    $requireProperty = {
        param(
            [Parameter(Mandatory = $true)]
            [object]
            $InputObject,

            [Parameter(Mandatory = $true)]
            [string]
            $Name,

            [Parameter(Mandatory = $true)]
            [string]
            $Context
        )

        $property = $InputObject.PSObject.Properties[$Name]
        if ($null -eq $property) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help $Context is missing required property '$Name'."
            )
        }
        return $property.Value
    }

    $title = [string](& $requireProperty $json 'Title' 'root')
    if ($title -ne 'Analysis Help') {
        throw [System.IO.InvalidDataException]::new(
            "Analysis Help Title must be 'Analysis Help'."
        )
    }

    $expectedSections = [ordered]@{
        Global = @('Help', 'Stop', 'StopCtrlC', 'Save')
        TextLive = @('Focus', 'Pause')
        TextFocus = @(
            'Resume', 'Pause', 'Switch', 'Copy',
            'MoveLine', 'MovePage', 'Boundary', 'Justify'
        )
        Details = @(
            'Resume', 'Pause', 'Switch', 'Copy',
            'MoveLine', 'MovePage', 'Boundary', 'TextBoundary',
            'Expand', 'Collapse', 'ExpandAll', 'CollapseAll',
            'PrevNext', 'PageText'
        )
        HelpOverlay = @(
            'CloseHelp', 'Stop', 'StopCtrlC',
            'ScrollLine', 'ScrollPage', 'ScrollBoundary'
        )
    }

    $sections = @(& $requireProperty $json 'Sections' 'root')
    if ($sections.Count -ne $expectedSections.Count) {
        throw [System.IO.InvalidDataException]::new(
            "Analysis Help must contain exactly $($expectedSections.Count) sections."
        )
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $sectionIndex = 0
    foreach ($sectionEntry in $expectedSections.GetEnumerator()) {
        $section = $sections[$sectionIndex]
        if ($null -eq $section) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help section $sectionIndex is null."
            )
        }

        $sectionId = [string](& $requireProperty $section 'Id' "section $sectionIndex")
        if ($sectionId -ne $sectionEntry.Key) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help section $sectionIndex must be '$($sectionEntry.Key)'."
            )
        }

        $displayName = [string](
            & $requireProperty $section 'DisplayName' "section '$sectionId'"
        )
        if ([string]::IsNullOrWhiteSpace($displayName)) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help section '$sectionId' has an empty DisplayName."
            )
        }
        $null = $lines.Add($displayName)

        $bindings = @(
            & $requireProperty $section 'Bindings' "section '$sectionId'"
        )
        $expectedActions = @($sectionEntry.Value)
        if ($bindings.Count -ne $expectedActions.Count) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help section '$sectionId' has an unexpected binding count."
            )
        }

        for ($bindingIndex = 0; $bindingIndex -lt $bindings.Count; $bindingIndex++) {
            $binding = $bindings[$bindingIndex]
            if ($null -eq $binding) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help section '$sectionId' binding $bindingIndex is null."
                )
            }

            $bindingContext = "section '$sectionId' binding $bindingIndex"
            $action = [string](
                & $requireProperty $binding 'Action' $bindingContext
            )
            if ($action -ne $expectedActions[$bindingIndex]) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help $bindingContext must be action '$($expectedActions[$bindingIndex])'."
                )
            }

            $chords = @(& $requireProperty $binding 'Chords' $bindingContext)
            if ($chords.Count -eq 0 -or @(
                $chords | Where-Object { [string]::IsNullOrWhiteSpace([string]$_) }
            ).Count -gt 0) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help $bindingContext has invalid Chords."
                )
            }

            $key = [string](& $requireProperty $binding 'Key' $bindingContext)
            $description = [string](
                & $requireProperty $binding 'Description' $bindingContext
            )
            if (
                [string]::IsNullOrWhiteSpace($key) -or
                [string]::IsNullOrWhiteSpace($description)
            ) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help $bindingContext has an empty Key or Description."
                )
            }

            $null = $lines.Add(
                ('  {0,-24} {1}' -f $key, $description).TrimEnd()
            )
        }

        $footerProperty = $section.PSObject.Properties['Footer']
        if ($sectionId -eq 'HelpOverlay') {
            if (
                $null -eq $footerProperty -or
                [string]$footerProperty.Value -ne
                    'While Help is open, all other shortcuts are ignored.'
            ) {
                throw [System.IO.InvalidDataException]::new(
                    'Analysis Help HelpOverlay Footer is invalid.'
                )
            }
            $null = $lines.Add('  ' + [string]$footerProperty.Value)
        } elseif ($null -ne $footerProperty) {
            throw [System.IO.InvalidDataException]::new(
                "Analysis Help section '$sectionId' must not define Footer."
            )
        }

        if ($sectionIndex -lt $sections.Count - 1) {
            $null = $lines.Add('')
        }
        $sectionIndex++
    }

    $leftArrow = [char]0x2190
    $upArrow = [char]0x2191
    $rightArrow = [char]0x2192
    $downArrow = [char]0x2193
    $requiredMenus = [ordered]@{
        TextLive = 'Help/H,Focus/F,Stop/S'
        TextFocus = 'Resume/R,Pause/P,Stop/S,Save/W,Switch/Tab,Copy/Shift+Ctrl+C,Help/H'
        Details = "Expand/$rightArrow,Collapse/$leftArrow,ExpandAll/Ctrl+$rightArrow,CollapseAll/Ctrl+$leftArrow,PrevNext/Ctrl+$upArrow$downArrow,PageText/Ctrl+PgUp|PgDn,Help/H"
    }
    $globalBindings = @(
        ($sections | Where-Object { $_.Id -eq 'Global' }).Bindings
    )
    foreach ($menuEntry in $requiredMenus.GetEnumerator()) {
        $menuPath = Join-Path $PSScriptRoot (
            "..\TUI\BoxyBox\menus\$($menuEntry.Key).json"
        )
        try {
            $menu = Get-Content -LiteralPath $menuPath -Raw -Encoding UTF8 |
                ConvertFrom-Json -ErrorAction Stop
        } catch {
            throw [System.IO.InvalidDataException]::new(
                "The shipped Analysis menu '$($menuEntry.Key)' is invalid: $menuPath",
                $_.Exception
            )
        }

        $actualMenu = @(
            $menu.Menu | ForEach-Object { "$($_.Name)/$($_.Hotkey)" }
        ) -join ','
        if ($actualMenu -ne $menuEntry.Value) {
            throw [System.IO.InvalidDataException]::new(
                "The shipped Analysis menu '$($menuEntry.Key)' does not match Analysis Help."
            )
        }

        $sectionBindings = @(
            ($sections | Where-Object { $_.Id -eq $menuEntry.Key }).Bindings
        )
        $effectiveBindings = @($globalBindings + $sectionBindings)
        foreach ($item in $menu.Menu) {
            $matchingBindings = @(
                $effectiveBindings |
                    Where-Object { $_.Action -eq $item.Name }
            )
            if ($matchingBindings.Count -ne 1) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help action '$($item.Name)' is missing or duplicated for '$($menuEntry.Key)'."
                )
            }
            $displayHotkey = if (
                $null -ne $matchingBindings[0].PSObject.Properties['MenuHotkey']
            ) {
                [string]$matchingBindings[0].MenuHotkey
            } else {
                [string]$matchingBindings[0].Key
            }
            if ([string]$item.Hotkey -ne $displayHotkey) {
                throw [System.IO.InvalidDataException]::new(
                    "Analysis Help hotkey for '$($item.Name)' does not match '$($menuEntry.Key)'."
                )
            }
        }
    }

    return [pscustomobject]@{
        Title = $title
        Lines = [string[]]$lines.ToArray()
        Sections = $sections
    }
}

<#
.SYNOPSIS
Classifies a console key for the Analysis Help modal.

.PARAMETER HelpVisible
Whether the Help overlay is currently visible.

.PARAMETER Key
The ConsoleKey value.

.PARAMETER KeyChar
The character reported for the key.

.PARAMETER Control
Whether Control is pressed.

.PARAMETER Shift
Whether Shift is pressed.

.PARAMETER Alt
Whether Alt is pressed.

.OUTPUTS
None, Open, Close, Stop, Consumed, MoveUp, MoveDown, PageUp, PageDown, MoveHome, or MoveEnd.
#>
function Get-PspktTuiHelpInputAction {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [bool]
        $HelpVisible,

        [Parameter(Mandatory = $true)]
        [ConsoleKey]
        $Key,

        [Parameter(Mandatory = $true)]
        [char]
        $KeyChar,

        [Parameter(Mandatory = $true)]
        [bool]
        $Control,

        [Parameter(Mandatory = $true)]
        [bool]
        $Shift,

        [Parameter(Mandatory = $true)]
        [bool]
        $Alt
    )

    if (-not $HelpVisible) {
        if (-not $Control -and -not $Alt -and $Key -eq [ConsoleKey]::H) {
            return 'Open'
        }
        return 'None'
    }

    if ($Key -eq [ConsoleKey]::Escape) {
        return 'Close'
    }

    if (-not $Control -and -not $Alt) {
        switch ($Key) {
            'H'        { return 'Close' }
            'S'        { return 'Stop' }
            'UpArrow'  { return 'MoveUp' }
            'DownArrow' { return 'MoveDown' }
            'PageUp'   { return 'PageUp' }
            'PageDown' { return 'PageDown' }
            'Home'     { return 'MoveHome' }
            'End'      { return 'MoveEnd' }
        }
    }

    return 'Consumed'
}

<#
.SYNOPSIS
Renders the Analysis Help overlay within the Analysis box area.

.PARAMETER Overlay
The scrollable Help overlay.

.PARAMETER ConsoleWidth
The current console width.

.PARAMETER ConsoleHeight
The current console height.

.PARAMETER AreaTop
The first console row owned by the Analysis boxes.

.OUTPUTS
A PSCustomObject containing Lines, Top, Left, Width, and Count.
#>
function Get-PspktTuiHelpOverlayFrame {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [BoxyBox.ScrollableOverlayBox]
        $Overlay,

        [Parameter(Mandatory = $true)]
        [int]
        $ConsoleWidth,

        [Parameter(Mandatory = $true)]
        [int]
        $ConsoleHeight,

        [Parameter(Mandatory = $true)]
        [int]
        $AreaTop
    )

    $availableHeight = [Math]::Max(0, $ConsoleHeight - $AreaTop + 1)
    if ($availableHeight -eq 0) {
        return [pscustomobject]@{
            Lines = [string[]]@()
            Top = $AreaTop
            Left = 1
            Width = 0
            Count = 0
        }
    }

    $width = [Math]::Max(1, [Math]::Min(80, $ConsoleWidth - 4))
    $bodyRows = [Math]::Max(1, $availableHeight - 5)
    $Overlay.Resize($width, $bodyRows)

    $relativeTop = 0
    $left = 0
    $lines = $Overlay.Render(
        $ConsoleWidth,
        $availableHeight,
        [ref]$relativeTop,
        [ref]$left
    )
    if ($lines.Count -eq 0) {
        return [pscustomobject]@{
            Lines = [string[]]@()
            Top = $AreaTop
            Left = 1
            Width = 0
            Count = 0
        }
    }

    return [pscustomobject]@{
        Lines = [string[]]$lines
        Top = $relativeTop + $AreaTop - 1
        Left = $left
        Width = [BoxyBox.AnsiText]::VisibleLength($lines[0])
        Count = $lines.Count
    }
}

<#
.SYNOPSIS
Updates a suspended transient-overlay deadline.

.PARAMETER Action
Suspend, RefreshSuspended, or Resume.

.PARAMETER Now
The current UTC time.

.PARAMETER Until
The current absolute deadline.

.PARAMETER Remaining
The stored remaining duration.

.PARAMETER Duration
The duration used when refreshing a suspended deadline.

.OUTPUTS
A PSCustomObject containing Until and Remaining.
#>
function Update-PspktTuiDeferredDeadline {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Suspend', 'RefreshSuspended', 'Resume')]
        [string]
        $Action,

        [Parameter(Mandatory = $true)]
        [datetime]
        $Now,

        [Parameter(Mandatory = $true)]
        [datetime]
        $Until,

        [Parameter(Mandatory = $true)]
        [timespan]
        $Remaining,

        [Parameter(Mandatory = $true)]
        [timespan]
        $Duration
    )

    switch ($Action) {
        'Suspend' {
            $remainingDuration = $Until - $Now
            if ($remainingDuration -lt [timespan]::Zero) {
                $remainingDuration = [timespan]::Zero
            }
            return [pscustomobject]@{
                Until = [datetime]::MaxValue
                Remaining = $remainingDuration
            }
        }
        'RefreshSuspended' {
            return [pscustomobject]@{
                Until = [datetime]::MaxValue
                Remaining = $Duration
            }
        }
        'Resume' {
            return [pscustomobject]@{
                Until = $Now.Add($Remaining)
                Remaining = [timespan]::Zero
            }
        }
    }
}

<#
.SYNOPSIS
Resolves Home or End to the oldest or newest retained Text Box sequence.

.OUTPUTS
A boundary action with HasSelection and SelectedSeq, or no output for other keys.
#>
function Get-PspktTuiTextBoundaryAction {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ConsoleKey]
        $Key,

        [Parameter(Mandatory = $true)]
        [long]
        $BaseSeq,

        [Parameter(Mandatory = $true)]
        [long]
        $TotalSeq
    )

    if ($Key -ne [ConsoleKey]::Home -and $Key -ne [ConsoleKey]::End) {
        return
    }

    $hasSelection = $TotalSeq -gt $BaseSeq
    $selectedSeq = $BaseSeq
    if ($hasSelection -and $Key -eq [ConsoleKey]::End) {
        $selectedSeq = $TotalSeq - 1
    }

    return [pscustomobject]@{
        HasSelection = $hasSelection
        SelectedSeq = [long]$selectedSeq
    }
}

<#
.SYNOPSIS
Resolves Ctrl+C modifier combinations to Analysis input actions.

.OUTPUTS
Copy, Stop, or None.
#>
function Get-PspktTuiControlCAction {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ConsoleKey]
        $Key,

        [Parameter(Mandatory = $true)]
        [bool]
        $Control,

        [Parameter(Mandatory = $true)]
        [bool]
        $Shift
    )

    if (-not $Control -or $Key -ne [ConsoleKey]::C) {
        return 'None'
    }
    if ($Shift) {
        return 'Copy'
    }
    return 'Stop'
}

<#
.SYNOPSIS
Returns the sequence cached after a packet-detail lookup.

.OUTPUTS
The selected sequence after a successful lookup or a permanent miss; Int64.MinValue while the packet may still arrive.
#>
function Get-PspktTuiLoadedDetailSequence {
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory = $true)]
        [long]
        $Sequence,

        [Parameter(Mandatory = $true)]
        [bool]
        $LookupSucceeded,

        [Parameter(Mandatory = $true)]
        [long]
        $LatestStoredSequence
    )

    if ($LookupSucceeded -or $Sequence -le $LatestStoredSequence) {
        return $Sequence
    }
    return [long]::MinValue
}

<#
.SYNOPSIS
Clamps a Text Box selection and viewport to the retained sequence range.

.OUTPUTS
An object containing the normalized SelectedSeq and TopSeq values.
#>
function Get-PspktTuiTextViewport {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [long]
        $SelectedSeq,

        [Parameter(Mandatory = $true)]
        [long]
        $TopSeq,

        [Parameter(Mandatory = $true)]
        [long]
        $BaseSeq,

        [Parameter(Mandatory = $true)]
        [long]
        $TotalSeq,

        [Parameter(Mandatory = $true)]
        [int]
        $VisibleRows
    )

    if ($VisibleRows -lt 1) {
        $VisibleRows = 1
    }

    if ($TotalSeq -le $BaseSeq) {
        return [pscustomobject]@{
            SelectedSeq = [long]$BaseSeq
            TopSeq = [long]$BaseSeq
        }
    }

    $lastSeq = $TotalSeq - 1
    if ($SelectedSeq -lt $BaseSeq) {
        $SelectedSeq = $BaseSeq
    } elseif ($SelectedSeq -gt $lastSeq) {
        $SelectedSeq = $lastSeq
    }

    $maxTop = [Math]::Max($BaseSeq, $TotalSeq - $VisibleRows)
    if ($TopSeq -lt $BaseSeq) {
        $TopSeq = $BaseSeq
    } elseif ($TopSeq -gt $maxTop) {
        $TopSeq = $maxTop
    }

    if ($SelectedSeq -lt $TopSeq) {
        $TopSeq = $SelectedSeq
    } elseif ($SelectedSeq -gt $TopSeq + $VisibleRows - 1) {
        $TopSeq = $SelectedSeq - $VisibleRows + 1
    }

    if ($TopSeq -lt $BaseSeq) {
        $TopSeq = $BaseSeq
    } elseif ($TopSeq -gt $maxTop) {
        $TopSeq = $maxTop
    }

    return [pscustomobject]@{
        SelectedSeq = [long]$SelectedSeq
        TopSeq = [long]$TopSeq
    }
}

<#
.SYNOPSIS
Builds a retained packet detail tree without allowing parser failures to escape.

.OUTPUTS
System.Collections.Generic.List[BoxyBox.TreeNode]
#>
function Get-PspktTuiPacketDetailTree {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[BoxyBox.TreeNode]])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [byte[]]
        $PacketBytes,

        [Parameter(Mandatory = $true)]
        [int]
        $PacketLength,

        [Parameter(Mandatory = $true)]
        [int]
        $ComponentId,

        [Parameter(Mandatory = $true)]
        [int]
        $EdgeId,

        [Parameter(Mandatory = $true)]
        [int]
        $Direction
    )

    try {
        $roots = [PacketDetailExtractor]::BuildTree(
            $PacketBytes,
            $PacketLength,
            $ComponentId,
            $EdgeId,
            $Direction
        )
        Write-Output -NoEnumerate ([System.Collections.Generic.List[BoxyBox.TreeNode]]$roots)
        return
    } catch {
        $roots = [System.Collections.Generic.List[BoxyBox.TreeNode]]::new()
        $null = $roots.Add(
            [BoxyBox.TreeNode]::new(
                '(packet detail unavailable - parser error)',
                'DetailParseError',
                $true
            )
        )
        Write-Output -NoEnumerate $roots
    }
}

<#
.SYNOPSIS
Word-wraps a single string into lines that each fit a given visible width, capped at a
maximum number of lines.

.DESCRIPTION
Greedy word wrap used by the Analysis TUI to size the transient runtime-warning panel to
its text. Splits on whitespace and packs words into lines no wider than -Width. When the
wrapped text would exceed -MaxLines, the last kept line is truncated with an ellipsis.
Always returns at least one line.

.PARAMETER Text
The text to wrap.

.PARAMETER Width
Maximum visible width (columns) of each wrapped line.

.PARAMETER MaxLines
Maximum number of lines to return.

.OUTPUTS
System.String[] - the wrapped lines.
#>
function Split-PspktWarningText {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]
        $Text,

        [Parameter(Mandatory = $true)]
        [int]
        $Width,

        [Parameter(Mandatory = $false)]
        [int]
        $MaxLines = 6
    )

    if ($Width -lt 4) { $Width = 4 }
    if ($MaxLines -lt 1) { $MaxLines = 1 }

    $lines = [System.Collections.Generic.List[string]]::new()
    $words = ($Text -split '\s+') | Where-Object { $_.Length -gt 0 }

    foreach ($word in $words) {
        $chunk = $word
        while ($chunk.Length -gt $Width) {
            if ($lines.Count -gt 0 -and $lines[$lines.Count - 1].Length -eq 0) {
                $lines[$lines.Count - 1] = $chunk.Substring(0, $Width)
            } else {
                $null = $lines.Add($chunk.Substring(0, $Width))
            }
            $chunk = $chunk.Substring($Width)
        }
        if ($lines.Count -eq 0) {
            $null = $lines.Add($chunk)
        } else {
            $last = $lines[$lines.Count - 1]
            if ($last.Length -eq 0) {
                $lines[$lines.Count - 1] = $chunk
            } elseif (($last.Length + 1 + $chunk.Length) -le $Width) {
                $lines[$lines.Count - 1] = "$last $chunk"
            } else {
                $null = $lines.Add($chunk)
            }
        }
    }

    if ($lines.Count -eq 0) { $null = $lines.Add('') }

    if ($lines.Count -gt $MaxLines) {
        while ($lines.Count -gt $MaxLines) { $lines.RemoveAt($lines.Count - 1) }
        $keep = $Width - 3
        if ($keep -lt 1) { $keep = 1 }
        $last = $lines[$MaxLines - 1]
        if ($last.Length -gt $keep) { $last = $last.Substring(0, $keep) }
        $lines[$MaxLines - 1] = ($last.TrimEnd() + '...')
    }

    return $lines.ToArray()
}

<#
.SYNOPSIS
Scales a base buffer-size multiplier by a PspktBufferLevel and returns the effective multiplier.

.DESCRIPTION
Maps the -BufferLevel enum to a scale factor (Tiny 0.25, Small 0.5, Default 1.0,
Large 1.5, Huge 4.0, Massive 8.0), applies it to the base BufferSizeMultiplier, rounds, and
clamps the result to the valid uint16 multiplier range [1, 65535].

.PARAMETER BaseMultiplier
The base BufferSizeMultiplier ("the currently defined buffer size") to scale.

.PARAMETER Level
The PspktBufferLevel that determines the scale factor.

.OUTPUTS
System.UInt16 - the effective buffer-size multiplier.
#>
function Get-PspktBufferLevelMultiplier {
    [CmdletBinding()]
    [OutputType([uint16])]
    param(
        [Parameter(Mandatory = $true)]
        [uint16]
        $BaseMultiplier,

        [Parameter(Mandatory = $true)]
        [PspktBufferLevel]
        $Level
    )

    $factor = switch ($Level) {
        ([PspktBufferLevel]::Tiny)      { 0.25 }
        ([PspktBufferLevel]::Small)     { 0.5 }
        ([PspktBufferLevel]::Default)   { 1.0 }
        ([PspktBufferLevel]::Large)     { 1.5 }
        ([PspktBufferLevel]::Huge)      { 4.0 }
        ([PspktBufferLevel]::Massive)   { 8.0 }
        default                         { 1.0 }
    }

    $scaled = [Math]::Round([double]$BaseMultiplier * $factor)
    if ($scaled -lt 1) { $scaled = 1 }
    if ($scaled -gt 65535) { $scaled = 65535 }
    return [uint16]$scaled
}

<#
.SYNOPSIS
Builds a unique pcapng file name for an auto-saved capture from the active quick filters and a timestamp.

.DESCRIPTION
Produces a name of the form 'pspkt-<tag>-<yyyyMMdd-HHmmss>.pcapng', where <tag> is the joined,
sanitized list of active quick-filter names (or 'all' when none were used). Only characters
valid in a file name (letters, digits, dash, underscore) are kept.

.PARAMETER FilterTag
The quick-filter tag (e.g. 'DNS-Ping'). Empty/whitespace becomes 'all'.

.PARAMETER Timestamp
The timestamp to embed. Defaults to the current local time.

.OUTPUTS
System.String - the generated file name (no directory).
#>
function New-PspktCaptureFileName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]
        $FilterTag = 'all',

        [Parameter(Mandatory = $false)]
        [datetime]
        $Timestamp = (Get-Date)
    )

    $tag = if ([string]::IsNullOrWhiteSpace($FilterTag)) { 'all' } else { $FilterTag }
    $tag = ($tag -replace '[^A-Za-z0-9_-]', '')
    if ([string]::IsNullOrWhiteSpace($tag)) { $tag = 'all' }
    $ts = $Timestamp.ToString('yyyyMMdd-HHmmss')
    return "pspkt-$tag-$ts.pcapng"
}

<#
.SYNOPSIS
Runs the BoxyBox Analysis-mode consumer loop: a live scrolling Text Box, with a
focus mode that opens a Details box and supports copy/save.

.DESCRIPTION
Internal helper invoked by Start-Pspkt when -ParsingLevel is Analysis. Drains the
real-time ring, formats each packet into the compact Text Box line (Default-level
parse with the component name omitted), and feeds them into a scrolling BoxyBox
TextBox rendered to a fixed console region (no console scroll). Focus ('f') splits
the screen into a Text box + Details box (Wireshark-style JIT parse tree), 'r'
resumes, 's' stops. Pause ('p') stops collecting new packets (nothing more is added
to the Text box or JIT store) and enters Focus so the frozen buffer can be inspected;
'r' resumes collection. Help ('h') opens a modal scrollable shortcut reference without
stopping packet draining. Shift+Ctrl+C copies the selection; the Save hotkey writes the
retained packets to a pcapng file via an overlay prompt. Menus are JSON-driven and switch
between Full (hotkey+text) and Simple (hotkey only) by console width.

.PARAMETER Session
The active pspkt session whose OutputStream[0] ring is drained.

.PARAMETER PollingIntervalMs
Upper bound on the consumer wait when no packets are available.

.PARAMETER InitialWarnings
Setup warnings collected by Start-Pspkt before the TUI started (e.g. the Analysis
PacketSize auto-bump). They are shown in the runtime warning panel at first paint so
they appear inside the TUI instead of scrolling above it.

.PARAMETER AutoSave
Automatically save the retained packet buffer to a uniquely-named pcapng file on exit
(no prompt). Overrides the exit save prompt.

.PARAMETER NoSave
Suppress the "Save packets to file?" prompt shown on exit. Does not affect the 'w' hotkey.

.PARAMETER AutoSaveTag
Quick-filter tag used to build the auto-save file name (e.g. 'DNS-Ping', or 'all').

.OUTPUTS
PSCustomObject with PacketCount, DroppedCount, and SaveResult (a status string or $null).
#>
function Invoke-PspktAnalysisLoop {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [pspktSession]
        $Session,

        [Parameter(Mandatory = $false)]
        [int]
        $PollingIntervalMs = 50,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string[]]
        $InitialWarnings = $null,

        [Parameter(Mandatory = $false)]
        [switch]
        $AutoSave,

        [Parameter(Mandatory = $false)]
        [switch]
        $NoSave,

        [Parameter(Mandatory = $false)]
        [string]
        $AutoSaveTag = 'all'
    )

    $stream = $Session.OutputStream[0]
    $ESC = [char]27
    $prevDetail = Get-PspktDetailLevel
    $prevTreatCtrlC = $false
    $detailLevelChanged = $false
    $textBoxModeChanged = $false
    $controlCModeChanged = $false
    $consoleOwned = $false
    $areaTop = 2
    $areaHeight = 6
    $frameBuffer = $null
    $helpState = [pscustomobject]@{
        Visible = $false
        Drawn = $false
        TransitionPending = $false
        ResumeTransientsPending = $false
        LastTop = 0
        LastLeft = 0
        LastWidth = 0
        LastCount = 0
        ResidueTop = 0
        ResidueLeft = 0
        ResidueWidth = 0
        ResidueCount = 0
    }
    $notifyState = [pscustomobject]@{
        Text = $null
        Until = [DateTime]::MinValue
        Remaining = [timespan]::Zero
        Suspended = $false
        Drawn = $false
    }
    $warnState = [pscustomobject]@{
        Text = $null
        Until = [DateTime]::MinValue
        Remaining = [timespan]::Zero
        Suspended = $false
        Drawn = $false
    }

    try {
    $helpContent = Get-PspktTuiHelpContent

    # Ensure the parsing color scheme is loaded into the C# formatter so both the Text box
    # lines and the Details tree render with the active profile's colors. The standard
    # real-time branch gets this for free via Get-PspktCaptureHeader; the Analysis branch
    # does not call that, so sync explicitly here (lazy-loads + InitColorScheme on first use).
    $parserModule = $script:PspktParserModule
    $null = & $parserModule { Get-PspktColorScheme }

    Set-PspktDetailLevel -Level 0
    $detailLevelChanged = $true
    [PacketLineFormatter]::SetTextBoxMode($true)
    $textBoxModeChanged = $true

    $consoleWidth = 100
    $consoleHeight = 30
    try { if ([Console]::WindowWidth  -gt 0) { $consoleWidth  = [Console]::WindowWidth } }  catch { }
    try { if ([Console]::WindowHeight -gt 0) { $consoleHeight = [Console]::WindowHeight } } catch { }

    # Row 1 is a status line; the box area fills the remaining rows.
    $boxWidth   = $consoleWidth
    $areaHeight = [Math]::Max(6, $consoleHeight - 1)
    $helpOverlay = [BoxyBox.ScrollableOverlayBox]::new(
        [Math]::Max(1, [Math]::Min(80, $consoleWidth - 4)),
        [Math]::Max(1, $consoleHeight - 6),
        $helpContent.Title,
        [System.Collections.Generic.List[string]]@($helpContent.Lines)
    )

    $liveMenuDef    = Get-PspktTuiMenu -Box 'TextLive'
    $focusMenuDef   = Get-PspktTuiMenu -Box 'TextFocus'
    $detailsMenuDef = Get-PspktTuiMenu -Box 'Details'

    $textBox = [BoxyBox.TextBox]::new($boxWidth, $areaHeight, 200000)
    $liveBox = [BoxyBox.Box]::new($boxWidth, $areaHeight)
    $liveBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($liveMenuDef, $boxWidth)
    $liveRegion = [BoxyBox.ScreenRegion]::new($areaTop, 1, $boxWidth, $areaHeight)

    # Focus layout: Text Box (~40%, min 5 content lines) + Details Box (~60%). The Text box's
    # bottom menu bar (Mid caps +==+) doubles as the shared divider; the Details box omits
    # its own top border and sits flush beneath it so the two boxes merge on one line.
    # Split the box area so the two focus boxes ALWAYS sum to exactly $areaHeight (the diff
    # buffer covers $areaHeight rows; a layout taller than that would drop the bottom rows).
    # usable = content rows for both boxes = areaHeight - (text top border + shared divider +
    # details menu) = areaHeight - 3. Prefer >= 5 text content rows, but never at the expense of
    # the details box (leave >= 1) or the row-sum invariant.
    $usable = $areaHeight - 3
    $textContent = [int][Math]::Round($usable * 0.40)
    if ($textContent -lt 5) { $textContent = 5 }
    if ($textContent -gt $usable - 1) { $textContent = $usable - 1 }
    if ($textContent -lt 1) { $textContent = 1 }
    $detailContent = $usable - $textContent
    $textFocusHeight = $textContent + 2    # top border + content + menu (divider)
    $detailsHeight   = $detailContent + 1  # content + menu (no top border)

    $textFocusBox = [BoxyBox.Box]::new($boxWidth, $textFocusHeight)
    $textFocusBox.MenuStyle = [BoxyBox.MenuBar+Cap]::Mid   # +==+ shared divider line
    $textFocusBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($focusMenuDef, $boxWidth)
    $textFocusRegion = [BoxyBox.ScreenRegion]::new($areaTop, 1, $boxWidth, $textFocusHeight)
    $detailsBox = [BoxyBox.DetailsBox]::new($boxWidth, $detailsHeight, $false)   # no top border
    $detailsBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($detailsMenuDef, $boxWidth)
    $detailsRegion = [BoxyBox.ScreenRegion]::new($areaTop + $textFocusHeight, 1, $boxWidth, $detailsHeight)

    # Row-diffing buffer for the whole box area (rows $areaTop..). Each repaint only re-emits
    # the base rows that actually changed, so static borders/menus and (in Focus) the frozen
    # text/details rows are not re-sent every frame. Overlays are drawn on top and reclaim their
    # rows via InvalidateRows; a full-screen clear / resize forces a full repaint via Invalidate.
    $frameBuffer = [BoxyBox.FrameBuffer]::new($areaTop, 1, $boxWidth, $areaHeight)

    # JIT detail store: retain the last 50,000 packets' raw bytes for on-demand parsing.
    $detailStore = [PacketDetailStore]::new(50000)

    $lineCounter  = 0
    $packetCount  = 0
    $droppedCount = 0
    $stopRequested = $false
    $stopWasTrigger = $false   # true when the stop was raised by a drop stop-trigger (not the 's' key)
    $saveResult = $null
    $dirty = $true

    $focused = $false
    $paused = $false         # Pause ('p') freezes collection: drained packets are discarded
    $activeBox = 'text'      # 'text' or 'details' (Tab switches)
    [long]$selectedSeq = 0
    [long]$topSeq = 0
    $detailsState = [pscustomobject]@{
        LoadedSeq = [long]::MinValue
    }
    # Selection highlight: a distinct background color applied over the row while preserving
    # the row's own foreground (parsing) colors. Active box uses blue; the inactive box uses
    # a dimmer gray so it's clear which box has keyboard focus.
    $hlOn  = "$ESC[44m"      # blue background (active selection)
    $hlDim = "$ESC[100m"     # gray background (selection in the inactive box)
    $hlOff = "$ESC[0m"

    # Loads the detail tree for a given absolute sequence number into the Details box,
    # reparsing the retained raw bytes just-in-time. Shows a placeholder when the packet
    # has scrolled beyond the retention window.
    $loadDetails = {
        param([long]$seq)
        if ($detailsState.LoadedSeq -eq $seq) {
            return
        }

        $roots = [System.Collections.Generic.List[BoxyBox.TreeNode]]::new()
        $null = $roots.Add(
            [BoxyBox.TreeNode]::new(
                '(detail not retained - packet scrolled past the JIT window)',
                'Info',
                $true
            )
        )
        $pktBytes = $null; $cId = 0; $eId = 0; $dir = 0
        $got = $detailStore.TryGet($seq, [ref]$pktBytes, [ref]$cId, [ref]$eId, [ref]$dir)
        if ($got -and $null -ne $pktBytes) {
            $roots = Get-PspktTuiPacketDetailTree `
                -PacketBytes $pktBytes `
                -PacketLength $pktBytes.Length `
                -ComponentId $cId `
                -EdgeId $eId `
                -Direction $dir
        }
        $detailsBox.SetTree($roots)
        $detailsState.LoadedSeq = Get-PspktTuiLoadedDetailSequence `
            -Sequence $seq `
            -LookupSucceeded ($got -and $null -ne $pktBytes) `
            -LatestStoredSequence $detailStore.LatestSequence
    }

    $applyTextBoundary = {
        param([ConsoleKey]$boundaryKey)

        $action = Get-PspktTuiTextBoundaryAction `
            -Key $boundaryKey `
            -BaseSeq $textBox.BaseSeq `
            -TotalSeq $textBox.TotalSeq
        if ($null -eq $action -or -not $action.HasSelection) {
            return $false
        }

        $viewport = Get-PspktTuiTextViewport `
            -SelectedSeq $action.SelectedSeq `
            -TopSeq $topSeq `
            -BaseSeq $textBox.BaseSeq `
            -TotalSeq $textBox.TotalSeq `
            -VisibleRows $textContentRows
        $selectedSeq = $viewport.SelectedSeq
        $topSeq = $viewport.TopSeq
        & $loadDetails $selectedSeq
        return $true
    }

    # Enters Focus mode: freezes scrolling, splits the screen, selects a line near the tail,
    # gives the Details box keyboard focus, and plays a short expand-up animation. Dot-source
    # (". $enterFocus") so its assignments mutate the loop-scope state ($focused, $activeBox,
    # $topSeq, $selectedSeq) rather than a child scope. Shared by the 'f' and 'p' hotkeys.
    $enterFocus = {
        $focused = $true
        $activeBox = 'details'
        $topSeq = $textBox.TotalSeq - $textFocusBox.ContentRows
        if ($topSeq -lt $textBox.BaseSeq) { $topSeq = $textBox.BaseSeq }
        $selectedSeq = $textBox.ClampSeq($topSeq + [int]($textFocusBox.ContentRows / 2))
        & $loadDetails $selectedSeq
        $steps = 4
        for ($s = 1; $s -le $steps; $s++) {
            $h = [int]($detailsHeight * $s / $steps)
            if ($h -lt 2) { $h = 2 }
            $animBox = [BoxyBox.Box]::new($boxWidth, $h)
            $animBox.MenuStyle = [BoxyBox.MenuBar+Cap]::TerminalSingle   # single-line bottom (matches the Details box)
            $animRegion = [BoxyBox.ScreenRegion]::new($areaTop + $areaHeight - $h, 1, $boxWidth, $h)
            [Console]::Write([BoxyBox.ScreenRegion]::BeginSyncOutput() + $animRegion.BuildFrame($animBox.Render($null)) + [BoxyBox.ScreenRegion]::EndSyncOutput())
            Start-Sleep -Milliseconds 12
        }
        # The animation drew directly over the box area (bypassing the diff buffer) and the
        # layout is now the focus split, so force a full base repaint on the next frame.
        $frameBuffer.Invalidate()
        $dirty = $true
    }

    # --- Runtime warning panel state ---
    # A warning emitted while the TUI owns the screen can't go to the console without
    # corrupting the frame. Install a nested Write-Warning proxy: PowerShell's dynamic
    # command scoping routes any Write-Warning from code this loop calls to this proxy
    # (this function is always on the call stack while the loop runs), which records the
    # message. The render then shows it in a bottom panel sized just tall enough to fit
    # the text, in yellow, held for 3 seconds, then collapsed on the next repaint.
    # Defined via ${function:...} rather than 'function Write-Warning {' so it does not
    # shadow the module's real warnings outside this call and does not trip the Precheck
    # comment-based-help scan.
    ${function:Write-Warning} = {
        param([Parameter(Position = 0, ValueFromPipeline = $true)][string] $Message)
        process {
            if (-not [string]::IsNullOrWhiteSpace($Message)) {
                $warnState.Text = $Message.Trim()
                if ($helpState.Visible) {
                    $updatedDeadline = Update-PspktTuiDeferredDeadline `
                        -Action RefreshSuspended `
                        -Now ([DateTime]::UtcNow) `
                        -Until $warnState.Until `
                        -Remaining $warnState.Remaining `
                        -Duration ([timespan]::FromSeconds(3))
                    $warnState.Until = $updatedDeadline.Until
                    $warnState.Remaining = $updatedDeadline.Remaining
                    $warnState.Suspended = $true
                } else {
                    $warnState.Until = [DateTime]::UtcNow.AddSeconds(3)
                    $warnState.Remaining = [timespan]::Zero
                    $warnState.Suspended = $false
                }
            }
        }
    }
    # Seed the panel with any setup warnings collected by Start-Pspkt before the TUI took
    # over the screen (e.g. the Analysis PacketSize auto-bump), so they surface inside the
    # TUI instead of scrolling above it. The 3-second timer starts now, at first paint.
    if ($null -ne $InitialWarnings) {
        $seedWarnings = @($InitialWarnings | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($seedWarnings.Count -gt 0) {
            $warnState.Text  = ($seedWarnings -join '   |   ')
            $warnState.Until = [DateTime]::UtcNow.AddSeconds(3)
            $warnState.Remaining = [timespan]::Zero
            $warnState.Suspended = $false
        }
    }

    $suspendTransientState = {
        param([pscustomobject]$State)
        $State.Drawn = $false
        if (
            -not $State.Suspended -and
            $null -ne $State.Text -and
            [DateTime]::UtcNow -lt $State.Until
        ) {
            $updatedDeadline = Update-PspktTuiDeferredDeadline `
                -Action Suspend `
                -Now ([DateTime]::UtcNow) `
                -Until $State.Until `
                -Remaining $State.Remaining `
                -Duration ([timespan]::Zero)
            $State.Until = $updatedDeadline.Until
            $State.Remaining = $updatedDeadline.Remaining
            $State.Suspended = $true
        }
    }

    $resumeTransientState = {
        param([pscustomobject]$State)
        if ($State.Suspended) {
            $updatedDeadline = Update-PspktTuiDeferredDeadline `
                -Action Resume `
                -Now ([DateTime]::UtcNow) `
                -Until $State.Until `
                -Remaining $State.Remaining `
                -Duration ([timespan]::Zero)
            $State.Until = $updatedDeadline.Until
            $State.Remaining = $updatedDeadline.Remaining
            $State.Suspended = $false
        }
    }

    $dismissHelp = {
        param(
            [switch]
            $ForVisibleClose,

            [switch]
            $DeferResume
        )

        if ($DeferResume) {
            $helpState.ResumeTransientsPending = $true
        } else {
            & $resumeTransientState $warnState
            & $resumeTransientState $notifyState
            $helpState.ResumeTransientsPending = $false
        }
        if ($helpState.LastCount -gt 0) {
            $helpState.ResidueTop = $helpState.LastTop
            $helpState.ResidueLeft = $helpState.LastLeft
            $helpState.ResidueWidth = $helpState.LastWidth
            $helpState.ResidueCount = $helpState.LastCount
        }
        $helpState.Visible = $false
        $helpState.Drawn = $false
        $helpState.LastTop = 0
        $helpState.LastLeft = 0
        $helpState.LastWidth = 0
        $helpState.LastCount = 0
        $helpState.TransitionPending = $ForVisibleClose.IsPresent
    }

    # Writes the retained capture to a pcapng file via a blocking overlay prompt. Returns a
    # status string for the notification. Restores the cursor/console state around the ReadLine.
    $saveToFile = {
        $body = [System.Collections.Generic.List[string]]::new()
        $null = $body.Add('')
        $null = $body.Add(' Enter file path to save the capture as pcapng (blank = cancel):')
        $null = $body.Add('')
        $null = $body.Add('')
        $ovW = [Math]::Min(70, $consoleWidth - 4)
        $ovTop = 0; $ovLeft = 0
        $ovLines = [BoxyBox.OverlayBox]::Build($consoleWidth, $consoleHeight, $ovW, ' Save Capture ', $body, [ref]$ovTop, [ref]$ovLeft)
        # Region width = the overlay's actual line width (Build may clamp $ovW) so the prompt
        # overwrites only its own columns and doesn't erase whatever is beside it.
        $ovActualW = [BoxyBox.AnsiText]::VisibleLength($ovLines[0])
        $ovRegion = [BoxyBox.ScreenRegion]::new($ovTop, $ovLeft, $ovActualW, $ovLines.Count)
        # Draw the prompt in its own synchronized transaction; it ends BEFORE the cursor
        # positioning + ReadLine below (a sync block must never straddle a blocking read).
        [Console]::Write([BoxyBox.ScreenRegion]::BeginSyncOutput() + $ovRegion.BuildFrame($ovLines) + [BoxyBox.ScreenRegion]::EndSyncOutput())
        $inputRow = $ovTop + 3
        [Console]::Write("$ESC[$inputRow;$($ovLeft + 2)H" + [BoxyBox.ScreenRegion]::ShowCursor())
        # Temporarily restore processed-input mode so the OS console handles line editing
        # (Backspace, etc.) during ReadLine. The loop runs with TreatControlCAsInput = true
        # (for the Shift+Ctrl+C copy hotkey), which clears ENABLE_PROCESSED_INPUT and would
        # otherwise make Backspace insert a literal 0x08 instead of erasing.
        $savedCtrlC = $true
        try { $savedCtrlC = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $false } catch { }
        $fname = $null
        try { $fname = [Console]::ReadLine() } catch { $fname = $null }
        try { [Console]::TreatControlCAsInput = $savedCtrlC } catch { }
        [Console]::Write([BoxyBox.ScreenRegion]::HideCursor())
        if ([string]::IsNullOrWhiteSpace($fname)) { return 'Save cancelled' }
        try {
            $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($fname.Trim())
            if (-not $resolved.EndsWith('.pcapng', [StringComparison]::OrdinalIgnoreCase)) {
                $resolved = $resolved + '.pcapng'
            }
            # Write a pcapng of the retained packets (up to the JIT store capacity), reusing the
            # same serialization as a live -WriteFile capture (real timestamps + comments).
            $written = $detailStore.WritePcapng($resolved)
            if ($written -le 0) { return 'No retained packets to save' }
            return "Saved $written packets to $resolved"
        } catch {
            return "Save failed: $($_.Exception.Message)"
        }
    }

    # Exit-prompt overlay (the "Save packets to file?" question). Draws the same centered overlay
    # style as $saveToFile and reads a single key: Y = 'yes' (save), N/Enter = 'no' (don't save),
    # Esc = 'cancel' (abort the exit and keep capturing).
    $promptYesNo = {
        param([string]$question)
        $body = [System.Collections.Generic.List[string]]::new()
        $null = $body.Add('')
        $null = $body.Add(' ' + $question)
        $null = $body.Add('')
        $null = $body.Add('   (Y)es      (N)o      (Esc) Cancel')
        $null = $body.Add('')
        $pW = [Math]::Min([Math]::Max(44, $question.Length + 8), $consoleWidth - 4)
        $pTop = 0; $pLeft = 0
        $pLines = [BoxyBox.OverlayBox]::Build($consoleWidth, $consoleHeight, $pW, ' Exit ', $body, [ref]$pTop, [ref]$pLeft)
        $pActualW = [BoxyBox.AnsiText]::VisibleLength($pLines[0])
        $pRegion = [BoxyBox.ScreenRegion]::new($pTop, $pLeft, $pActualW, $pLines.Count)
        [Console]::Write([BoxyBox.ScreenRegion]::BeginSyncOutput() + $pRegion.BuildFrame($pLines) + [BoxyBox.ScreenRegion]::EndSyncOutput())
        while ($true) {
            $k = [Console]::ReadKey($true)
            $promptCtrl = ($k.Modifiers -band [ConsoleModifiers]::Control) -ne 0
            $promptShift = ($k.Modifiers -band [ConsoleModifiers]::Shift) -ne 0
            $promptAction = Get-PspktTuiControlCAction `
                -Key $k.Key `
                -Control $promptCtrl `
                -Shift $promptShift
            if ($promptAction -eq 'Stop') { return 'no' }
            if ($k.Key -eq [ConsoleKey]::Y) { return 'yes' }
            if ($k.Key -eq [ConsoleKey]::N -or $k.Key -eq [ConsoleKey]::Enter) { return 'no' }
            if ($k.Key -eq [ConsoleKey]::Escape) { return 'cancel' }
        }
    }

    # Auto-save the retained buffer to a uniquely-named pcapng in the current directory (no
    # prompt). The name is built from the active quick filters + a timestamp.
    $autoSaveToFile = {
        $name = New-PspktCaptureFileName -FilterTag $AutoSaveTag
        try {
            # Resolve against the current FileSystem location so it works even if the user has
            # cd'd into a non-FileSystem provider (e.g. HKLM:).
            $dir = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
            $path = [System.IO.Path]::Combine($dir, $name)
            # Guarantee uniqueness: on a same-second, same-filter collision add a -N suffix so an
            # existing capture is never overwritten.
            if (Test-Path -LiteralPath $path) {
                $stem = [System.IO.Path]::GetFileNameWithoutExtension($name)
                $ext  = [System.IO.Path]::GetExtension($name)
                $n = 1
                do {
                    $path = [System.IO.Path]::Combine($dir, "$stem-$n$ext")
                    $n++
                } while (Test-Path -LiteralPath $path)
            }
            $written = $detailStore.WritePcapng($path)
            if ($written -le 0) { return 'No retained packets to auto-save' }
            return "Auto-saved $written packets to $path"
        } catch {
            return "Auto-save failed: $($_.Exception.Message)"
        }
    }

    # Cap render rate (~30 fps).
    $frameWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $frameIntervalMs = 33

    try {
        $prevTreatCtrlC = [Console]::TreatControlCAsInput
        [Console]::TreatControlCAsInput = $true
        $controlCModeChanged = $true
    } catch { }

    [PktMonApi]::SetCaptureActive($true)
    [PktMonApi]::SetConsumerActive($true)
    [Console]::Write([BoxyBox.ScreenRegion]::ClearScreen() + [BoxyBox.ScreenRegion]::HideCursor())
    $consoleOwned = $true

        # Outer loop lets the "Save packets to file?" prompt CANCEL the exit (Esc) and resume
        # capturing, rather than always stopping.
        while ($true) {
        while ($Session.Active -and -not $stopRequested) {
            # Boxes and regions are sized from the console dimensions read once at startup; when
            # the window is resized we recompute the layout so borders span the new width/height.
            $curW = $consoleWidth; $curH = $consoleHeight
            try { if ([Console]::WindowWidth  -gt 0) { $curW = [Console]::WindowWidth } }  catch { }
            try { if ([Console]::WindowHeight -gt 0) { $curH = [Console]::WindowHeight } } catch { }
            if ($curW -ne $consoleWidth -or $curH -ne $consoleHeight) {
                $consoleWidth  = $curW
                $consoleHeight = $curH
                $boxWidth   = $consoleWidth
                $areaHeight = [Math]::Max(6, $consoleHeight - 1)

                $liveBox.Resize($boxWidth, $areaHeight)
                $liveBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($liveMenuDef, $boxWidth)
                $liveRegion = [BoxyBox.ScreenRegion]::new($areaTop, 1, $boxWidth, $areaHeight)

                # Keep textFocusHeight + detailsHeight == areaHeight so the diff buffer covers all rows.
                $usable = $areaHeight - 3
                $textContent = [int][Math]::Round($usable * 0.40)
                if ($textContent -lt 5) { $textContent = 5 }
                if ($textContent -gt $usable - 1) { $textContent = $usable - 1 }
                if ($textContent -lt 1) { $textContent = 1 }
                $detailContent = $usable - $textContent
                $textFocusHeight = $textContent + 2
                $detailsHeight   = $detailContent + 1
                $textFocusBox.Resize($boxWidth, $textFocusHeight)
                $textFocusBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($focusMenuDef, $boxWidth)
                $textFocusRegion = [BoxyBox.ScreenRegion]::new($areaTop, 1, $boxWidth, $textFocusHeight)
                $detailsBox.Resize($boxWidth, $detailsHeight)
                $detailsBox.MenuOptions = [BoxyBox.MenuRenderer]::BuildAuto($detailsMenuDef, $boxWidth)
                $detailsRegion = [BoxyBox.ScreenRegion]::new($areaTop + $textFocusHeight, 1, $boxWidth, $detailsHeight)

                # Clear stale content so shrinking the window leaves no residue, then repaint.
                # A fresh FrameBuffer at the new size forces a full repaint on the next frame.
                [Console]::Write([BoxyBox.ScreenRegion]::ClearScreen())
                $frameBuffer = [BoxyBox.FrameBuffer]::new($areaTop, 1, $boxWidth, $areaHeight)
                $helpState.Drawn = $false
                $helpState.LastTop = 0
                $helpState.LastLeft = 0
                $helpState.LastWidth = 0
                $helpState.LastCount = 0
                $helpState.ResidueTop = 0
                $helpState.ResidueLeft = 0
                $helpState.ResidueWidth = 0
                $helpState.ResidueCount = 0
                $helpState.TransitionPending = $helpState.Visible
                $dirty = $true
            }

            $textContentRows = if ($focused) { $textFocusBox.ContentRows } else { $liveBox.ContentRows }

            $keyReady = $false
            try { $keyReady = [Console]::KeyAvailable } catch { $keyReady = $false }
            if ($keyReady) {
                $key = [Console]::ReadKey($true)
                $ch = [char]::ToLower($key.KeyChar)
                $ctrl  = ($key.Modifiers -band [ConsoleModifiers]::Control) -ne 0
                $shift = ($key.Modifiers -band [ConsoleModifiers]::Shift) -ne 0
                $alt = ($key.Modifiers -band [ConsoleModifiers]::Alt) -ne 0
                $controlCAction = Get-PspktTuiControlCAction `
                    -Key $key.Key `
                    -Control $ctrl `
                    -Shift $shift

                if ($controlCAction -eq 'Stop') {
                    if ($helpState.Visible) { & $dismissHelp }
                    $stopRequested = $true
                    $stopWasTrigger = $false
                    continue
                }

                $helpAction = Get-PspktTuiHelpInputAction `
                    -HelpVisible $helpState.Visible `
                    -Key $key.Key `
                    -KeyChar $key.KeyChar `
                    -Control $ctrl `
                    -Shift $shift `
                    -Alt $alt

                if ($helpAction -eq 'Stop') {
                    & $dismissHelp
                    $stopRequested = $true
                    $stopWasTrigger = $false
                    continue
                }

                if ($helpAction -ne 'None') {
                    switch ($helpAction) {
                        'Open' {
                            & $suspendTransientState $warnState
                            & $suspendTransientState $notifyState
                            $helpOverlay.MoveHome()
                            $helpState.Visible = $true
                            $helpState.TransitionPending = $true
                            $helpState.ResumeTransientsPending = $false
                            $dirty = $true
                        }
                        'Close' {
                            & $dismissHelp -ForVisibleClose -DeferResume
                            $dirty = $true
                        }
                        'MoveUp' {
                            $helpOverlay.MoveUp()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                        'MoveDown' {
                            $helpOverlay.MoveDown()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                        'PageUp' {
                            $helpOverlay.PageUp()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                        'PageDown' {
                            $helpOverlay.PageDown()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                        'MoveHome' {
                            $helpOverlay.MoveHome()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                        'MoveEnd' {
                            $helpOverlay.MoveEnd()
                            $helpState.TransitionPending = $true
                            $dirty = $true
                        }
                    }
                }

                if ($helpAction -eq 'None') {
                if ($controlCAction -eq 'Copy') {
                    if ($focused) {
                        $copyLines = [System.Collections.Generic.List[string]]::new()
                        $selLine = $textBox.GetLineBySeq($selectedSeq)
                        if ($null -ne $selLine) { $null = $copyLines.Add([BoxyBox.AnsiText]::StripAnsi($selLine)) }
                        foreach ($d in $detailsBox.GetAllText()) { $null = $copyLines.Add($d) }
                        try {
                            ($copyLines -join "`r`n") | Set-Clipboard -ErrorAction Stop
                            $notifyState.Text = "Copied packet ($($copyLines.Count) lines) to clipboard"
                        } catch {
                            $notifyState.Text = "Clipboard copy failed"
                        }
                        $notifyState.Until = [DateTime]::UtcNow.AddSeconds(2)
                        $notifyState.Remaining = [timespan]::Zero
                        $notifyState.Suspended = $false
                        $dirty = $true
                    }
                    continue
                }

                if ($ch -eq 'w') {
                    $notifyState.Text = & $saveToFile
                    $notifyState.Until = [DateTime]::UtcNow.AddSeconds(3)
                    $notifyState.Remaining = [timespan]::Zero
                    $notifyState.Suspended = $false
                    # The prompt overlay covered part of the box area; force a full base repaint
                    # to reclaim it (no full-screen clear flash).
                    $frameBuffer.Invalidate()
                    $dirty = $true
                    continue
                }

                if ($ch -eq 's') { $stopRequested = $true; $stopWasTrigger = $false; continue }

                # Pause ('p'): stop collecting new packets (drained packets are discarded, so
                # nothing more is added to the Text box or JIT store) and enter Focus so the
                # frozen buffer can be inspected. Works from live or existing focus.
                if ($ch -eq 'p') {
                    $paused = $true
                    if (-not $focused) { . $enterFocus }
                    $dirty = $true
                    continue
                }

                if (-not $focused) {
                    if ($ch -eq 'f') {
                        . $enterFocus
                    }
                } else {
                    if ($ch -eq 'r') {
                        $focused = $false
                        $paused = $false
                        # Force a full base repaint so the single live box cleanly replaces the
                        # focus text+details layout (no full-screen clear flash / residue).
                        $frameBuffer.Invalidate()
                        $dirty = $true
                    }
                    elseif ($key.Key -eq [ConsoleKey]::Tab) {
                        $activeBox = if ($activeBox -eq 'text') { 'details' } else { 'text' }
                        $dirty = $true
                    }
                    elseif ($activeBox -eq 'details') {
                        if ($ctrl -and (
                            $key.Key -eq [ConsoleKey]::Home -or
                            $key.Key -eq [ConsoleKey]::End
                        )) {
                            if (. $applyTextBoundary $key.Key) {
                                $dirty = $true
                            }
                        }

                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::UpArrow) {
                            $selectedSeq = $textBox.ClampSeq($selectedSeq - 1); & $loadDetails $selectedSeq; $dirty = $true
                        }
                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::DownArrow) {
                            $selectedSeq = $textBox.ClampSeq($selectedSeq + 1); & $loadDetails $selectedSeq; $dirty = $true
                        }
                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::PageUp) {
                            $selectedSeq = $textBox.ClampSeq($selectedSeq - $textContentRows); $topSeq -= $textContentRows; & $loadDetails $selectedSeq; $dirty = $true
                        }
                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::PageDown) {
                            $selectedSeq = $textBox.ClampSeq($selectedSeq + $textContentRows); $topSeq += $textContentRows; & $loadDetails $selectedSeq; $dirty = $true
                        }
                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::LeftArrow) {
                            $detailsBox.CollapseAll(); $dirty = $true
                        }
                        elseif ($ctrl -and $key.Key -eq [ConsoleKey]::RightArrow) {
                            $detailsBox.ExpandAll(); $dirty = $true
                        }
                        else {
                            switch ($key.Key) {
                                'UpArrow'    { $detailsBox.MoveUp();   $dirty = $true }
                                'DownArrow'  { $detailsBox.MoveDown(); $dirty = $true }
                                'PageUp'     { $detailsBox.PageUp();   $dirty = $true }
                                'PageDown'   { $detailsBox.PageDown(); $dirty = $true }
                                'Home'       { $detailsBox.MoveToFirstRow(); $dirty = $true }
                                'End'        { $detailsBox.MoveToLastRow(); $dirty = $true }
                                'LeftArrow'  { $detailsBox.CollapseSelected(); $dirty = $true }
                                'RightArrow' { $detailsBox.ExpandSelected();   $dirty = $true }
                            }
                        }
                    }
                    else {
                        # activeBox = 'text'
                        switch ($key.Key) {
                            'UpArrow'    { $selectedSeq = $textBox.ClampSeq($selectedSeq - 1); & $loadDetails $selectedSeq; $dirty = $true }
                            'DownArrow'  { $selectedSeq = $textBox.ClampSeq($selectedSeq + 1); & $loadDetails $selectedSeq; $dirty = $true }
                            'PageUp'     { $selectedSeq = $textBox.ClampSeq($selectedSeq - $textContentRows); $topSeq -= $textContentRows; & $loadDetails $selectedSeq; $dirty = $true }
                            'PageDown'   { $selectedSeq = $textBox.ClampSeq($selectedSeq + $textContentRows); $topSeq += $textContentRows; & $loadDetails $selectedSeq; $dirty = $true }
                            'Home'       { if (. $applyTextBoundary $key.Key) { $dirty = $true } }
                            'End'        { if (. $applyTextBoundary $key.Key) { $dirty = $true } }
                            'LeftArrow'  { $textFocusBox.Justification = [BoxyBox.Justify]::Left;  $dirty = $true }
                            'RightArrow' { $textFocusBox.Justification = [BoxyBox.Justify]::Right; $dirty = $true }
                        }
                    }

                    if ($focused) {
                        $viewport = Get-PspktTuiTextViewport `
                            -SelectedSeq $selectedSeq `
                            -TopSeq $topSeq `
                            -BaseSeq $textBox.BaseSeq `
                            -TotalSeq $textBox.TotalSeq `
                            -VisibleRows $textContentRows
                        $selectedSeq = $viewport.SelectedSeq
                        $topSeq = $viewport.TopSeq
                    }
                }
            }
            }

            $pktCount = $Session.DrainAllRawPackets()
            if ($pktCount -gt 0) {
                if ($paused) {
                    # Paused: discard the drained batch (return pooled buffers) so no new packets
                    # are added to the Text box or JIT store, while still draining the ring so the
                    # producer never overflows on a long pause.
                    [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $pktCount)
                } else {
                    try {
                        $startSeq = $textBox.TotalSeq
                        $res = [PacketLineFormatter]::FormatBatchToLines($stream.PacketBuffer, $pktCount, $lineCounter, $startSeq, $detailStore)
                        if ($null -ne $res) {
                            $lineCounter  = $res.LineCounter
                            $packetCount += $res.PacketCount
                            $droppedCount += $res.DroppedCount
                            if ($null -ne $res.Lines -and $res.Lines.Count -gt 0) {
                                $textBox.AppendRange($res.Lines)
                                $dirty = $true
                            }
                            if ($res.TriggerAction -eq 2) { $stopRequested = $true; $stopWasTrigger = $true }
                        }
                    } finally {
                        [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $pktCount)
                    }
                }
            } else {
                $queuedInput = $false
                try { $queuedInput = [Console]::KeyAvailable } catch { $queuedInput = $false }
                if (-not $helpState.TransitionPending -and -not $queuedInput) {
                    $null = [PktMonApi]::WaitForPackets($PollingIntervalMs)
                }
            }

            if ($helpState.ResumeTransientsPending) {
                & $resumeTransientState $warnState
                & $resumeTransientState $notifyState
                $helpState.ResumeTransientsPending = $false
            }

            # A runtime warning that just arrived (or just expired) needs a repaint even when
            # the stream is idle: force a frame when the panel's should-be-visible state differs
            # from what is currently drawn.
            $warnShouldShow = (
                -not $helpState.Visible -and
                -not $warnState.Suspended -and
                $null -ne $warnState.Text -and
                [DateTime]::UtcNow -lt $warnState.Until
            )
            if ($warnShouldShow -ne $warnState.Drawn) { $dirty = $true }

            # Same for the transient notification overlay: force one repaint when it should appear
            # or disappear, so an expired notification is reclaimed even during idle/paused capture.
            $notifyShouldShow = (
                -not $helpState.Visible -and
                -not $notifyState.Suspended -and
                $null -ne $notifyState.Text -and
                [DateTime]::UtcNow -lt $notifyState.Until
            )
            if ($notifyShouldShow -ne $notifyState.Drawn) { $dirty = $true }

            if (
                $dirty -and (
                    $helpState.TransitionPending -or
                    $frameWatch.ElapsedMilliseconds -ge $frameIntervalMs
                )
            ) {
                if ($focused) {
                    $viewport = Get-PspktTuiTextViewport `
                        -SelectedSeq $selectedSeq `
                        -TopSeq $topSeq `
                        -BaseSeq $textBox.BaseSeq `
                        -TotalSeq $textBox.TotalSeq `
                        -VisibleRows $textFocusBox.ContentRows
                    if ($selectedSeq -ne $viewport.SelectedSeq) {
                        $selectedSeq = $viewport.SelectedSeq
                    }
                    if ($detailsState.LoadedSeq -ne $selectedSeq) {
                        & $loadDetails $selectedSeq
                    }
                    $topSeq = $viewport.TopSeq

                    $activeLabel = if ($activeBox -eq 'text') { 'TEXT' } else { 'DETAILS' }
                    $modeLabel = if ($paused) { "PAUSED/$activeLabel" } else { "FOCUS/$activeLabel" }
                    $status = "  Analysis [$modeLabel]  pkt $($selectedSeq + 1)/$($textBox.TotalSeq)  |  (H)elp (R)esume (S)top [Tab]"
                    # Text box (top): highlight the selected line; dim it when the text box is
                    # not the active box. Compute the highlight sequence first so the single
                    # .Render() call returns string[] directly (a PS if-expression would box
                    # the result into Object[], which BuildFrame's IList<string> rejects).
                    $textWindow = $textBox.GetWindow($topSeq, $textFocusBox.ContentRows)
                    $selRow = [int]($selectedSeq - $topSeq)
                    if ($selRow -lt 0 -or $selRow -ge $textFocusBox.ContentRows) { $selRow = -1 }
                    $textHlOn    = if ($activeBox -eq 'text')    { $hlOn } else { $hlDim }
                    $detailsHlOn = if ($activeBox -eq 'details') { $hlOn } else { $hlDim }
                    $textFrameLines = $textFocusBox.Render($textWindow, $selRow, $textHlOn, $hlOff)
                    $detailsFrameLines = $detailsBox.Render($detailsHlOn, $hlOff)

                    # Combine the two focus regions into one contiguous base-row list for the diff
                    # buffer (textFocusHeight + detailsHeight == areaHeight).
                    $baseLines = [string[]]($textFrameLines + $detailsFrameLines)
                } else {
                    $status = "  pspkt Analysis  |  packets: $packetCount  drops: $droppedCount  |  (H)elp (F)ocus (S)top"
                    $liveWindow = $textBox.GetTailWindow($liveBox.ContentRows)
                    $baseLines = $liveBox.Render($liveWindow)
                }
                $reclaimHelpResidue = (
                    -not $helpState.Visible -and
                    $helpState.ResidueCount -gt 0
                )
                if ($reclaimHelpResidue) {
                    $frameBuffer.InvalidateRows(
                        $helpState.ResidueTop,
                        $helpState.ResidueCount
                    )
                }
                $frame = $frameBuffer.Diff($baseLines)
                if ($status.Length -gt $boxWidth) { $status = $status.Substring(0, $boxWidth) }
                # Pad the status row to the box width and overwrite it in place (no CSI 2K erase),
                # matching BuildFrame's flicker-free overwrite strategy.
                $statusLine = "$ESC[1;1H" + $status.PadRight($boxWidth)

                # Compose the entire repaint - status row, box frame, and any overlays - into a
                # single string, then present it inside one DEC 2026 synchronized-output
                # transaction so a supporting terminal shows the whole frame atomically (no
                # tearing / border flicker). Overlays are appended on top of the base frame.
                $composed = $statusLine + $frame

                if ($notifyShouldShow) {
                    $nbody = [System.Collections.Generic.List[string]]::new()
                    $null = $nbody.Add('')
                    $null = $nbody.Add(' ' + $notifyState.Text)
                    $null = $nbody.Add('')
                    $nW = [Math]::Min([Math]::Max(24, $notifyState.Text.Length + 6), $consoleWidth - 4)
                    $nTop = 0; $nLeft = 0
                    $nLines = [BoxyBox.OverlayBox]::Build($consoleWidth, $consoleHeight, $nW, ' pspkt ', $nbody, [ref]$nTop, [ref]$nLeft)
                    # Use the overlay's ACTUAL line width (Build may clamp $nW) so BuildFrame pads
                    # only the overlay's own columns and never erases the base frame's borders to
                    # either side of the centered box.
                    $nActualW = [BoxyBox.AnsiText]::VisibleLength($nLines[0])
                    $nRegion = [BoxyBox.ScreenRegion]::new($nTop, $nLeft, $nActualW, $nLines.Count)
                    $composed += $nRegion.BuildFrame($nLines)
                    # The overlay overdrew these base rows; mark them so the next base Diff
                    # re-emits (reclaims) them when the notification moves or expires.
                    $frameBuffer.InvalidateRows($nTop, $nLines.Count)
                    $notifyState.Drawn = $true
                } elseif (-not $helpState.Visible -and $notifyState.Drawn) {
                    # Expired: the base Diff above reclaimed the rows invalidated last frame.
                    $notifyState.Drawn = $false
                    $notifyState.Text = $null
                }

                # Runtime warning panel: a bottom box expanded just enough to fit the (yellow)
                # warning text. Its top is a +==+ divider (Mid caps) instead of a standalone
                # +--+ top border, so it merges seamlessly into the Text Box walls above (same
                # seam the focus Details box uses); the box below the divider has no top border
                # and a +==+ terminal cap as its bottom. Drawn on top of the base frame; when it
                # expires the next normal frame repaints over the region (collapse).
                $warnActive = $warnShouldShow
                if ($warnActive) {
                    $wrapped = Split-PspktWarningText -Text $warnState.Text -Width ($boxWidth - 4) -MaxLines ([Math]::Max(1, $areaHeight - 2))
                    $panelHeight = $wrapped.Count + 2   # divider + content rows + bottom cap
                    $panelTop = $areaTop + $areaHeight - $panelHeight
                    if ($panelTop -lt $areaTop) { $panelTop = $areaTop }
                    $emptyMenu = [System.Collections.Generic.List[string]]::new()
                    $divider = [BoxyBox.MenuBar]::Build($emptyMenu, $boxWidth, [BoxyBox.MenuBar+Cap]::Mid)   # +==+
                    $warnBox = [BoxyBox.Box]::new($boxWidth, $wrapped.Count + 1)
                    $warnBox.ShowTopBorder = $false
                    $warnBox.MenuStyle = [BoxyBox.MenuBar+Cap]::TerminalSingle   # +--+ single-line bottom
                    $warnBox.MenuOptions = $emptyMenu
                    $warnLines = [System.Collections.Generic.List[string]]::new()
                    foreach ($wl in $wrapped) { $null = $warnLines.Add(" $ESC[93m$wl$ESC[0m") }   # bright yellow
                    $panelFrame = [System.Collections.Generic.List[string]]::new()
                    $null = $panelFrame.Add($divider)
                    foreach ($bl in $warnBox.Render($warnLines)) { $null = $panelFrame.Add($bl) }
                    $warnRegion = [BoxyBox.ScreenRegion]::new($panelTop, 1, $boxWidth, $panelHeight)
                    $composed += $warnRegion.BuildFrame($panelFrame)
                    # Mark the panel's rows so the next base Diff reclaims them on collapse.
                    $frameBuffer.InvalidateRows($panelTop, $panelHeight)
                    $warnState.Drawn = $true
                } elseif (-not $helpState.Visible -and $warnState.Drawn) {
                    # Expired: the base frame above already repainted over the panel region.
                    $warnState.Drawn = $false
                    $warnState.Text = $null
                }

                if ($helpState.Visible) {
                    $helpFrame = Get-PspktTuiHelpOverlayFrame `
                        -Overlay $helpOverlay `
                        -ConsoleWidth $consoleWidth `
                        -ConsoleHeight $consoleHeight `
                        -AreaTop $areaTop
                    if ($helpFrame.Count -gt 0) {
                        $helpRegion = [BoxyBox.ScreenRegion]::new(
                            $helpFrame.Top,
                            $helpFrame.Left,
                            $helpFrame.Width,
                            $helpFrame.Count
                        )
                        $composed += $helpRegion.BuildFrame($helpFrame.Lines)
                        $helpState.Drawn = $true
                        $helpState.LastTop = $helpFrame.Top
                        $helpState.LastLeft = $helpFrame.Left
                        $helpState.LastWidth = $helpFrame.Width
                        $helpState.LastCount = $helpFrame.Count
                        $helpState.ResidueTop = 0
                        $helpState.ResidueLeft = 0
                        $helpState.ResidueWidth = 0
                        $helpState.ResidueCount = 0
                    } elseif ($helpState.LastCount -gt 0) {
                        $helpState.ResidueTop = $helpState.LastTop
                        $helpState.ResidueLeft = $helpState.LastLeft
                        $helpState.ResidueWidth = $helpState.LastWidth
                        $helpState.ResidueCount = $helpState.LastCount
                        $helpState.LastTop = 0
                        $helpState.LastLeft = 0
                        $helpState.LastWidth = 0
                        $helpState.LastCount = 0
                    }
                }

                [Console]::Write([BoxyBox.ScreenRegion]::BeginSyncOutput() + $composed + [BoxyBox.ScreenRegion]::EndSyncOutput())

                if ($reclaimHelpResidue) {
                    $helpState.ResidueTop = 0
                    $helpState.ResidueLeft = 0
                    $helpState.ResidueWidth = 0
                    $helpState.ResidueCount = 0
                }
                if ($helpState.TransitionPending) {
                    $helpState.TransitionPending = $false
                }
                $frameWatch.Restart()
                $dirty = $false
                # The notification/warning appear+disappear is handled by the $notifyShouldShow /
                # $warnShouldShow transition checks above (which force a reclaim frame on collapse),
                # so no idle re-arm is needed for the notification. The warning panel keeps its
                # existing re-arm.
                if ($warnActive) { $dirty = $true }
            }
        }

        # --- Save-on-exit (Analysis retention buffer) ---
        & $dismissHelp
        if ($helpState.ResidueCount -gt 0) {
            $frameBuffer.InvalidateRows(
                $helpState.ResidueTop,
                $helpState.ResidueCount
            )
            if ($focused) {
                $viewport = Get-PspktTuiTextViewport `
                    -SelectedSeq $selectedSeq `
                    -TopSeq $topSeq `
                    -BaseSeq $textBox.BaseSeq `
                    -TotalSeq $textBox.TotalSeq `
                    -VisibleRows $textFocusBox.ContentRows
                $selectedSeq = $viewport.SelectedSeq
                $topSeq = $viewport.TopSeq
                if ($detailsState.LoadedSeq -ne $selectedSeq) {
                    & $loadDetails $selectedSeq
                }
                $textWindow = $textBox.GetWindow($topSeq, $textFocusBox.ContentRows)
                $selRow = [int]($selectedSeq - $topSeq)
                if ($selRow -lt 0 -or $selRow -ge $textFocusBox.ContentRows) {
                    $selRow = -1
                }
                $textHlOn = if ($activeBox -eq 'text') { $hlOn } else { $hlDim }
                $detailsHlOn = if ($activeBox -eq 'details') { $hlOn } else { $hlDim }
                $promptBase = [string[]](
                    $textFocusBox.Render($textWindow, $selRow, $textHlOn, $hlOff) +
                    $detailsBox.Render($detailsHlOn, $hlOff)
                )
                $activeLabel = if ($activeBox -eq 'text') { 'TEXT' } else { 'DETAILS' }
                $modeLabel = if ($paused) { "PAUSED/$activeLabel" } else { "FOCUS/$activeLabel" }
                $promptStatus = "  Analysis [$modeLabel]  pkt $($selectedSeq + 1)/$($textBox.TotalSeq)  |  (H)elp (R)esume (S)top [Tab]"
            } else {
                $promptBase = $liveBox.Render(
                    $textBox.GetTailWindow($liveBox.ContentRows)
                )
                $promptStatus = "  pspkt Analysis  |  packets: $packetCount  drops: $droppedCount  |  (H)elp (F)ocus (S)top"
            }
            $promptFrame = $frameBuffer.Diff($promptBase)
            if ($promptStatus.Length -gt $boxWidth) {
                $promptStatus = $promptStatus.Substring(0, $boxWidth)
            }
            $promptStatusLine = "$ESC[1;1H" + $promptStatus.PadRight($boxWidth)
            [Console]::Write(
                [BoxyBox.ScreenRegion]::BeginSyncOutput() +
                $promptStatusLine +
                $promptFrame +
                [BoxyBox.ScreenRegion]::EndSyncOutput()
            )
            $helpState.ResidueTop = 0
            $helpState.ResidueLeft = 0
            $helpState.ResidueWidth = 0
            $helpState.ResidueCount = 0
        }

        # The capture stopped (S key / stop trigger). Offer to persist the retained packets:
        # -AutoSave writes a uniquely-named file with no prompt; otherwise a Yes/No/Cancel prompt
        # is shown unless -NoSave suppressed it. Esc on the prompt CANCELS the exit and resumes
        # capturing. The 'w' hotkey stays available during capture regardless of -NoSave. Wrapped
        # so a prompt/IO failure can't escape the loop.
        $exitCancelled = $false
        try {
            if ($AutoSave) {
                $saveResult = & $autoSaveToFile
            } elseif (-not $NoSave) {
                $answer = & $promptYesNo 'Save packets to file?'
                if ($answer -eq 'yes') {
                    $saveResult = & $saveToFile
                } elseif ($answer -eq 'cancel' -and $Session.Active) {
                    # Abort the exit and keep capturing (only possible while the session is live).
                    # If the stop was raised by a drop stop-trigger, disable the drop triggers so
                    # the accumulated / next matching packet doesn't immediately reopen the prompt.
                    if ($stopWasTrigger) {
                        [PacketLineFormatter]::SetDropTriggers($false, $false, 0, 0, 0, 0)
                    }
                    $exitCancelled = $true
                    $stopRequested = $false
                    $stopWasTrigger = $false
                }
            }
        } catch {
            $saveResult = "Save on exit failed: $($_.Exception.Message)"
        }

        if ($exitCancelled) {
            $frameBuffer.Invalidate()
            $dirty = $true
            continue
        }
        break
        }

        # Final clean repaint: draw the parsed capture over any exit/save prompt overlay so it
        # stays visible on close for reference. Preserve the Focus split (Details box) if the user
        # was in Focus/Paused when they stopped; otherwise show the live text view.
        try {
            $frameBuffer.Invalidate()
            if ($focused) {
                $selectedSeq = $textBox.ClampSeq($selectedSeq)
                if ($topSeq -lt $textBox.BaseSeq) { $topSeq = $textBox.BaseSeq }
                if ($selectedSeq -lt $topSeq) { $topSeq = $selectedSeq }
                elseif ($selectedSeq -gt $topSeq + $textFocusBox.ContentRows - 1) { $topSeq = $selectedSeq - $textFocusBox.ContentRows + 1 }
                $textWindow = $textBox.GetWindow($topSeq, $textFocusBox.ContentRows)
                $selRow = [int]($selectedSeq - $topSeq)
                if ($selRow -lt 0 -or $selRow -ge $textFocusBox.ContentRows) { $selRow = -1 }
                $textHlOn    = if ($activeBox -eq 'text')    { $hlOn } else { $hlDim }
                $detailsHlOn = if ($activeBox -eq 'details') { $hlOn } else { $hlDim }
                $finalBase = [string[]]($textFocusBox.Render($textWindow, $selRow, $textHlOn, $hlOff) + $detailsBox.Render($detailsHlOn, $hlOff))
            } else {
                $finalBase = $liveBox.Render($textBox.GetTailWindow($liveBox.ContentRows))
            }
            $finalFrame = $frameBuffer.Diff($finalBase)
            $finalStatus = "  pspkt Analysis stopped  |  packets: $packetCount  drops: $droppedCount"
            if ($finalStatus.Length -gt $boxWidth) { $finalStatus = $finalStatus.Substring(0, $boxWidth) }
            $finalStatusLine = "$ESC[1;1H" + $finalStatus.PadRight($boxWidth)
            [Console]::Write([BoxyBox.ScreenRegion]::BeginSyncOutput() + $finalStatusLine + $finalFrame + [BoxyBox.ScreenRegion]::EndSyncOutput())
            $helpState.LastTop = 0
            $helpState.LastLeft = 0
            $helpState.LastWidth = 0
            $helpState.LastCount = 0
            $helpState.ResidueTop = 0
            $helpState.ResidueLeft = 0
            $helpState.ResidueWidth = 0
            $helpState.ResidueCount = 0
        } catch { }
    }
    finally {
        try {
            $cleanupTop = 0
            $cleanupLeft = 0
            $cleanupWidth = 0
            $cleanupCount = 0
            if ($helpState.LastCount -gt 0) {
                $cleanupTop = $helpState.LastTop
                $cleanupLeft = $helpState.LastLeft
                $cleanupWidth = $helpState.LastWidth
                $cleanupCount = $helpState.LastCount
            } elseif ($helpState.ResidueCount -gt 0) {
                $cleanupTop = $helpState.ResidueTop
                $cleanupLeft = $helpState.ResidueLeft
                $cleanupWidth = $helpState.ResidueWidth
                $cleanupCount = $helpState.ResidueCount
            }

            if ($cleanupCount -gt 0 -and $cleanupWidth -gt 0) {
                $cleanupConsoleWidth = $boxWidth
                $cleanupConsoleHeight = $areaTop + $areaHeight - 1
                try {
                    if ([Console]::WindowWidth -gt 0) {
                        $cleanupConsoleWidth = [Console]::WindowWidth
                    }
                } catch { }
                try {
                    if ([Console]::WindowHeight -gt 0) {
                        $cleanupConsoleHeight = [Console]::WindowHeight
                    }
                } catch { }

                $cleanupTop = [Math]::Max(1, $cleanupTop)
                $cleanupLeft = [Math]::Max(1, $cleanupLeft)
                $cleanupBottom = [Math]::Min(
                    $cleanupConsoleHeight,
                    $cleanupTop + $cleanupCount - 1
                )
                $cleanupRight = [Math]::Min(
                    $cleanupConsoleWidth,
                    $cleanupLeft + $cleanupWidth - 1
                )
                if (
                    $cleanupBottom -ge $cleanupTop -and
                    $cleanupRight -ge $cleanupLeft
                ) {
                    $cleanupRegion = [BoxyBox.ScreenRegion]::new(
                        $cleanupTop,
                        $cleanupLeft,
                        $cleanupRight - $cleanupLeft + 1,
                        $cleanupBottom - $cleanupTop + 1
                    )
                    [Console]::Write(
                        [BoxyBox.ScreenRegion]::BeginSyncOutput() +
                        $cleanupRegion.BuildFrame($null) +
                        [BoxyBox.ScreenRegion]::EndSyncOutput()
                    )
                }
            }
        } catch { }
        if ($controlCModeChanged) {
            try { [Console]::TreatControlCAsInput = $prevTreatCtrlC } catch { }
        }
        if ($consoleOwned) {
            try { [Console]::Write([BoxyBox.ScreenRegion]::ShowCursor()) } catch { }
            try {
                $belowRow = $areaTop + $areaHeight
                [Console]::Write("$ESC[$belowRow;1H`n")
            } catch { }
        }
        if ($textBoxModeChanged) {
            try { [PacketLineFormatter]::SetTextBoxMode($false) } catch { }
        }
        if ($detailLevelChanged) {
            try { Set-PspktDetailLevel -Level $prevDetail } catch { }
        }
    }

    return [pscustomobject]@{ PacketCount = $packetCount; DroppedCount = $droppedCount; SaveResult = $saveResult }
}

<#
.SYNOPSIS
Starts a real-time pktmon packet capture with parsed, color-coded console output and optional pcapng file write.

.DESCRIPTION
Start-Pspkt is the primary entry point for the pspkt module. It activates a pktmon session, starts the real-time
stream, and runs a high-throughput C# bulk-format loop that parses every packet (Ethernet, IPv4, IPv6, TCP, UDP,
ICMP, ICMPv6, NDP, ARP, DNS, DHCP, HTTP, TLS, SMB2) and writes colored output to the console.

Press Ctrl+C to stop the capture. When the -Pause switch is set, press 'p' to pause / 'r' to resume / 'q' to quit
while paused.

Recent (post-perf) behavior:
* All real-time formatting happens in C# (no per-packet PowerShell). The producer is a native pktmon callback that
  enqueues into a lock-free SPSC ring buffer; the consumer is a single PS loop that drains the ring and writes a
  batched colored string to the console.
* Packet byte[] arrays are pooled when no file writer is attached (zero-allocation receive on the callback thread).
* The pcapng writer always runs in async mode on a dedicated writer thread - file I/O never blocks the pktmon
  callback. -FlushDisk only controls whether the writer flushes after every batch (durability) or only at stop
  (throughput).
* -FileSize + -NumFiles together enable pcapng file rotation (foo.001.pcapng -> foo.002.pcapng -> ... -> wrap).
  Rotation is no longer tied to -FlushDisk.
* -BufferSizeMultiplier scales both the pktmon driver buffer AND the user-mode SPSC ring (base 1M entries x N).

Quick filters (-DNS, -SMB, -Ping, etc.) create one or more pktmon capture filters automatically. When combined
with -IPAddress, the IP is AND-merged into every quick filter (so `-DNS -i 1.1.1.1` becomes "DNS to/from 1.1.1.1"
rather than "DNS OR 1.1.1.1"). With -VM/-VMName, every quick filter and every application-layer auto-imply
filter is also AND-combined with each vmNIC MAC (one filter per quick-filter x vmNIC pair) so all capture is
constrained to the VM's network data path - for example `pspkt -VM <vm> -SmbCommand Create` only matches SMB
packets traversing the VM's vmNICs. When -VM/-VMName is used alone (no quick filter, no app-layer predicate),
a standalone MAC filter per vmNIC is added so all VM traffic is captured.

.PARAMETER Session
A pre-configured pspktSession (from New-PspktSession). Accepts pipeline input. Mutually exclusive with -Name /
-CaptureType / -PacketSize: when -Session is supplied, those properties are taken from the session.

.PARAMETER Name
Name for the auto-created session when -Session is not supplied. Default 'pspkt'.

.PARAMETER CaptureType
Capture scope: All (flow + drop), Flow (successful only), or Drop (drops only). Default All.

.PARAMETER PacketSize
Max bytes captured per packet (driver-side truncation). 0 = full packet. Default 128.
Quick filters that need more payload (e.g. -DNS bumps to 512, -DHCP bumps to 590) auto-increase this if you
haven't set it explicitly.

.PARAMETER BufferSizeMultiplier
Multiplier applied to both the pktmon driver-side buffer AND the user-mode SPSC ring buffer (base 1,048,576
entries). Higher values reduce drops during traffic bursts at the cost of memory. Range 1-65535, default 4.
Effective ring capacity is clamped to a 64M-entry maximum.

.PARAMETER BufferLevel
Relative buffer sizing that scales the effective -BufferSizeMultiplier by a friendly level instead of a raw
number: Tiny (25%), Small (50%), Default (100%, the currently defined size), Large (150%), Huge (400%),
Massive (800%). The scaled multiplier is clamped to the valid 1-65535 range. Default is Default.
The user-mode SPSC ring is allocated up front at 1,048,576 x effective-multiplier entries (rounded up to a
power of two), at 56 bytes/entry. With the default -BufferSizeMultiplier 4 that is roughly: Tiny 56 MB,
Small 112 MB, Default 224 MB, Large 448 MB, Huge 896 MB, Massive 1792 MB. The same multiplier also scales the
kernel-side pktmon buffer (additional, OS-managed). See the "Buffer sizing and memory" section of the
Start-Pspkt wiki page.

.PARAMETER AutoSave
Analysis mode only. Automatically save the retained packet buffer to a uniquely-named pcapng file on exit,
with no prompt. The file name is built from the active quick filters and a timestamp
(e.g. pspkt-DNS-Ping-20260101-120000.pcapng) in the current directory. Takes precedence over the exit save
prompt. Ignored (with a warning) outside Analysis mode.

.PARAMETER NoSave
Analysis mode only. Suppress the "Save packets to file?" prompt shown when exiting Analysis mode. Does NOT
disable the in-capture 'w' save hotkey. Ignored (with a warning) outside Analysis mode.

.PARAMETER TruncationSize
Stream-level packet truncation in bytes. 0 (default) means derive from PacketSize.

.PARAMETER PollingIntervalMs
Upper bound (in ms) on the consumer wait when no packets are available. Range 10-5000, default 50.
With AutoResetEvent signaling from the producer, the consumer wakes immediately on the first packet - this value
is now a timeout safety net, not the steady-state polling interval.

.PARAMETER ParsingLevel
Display detail level. Alias: -pl.
* Minimal - single-line port/protocol summary
* Default - packet header summary (link/network/transport/app)
* Detailed - multi-line per-layer breakdown
* Analysis - Detailed plus blank line between packets

.PARAMETER Component
Components to capture from. Alias: -comp.
* 'All' (default) - all NIC, protocol, and driver components
* 'NICs' - NIC components only
* Comma-separated numeric IDs (e.g. -comp 1,5,33) - specific component IDs

.PARAMETER VM
Hyper-V VM object (from Get-VM) whose virtual network data path should be captured. Overrides -Component.
Every quick filter and application-layer auto-imply filter is AND-combined with each vmNIC MAC, so all
capture is constrained to the VM's traffic. When used alone (no quick filter or predicate), a standalone
MAC filter per vmNIC is added instead.

.PARAMETER VMName
Hyper-V VM name (string). Same behavior as -VM: every quick / app-imply filter is AND-combined with each
vmNIC MAC. Overrides -Component.

.PARAMETER IPAddress
Quick IP filter. Alias: -i. Accepts an IPv4 or IPv6 address string. When supplied alongside quick filters or
-VM/-VMName, the IP is AND-merged into each generated filter (single-filter combined match). With
-VM/-VMName + quick filter, the result is MAC AND IP AND protocol within each expanded filter. When supplied
alone, creates a standalone IP filter.

.PARAMETER Spaced
Adds a blank line between each formatted packet line on the console.

.PARAMETER Timestamp
Prefixes each line with the high-resolution local timestamp (yyyy-MM-dd HH:mm:ss.fffffff). Alias: -t.

.PARAMETER ARP
Quick filter: EtherType ARP.

.PARAMETER NDP
Quick filter: IPv6 ICMPv6. Post-capture filtered to NDP types 133-137 only (Router Sol/Adv,
Neighbor Sol/Adv, Redirect). Other ICMPv6 types are dropped on the producer thread before
they reach the ring buffer, so they appear in neither console output nor pcapng output.

.PARAMETER AA
Quick filter: auto-address protocols (NDP + DHCP + DHCPv6). NDP packets are post-capture
filtered to types 133-137 only.

.PARAMETER AAv4
Quick filter: IPv4 auto-address (DHCP only).

.PARAMETER AAv6
Quick filter: IPv6 auto-address (NDP + DHCPv6). NDP packets are post-capture filtered to
types 133-137 only.

.PARAMETER DHCP
Quick filter: UDP/IPv4 ports 67+68.

.PARAMETER DHCPv6
Quick filter: UDP/IPv6 ports 546+547.

.PARAMETER DNS
Quick filter: TCP+UDP port 53.

.PARAMETER DNSoverHTTPS
Quick filter: TCP port 443. Alias: -DoH.

.PARAMETER DNSoverTLS
Quick filter: TCP port 853. Alias: -DoT.

.PARAMETER SMB
Quick filter: TCP ports 445 (SMB) + 88 (Kerberos).

.PARAMETER SMBoverQUIC
Quick filter: UDP port 443 (or -SMBoverQuicAltPort). Alias: -SoQ.

.PARAMETER SMBoverQuicAltPort
Alternate UDP port for SMB-over-QUIC. Only meaningful with -SMBoverQUIC.

.PARAMETER SSH
Quick filter: TCP port 22.

.PARAMETER RDP
Quick filter: TCP port 3389.

.PARAMETER RPC
Quick filter: TCP port 135.

.PARAMETER RCP
Quick filter: TCP+UDP port 3343 (Cluster RCP).

.PARAMETER HTTP
Quick filter: TCP port 80.

.PARAMETER HTTPS
Quick filter: TCP port 443.

.PARAMETER WinRM
Quick filter: TCP port 5985.

.PARAMETER WinRMS
Quick filter: TCP port 5986.

.PARAMETER Ping
Quick filter: ICMPv4 + ICMPv6. Post-capture filtered to echo types only (ICMPv4 0/8,
ICMPv6 128/129). Non-echo ICMP packets are dropped on the producer thread before they
reach the ring buffer, so they appear in neither console output nor pcapng output.

.PARAMETER Ping4
Quick filter: ICMPv4 only, post-capture filtered to echo types (0/8) only.

.PARAMETER Ping6
Quick filter: ICMPv6 only, post-capture filtered to echo types (128/129) only.

.PARAMETER Pause
Enables interactive pause/resume: press 'p' to pause, 'r' to resume, 'q' to quit.

.PARAMETER PauseOnDrop
Auto-pause when any pktmon DROP is detected. Alias: -pod.

.PARAMETER PauseOnLocation
Auto-pause when a DROP with matching location is detected. Accepts enum name, integer, or hex string. Alias: -pol.

.PARAMETER PauseOnReason
Auto-pause when a DROP with matching reason is detected. Accepts enum name, integer, or hex string. Alias: -por.

.PARAMETER StopOnDrop
Stop capture when any pktmon DROP is detected. Alias: -sod.

.PARAMETER StopOnLocation
Stop capture when a DROP with matching location is detected. Alias: -sol.

.PARAMETER StopOnReason
Stop capture when a DROP with matching reason is detected. Alias: -sor.

.PARAMETER StopDelay
Milliseconds (uint32) to keep capturing after a stop trigger (-StopOnDrop / -StopOnReason /
-StopOnLocation) fires. 0 (default) stops immediately. Real-time console output and the
pcapng writer both continue during the delay window. Subsequent stop triggers are
suppressed so the deadline isn't reset; pause triggers remain active.

.PARAMETER WriteFile
Path to a pcapng file to write captured packets to. Alias: -w. The .pcapng extension is appended automatically
if missing. Writing always runs in async mode (writer thread + ring buffer) so file I/O does not block the
pktmon callback thread.

.PARAMETER RealTime
When -WriteFile is set, also write live colored output to the console. Alias: -rt. Without this switch, file
writes silently with a single status line (unless quick filters are active, which implicitly enable real-time).

.PARAMETER FileSize
Max bytes per pcapng file in MiB before rotating. Range 1-65535, default 512. Effective only with -NumFiles
greater than 1.

.PARAMETER FlushDisk
Flushes the pcapng BinaryWriter after every drained batch (durability mode). Without this switch, the writer
flushes only at session stop (throughput mode). Alias: -fd. Note: this switch no longer controls writer mode;
the writer is always async.

.PARAMETER NumFiles
Number of files in the rotation. When greater than 1, enables circular pcapng rotation: foo.001.pcapng ->
foo.002.pcapng -> ... -> foo.NNN.pcapng -> back to foo.001.pcapng (overwrite). Range 2-100. Default 2.

.PARAMETER WriteEtl
Path to an ETL file to write via the pktmon CLI native writer. Alias: -etl. Mutually exclusive with -WriteFile
and -RealTime.

.PARAMETER DumpInterfaces
Switch. Alias: -D. Prints the list of NIC components (Id + Name only) and exits without starting a capture.
Wrapper for `Get-PspktComponent -NIC | Select-Object Id, Name | Format-Table`.

.PARAMETER DnsName
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the first
DNS question QNAME (without trailing dot). Multiple values are OR-combined. Implies the -DNS quick filter so
DNS packets actually reach the consumer. Setting any -Dns* parameter auto-bumps -ParsingLevel to Detailed
(with a warning) and -PacketSize to at least 1500 bytes (with a warning).
See wiki/Application-Filters-DNS.md.

.PARAMETER DnsType
Application-layer display filter (Detailed+). QTYPE filter. Accepts type names ('A', 'AAAA', 'CNAME', 'MX',
'SRV', 'TXT', 'SOA', 'NS', 'PTR', 'HTTPS', 'ANY', 'CAA', 'OPT', 'NAPTR', 'DS', 'RRSIG', 'NSEC', 'DNSKEY'),
integers (1, 28, 15), or hex strings ('0x1c'). Multiple values are OR-combined.

.PARAMETER DnsRcode
Application-layer display filter (Detailed+). DNS RCODE filter on responses. Accepts rcode names
('NoError', 'FormErr', 'ServFail', 'NXDomain', 'NotImp', 'Refused') or integers. Multiple values are
OR-combined. Queries are unaffected by this filter; only responses (QR=1) are tested.

.PARAMETER DnsId
Application-layer display filter (Detailed+). DNS transaction ID(s). Multiple values are OR-combined.

.PARAMETER DnsQR
Application-layer display filter (Detailed+). Restrict to 'Query', 'Response', or 'Any' (default).

.PARAMETER DnsMatchTruncated
Application-layer display filter (Detailed+). When set, packets whose DNS parse couldn't be completed
(header missing, or name truncated mid-label by -PacketSize) match the predicate anyway. Default is to
drop truncated packets so partial-match false negatives don't surprise the user.

.PARAMETER TlsSni
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the
ClientHello SNI. Multiple values are OR-combined. Implies the `-HTTPS` quick filter (TCP 443) when no
other TCP quick filter is set. SNI filtering only matches ClientHello records - non-ClientHello traffic
is rejected. See wiki/Application-Filters-TLS.md.

.PARAMETER TlsVersion
Application-layer display filter (Detailed+). TLS record version filter. Accepts short forms ('1.0',
'1.1', '1.2', '1.3'), long forms ('TLS1.2', 'SSL3.0'), integers (770), or hex strings ('0x0303').
Multiple values are OR-combined.

.PARAMETER TlsContentType
Application-layer display filter (Detailed+). TLS record content type. Accepts names
('ChangeCipherSpec', 'Alert', 'Handshake', 'ApplicationData'/'AppData') or integers (20-23). Multiple
values are OR-combined.

.PARAMETER TlsHandshakeType
Application-layer display filter (Detailed+). TLS handshake message type. Accepts names ('ClientHello',
'ServerHello', 'Certificate', 'Finished', 'ServerKeyExchange', 'ClientKeyExchange', 'CertificateVerify',
'CertificateRequest', 'EncryptedExtensions', 'NewSessionTicket', 'ServerHelloDone', 'HelloRequest') or
integers. Multiple values are OR-combined. Implicitly restricts to Handshake records.

.PARAMETER TlsMatchTruncated
Application-layer display filter (Detailed+). When set, ClientHello records whose SNI extension couldn't
be reached because the packet was truncated still match the SNI filter. Default is to drop truncated
records.

.PARAMETER HttpMethod
Application-layer display filter (Detailed+). HTTP method (request side). Accepts standard names
('GET','POST','PUT','DELETE','HEAD','OPTIONS','PATCH','CONNECT','TRACE') or any custom verb.
Case-insensitive on input. Multiple values are OR-combined. Implies request-only matching.
See wiki/Application-Filters-HTTP.md.

.PARAMETER HttpPath
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the
request path (URI + optional query string). Multiple values are OR-combined. Implies request-only matching.

.PARAMETER HttpHost
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the
request Host: header. Multiple values are OR-combined. Implies request-only matching.

.PARAMETER HttpStatus
Application-layer display filter (Detailed+). HTTP response status filter. Accepts exact codes (200, 404,
503), class patterns ('1xx','2xx','3xx','4xx','5xx'), or hex strings. Multiple values are OR-combined.
Implies response-only matching.

.PARAMETER HttpContentType
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the
Content-Type: header on either side. Multiple values are OR-combined.

.PARAMETER HttpMatchTruncated
Application-layer display filter (Detailed+). When set, packets whose HTTP header section couldn't be
reached because the packet was truncated still match. Default is to drop truncated packets so partial-
match false negatives don't surprise the user.

.PARAMETER DhcpMessageType
Application-layer display filter (Detailed+). DHCP message-type filter. Accepts DHCPv4 names
('Discover','Offer','Request','Decline','Ack','Nak','Release','Inform'), DHCPv6 names ('Solicit',
'Advertise','Request','Confirm','Renew','Rebind','Reply','Release','Decline','Reconfigure',
'Information-request','Relay-forward','Relay-reply'), or integers / hex. Names unique to one family
resolve to that family only; names shared by both families ('Request') and numeric values apply to
both. Multiple values are OR-combined. See wiki/Application-Filters-DHCP.md.

.PARAMETER DhcpClientMac
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against the
DHCPv4 client hardware address (chaddr) in canonical aa-bb-cc-dd-ee-ff form. Multiple values are
OR-combined. DHCPv6 packets are always rejected when this is set (v1 doesn't decode DHCPv6 DUIDs).

.PARAMETER DhcpFamily
Application-layer display filter (Detailed+). Restrict to one address family. 'V4' = DHCPv4 (ports
67/68) only, 'V6' = DHCPv6 (ports 546/547) only, 'Any' (default) = either.

.PARAMETER DhcpMatchTruncated
Application-layer display filter (Detailed+). When set, DHCPv4 packets whose option block couldn't
be walked to reach option-53 (typically because -PacketSize cut the payload mid-options) still match
the predicate. Default is to drop truncated packets so a partial-match false negative isn't silent.

.PARAMETER SmbCommand
Application-layer display filter (Detailed+). SMB2 command filter. Accepts names ('Negotiate',
'SessionSetup','Logoff','TreeConnect','TreeDisconnect','Create','Close','Flush','Read','Write','Lock',
'Ioctl','Cancel','Echo','QueryDirectory','ChangeNotify','QueryInfo','SetInfo','OplockBreak') or
integers (0-18). Multiple values are OR-combined. See wiki/Application-Filters-SMB2.md.

.PARAMETER SmbDirection
Application-layer display filter (Detailed+). Restrict to 'Request', 'Response', or 'Any' (default).

.PARAMETER SmbStatus
Application-layer display filter (Detailed+). NT status filter. Accepts class names ('Success',
'Informational','Info','Warning','Error'), exact status names ('ACCESS_DENIED','NO_SUCH_FILE',
'OBJECT_NAME_NOT_FOUND','LOGON_FAILURE','SHARING_VIOLATION', etc.), hex strings ('0xC0000022'), or
integers. Multiple values are OR-combined.

.PARAMETER SmbFilename
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against
the SMB2 Create request filename. Multiple values are OR-combined. Implies request-only and
Create-only matching.

.PARAMETER SmbTreePath
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against
the SMB2 TreeConnect request share path. Multiple values are OR-combined. Implies request-only and
TreeConnect-only matching.

.PARAMETER SmbMatchEncrypted
Application-layer display filter (Detailed+). When set, encrypted (SMB2 Transform header) packets
match even when other filter fields are configured. Default is to drop encrypted packets as soon as
any command/status/filename/tree-path filter is set.

.PARAMETER SmbMatchTruncated
Application-layer display filter (Detailed+). When set, packets whose per-command body extraction
(filename / tree path) couldn't be reached because -PacketSize truncated the payload still match.
Default is to drop truncated packets so a partial-match false negative isn't silent.

.PARAMETER IcmpType
Application-layer display filter (Detailed+). IPv4 ICMP type filter. Accepts ICMP4_TYPE names
(full 'ICMP4_ECHO_REQUEST' or short 'EchoRequest'), integers (0-255), or hex strings (0x08).
Multiple values are OR-combined. Implicitly v4-only - IPv6 packets are rejected unless -Icmpv6Type
or -Icmpv6NdpTarget is also set. Non-ICMP packets are unaffected by the predicate.
See wiki/Application-Filters-ICMP.md.

.PARAMETER Icmpv6Type
Application-layer display filter (Detailed+). ICMPv6 type filter. Accepts names
('NeighborSolicitation'/'NS', 'NeighborAdvertisement'/'NA', 'RouterSolicitation'/'RS',
'RouterAdvertisement'/'RA', 'Redirect', 'EchoRequest', 'EchoReply', 'DestinationUnreachable',
'PacketTooBig', 'TimeExceeded', 'ParameterProblem', 'MulticastListenerQuery', ...), integers, or
hex strings. Multiple values are OR-combined. Implicitly v6-only - IPv4 packets are rejected
unless -IcmpType is also set. Non-ICMP packets are unaffected.

.PARAMETER Icmpv6NdpTarget
Application-layer display filter (Detailed+). Regex pattern(s) matched case-insensitively against
the NDP target address (canonical IPv6 form) on Neighbor Solicitation (135) and Neighbor
Advertisement (136) packets. Multiple values are OR-combined. Rejects every non-NS/NA packet
(including IPv4 ICMP, RA, RS, Redirect).

.PARAMETER NoWarning
Suppresses non-fatal setup warnings such as the -ParsingLevel / -PacketSize auto-bumps triggered by
application-layer filters, the "VM vmNIC has no MAC" skip notice, and the "ignoring non-numeric component
value" notice. Does NOT suppress operational warnings about pcapng data loss or writer errors - those
indicate actual data loss and always fire. For full suppression of every Write-Warning use the standard
PowerShell -WarningAction SilentlyContinue.

.OUTPUTS
Normally none. File-only -WriteFile returns the active pspktSession so it can be stopped later with
Stop-Pspkt. -WriteEtl returns after starting the external pktmon ETL capture.

.EXAMPLE
PS> pspkt
Capture all packets on all components with default formatting until Ctrl+C.

.EXAMPLE
PS> pspkt -DNS -i 1.1.1.1
Capture DNS traffic to/from 1.1.1.1 (filters AND-combine).

.EXAMPLE
PS> pspkt -VMName 'Win11-Dev' -SMB
Capture SMB (port 445 + Kerberos 88) constrained to the named VM's vmNIC MAC addresses.

.EXAMPLE
PS> pspkt -Ping -Pause -PauseOnReason 'INET_EndpointNotFound'
Capture ICMP and auto-pause when a packet is dropped with the INET_EndpointNotFound reason.

.EXAMPLE
PS> pspkt -WriteFile capture.pcapng -FileSize 100 -NumFiles 5
Write rotating pcapng files of 100 MiB each, cycling through capture.001.pcapng .. capture.005.pcapng.

.EXAMPLE
PS> pspkt -pl Detailed -t
Capture all traffic with detailed per-layer output and high-resolution timestamps.

.EXAMPLE
PS> pspkt -D
Print the NIC component table (Id + Name) without starting a capture.

.EXAMPLE
PS> pspkt -DnsName '\.contoso\.com$' -DnsType AAAA -DnsQR Query
DNS application-layer filter: show only AAAA queries for *.contoso.com names. Auto-bumps -ParsingLevel
to Detailed and -PacketSize to 1500. See wiki/Application-Filters-DNS.md for the full reference.

.EXAMPLE
PS> pspkt -TlsSni '\.contoso\.com$'
TLS application-layer filter: show only ClientHello records for any subdomain of contoso.com.
Auto-bumps -ParsingLevel to Detailed, -PacketSize to 2048, and implies -HTTPS (TCP 443).
See wiki/Application-Filters-TLS.md for the full reference.

.EXAMPLE
PS> pspkt -HttpMethod GET,POST -HttpPath '^/api/'
HTTP application-layer filter: show only GET/POST requests to paths under /api/. Auto-bumps
-ParsingLevel to Detailed, -PacketSize to 2048, and implies -HTTP (TCP 80).
See wiki/Application-Filters-HTTP.md for the full reference.

.EXAMPLE
PS> pspkt -DhcpMessageType Discover,Offer,Ack -DhcpClientMac '^aa-bb-cc'
DHCP application-layer filter: show only v4 Discover/Offer/Ack messages from the matching MAC.
Auto-bumps -ParsingLevel to Detailed, -PacketSize to 590, and implies the -DHCP / -DHCPv6 quick
filters when no other capture filter is set. See wiki/Application-Filters-DHCP.md.

.EXAMPLE
PS> pspkt -SmbCommand Create -SmbFilename '\.docx?$'
SMB2 application-layer filter: show only Create requests for .doc/.docx files. Auto-bumps
-ParsingLevel to Detailed, -PacketSize to 1500, and implies -SMB (TCP 445) when no other capture
filter is set. See wiki/Application-Filters-SMB2.md.

.EXAMPLE
PS> pspkt -IcmpType EchoRequest -Icmpv6Type EchoRequest
ICMP application-layer filter: show only echo requests on both IPv4 and IPv6. Auto-bumps
-ParsingLevel to Detailed and implies both ICMPv4 and ICMPv6 capture filters when no other
capture filter is set. See wiki/Application-Filters-ICMP.md.
#>
function Start-Pspkt {
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ParameterSetName = 'WithSession', Position = 0)]
        [ValidateNotNull()]
        [pspktSession]
        $Session,

        [Parameter(Mandatory = $false, ParameterSetName = 'Default')]
        [ValidateNotNullOrEmpty()]
        [string]
        $Name = 'pspkt',

        [Parameter(Mandatory = $false, ParameterSetName = 'Default')]
        [PspktCaptureType]
        $CaptureType = [PspktCaptureType]::All,

        [Parameter(Mandatory = $false, ParameterSetName = 'Default')]
        [uint32]
        $PacketSize = 128,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 65535)]
        [uint16]
        $BufferSizeMultiplier = 4,

        [Parameter(Mandatory = $false)]
        [PspktBufferLevel]
        $BufferLevel = [PspktBufferLevel]::Default,

        [Parameter(Mandatory = $false)]
        [ValidateRange(0, 65535)]
        [uint16]
        $TruncationSize = 0,

        [Parameter(Mandatory = $false)]
        [ValidateRange(10, 5000)]
        [int]
        $PollingIntervalMs = 50,

        [Parameter(Mandatory = $false)]
        [Alias('pl')]
        [PspktParsingLevel]
        $ParsingLevel = [PspktParsingLevel]::Default,

        # Analysis mode only: automatically save the retained packet buffer to a uniquely-named
        # pcapng file on exit (no prompt). The file name is built from the active quick filters
        # and a timestamp. Takes precedence over the exit save prompt.
        [Parameter(Mandatory = $false)]
        [switch]
        $AutoSave,

        # Analysis mode only: suppress the "Save packets to file?" prompt shown on exit. Does NOT
        # disable the in-capture 'w' save hotkey.
        [Parameter(Mandatory = $false)]
        [switch]
        $NoSave,

        [Parameter(Mandatory = $false)]
        [Alias('comp')]
        [string[]]
        $Component = @('All'),

        [Parameter(Mandatory = $false)]
        [object]
        $VM,

        [Parameter(Mandatory = $false)]
        [string]
        $VMName,

        [Parameter(Mandatory = $false)]
        [Alias('i')]
        [string]
        $IPAddress,

        [Parameter(Mandatory = $false)]
        [switch]
        $Spaced,

        [Parameter(Mandatory = $false)]
        [Alias('t')]
        [switch]
        $Timestamp,

        # Quick filters - switch parameters that auto-create common capture filters.
        [Parameter(Mandatory = $false)]
        [switch]
        $ARP,

        [Parameter(Mandatory = $false)]
        [switch]
        $NDP,

        [Parameter(Mandatory = $false)]
        [switch]
        $AA,

        [Parameter(Mandatory = $false)]
        [switch]
        $AAv4,

        [Parameter(Mandatory = $false)]
        [switch]
        $AAv6,

        [Parameter(Mandatory = $false)]
        [switch]
        $DHCP,

        [Parameter(Mandatory = $false)]
        [switch]
        $DHCPv6,

        [Parameter(Mandatory = $false)]
        [switch]
        $DNS,

        [Parameter(Mandatory = $false)]
        [Alias('DoH')]
        [switch]
        $DNSoverHTTPS,

        [Parameter(Mandatory = $false)]
        [Alias('DoT')]
        [switch]
        $DNSoverTLS,

        [Parameter(Mandatory = $false)]
        [switch]
        $SMB,

        [Parameter(Mandatory = $false)]
        [Alias('SoQ')]
        [switch]
        $SMBoverQUIC,

        [Parameter(Mandatory = $false)]
        [uint16]
        $SMBoverQuicAltPort,

        [Parameter(Mandatory = $false)]
        [switch]
        $SSH,

        [Parameter(Mandatory = $false)]
        [switch]
        $RDP,

        [Parameter(Mandatory = $false)]
        [switch]
        $RPC,

        [Parameter(Mandatory = $false)]
        [switch]
        $RCP,

        [Parameter(Mandatory = $false)]
        [switch]
        $HTTP,

        [Parameter(Mandatory = $false)]
        [switch]
        $HTTPS,

        [Parameter(Mandatory = $false)]
        [switch]
        $WinRM,

        [Parameter(Mandatory = $false)]
        [switch]
        $WinRMS,

        [Parameter(Mandatory = $false)]
        [switch]
        $Ping,

        [Parameter(Mandatory = $false)]
        [switch]
        $Ping4,

        [Parameter(Mandatory = $false)]
        [switch]
        $Ping6,

        # Pause control - enables 'p' to pause / 'r' to resume during capture.
        [Parameter(Mandatory = $false)]
        [switch]
        $Pause,

        # Auto-pause when any pktmon DROP is detected.
        [Parameter(Mandatory = $false)]
        [Alias('pod')]
        [switch]
        $PauseOnDrop,

        # Auto-pause when a DROP with matching location is detected.
        [Parameter(Mandatory = $false)]
        [Alias('pol')]
        [string]
        $PauseOnLocation,

        # Auto-pause when a DROP with matching reason is detected.
        [Parameter(Mandatory = $false)]
        [Alias('por')]
        [string]
        $PauseOnReason,

        # Stop capture when any pktmon DROP is detected.
        [Parameter(Mandatory = $false)]
        [Alias('sod')]
        [switch]
        $StopOnDrop,

        # Stop capture when a DROP with matching location is detected.
        [Parameter(Mandatory = $false)]
        [Alias('sol')]
        [string]
        $StopOnLocation,

        # Stop capture when a DROP with matching reason is detected.
        [Parameter(Mandatory = $false)]
        [Alias('sor')]
        [string]
        $StopOnReason,

        # Milliseconds to keep capturing after a stop trigger fires (StopOnDrop / StopOnReason
        # / StopOnLocation). 0 (default) = stop immediately. Real-time console output and the
        # pcapng writer both continue during the delay window; subsequent stop triggers are
        # suppressed so the deadline isn't reset. Pause triggers remain active.
        [Parameter(Mandatory = $false)]
        [uint32]
        $StopDelay = 0,

        # Write captured packets to an ETL file.
        [Parameter(Mandatory = $false)]
        [Alias('w')]
        [string]
        $WriteFile,

        # Enable real-time console output alongside file write.
        [Parameter(Mandatory = $false)]
        [Alias('rt')]
        [switch]
        $RealTime,

        # Maximum capture file size in MiB (default 512). File wraps circularly when exceeded.
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 65535)]
        [uint32]
        $FileSize = 512,

        # Enable continuous flush-to-disk mode (default is write-on-stop).
        [Parameter(Mandatory = $false)]
        [Alias('fd')]
        [switch]
        $FlushDisk,

        # Number of chained files for FlushDisk mode (min/default 2). Only valid with -FlushDisk.
        [Parameter(Mandatory = $false)]
        [ValidateRange(2, 100)]
        [int]
        $NumFiles = 2,

        # Write to ETL file using pktmon CLI. Cannot be used with real-time capture.
        [Parameter(Mandatory = $false)]
        [Alias('etl')]
        [string]
        $WriteEtl,

        # Dump the list of NIC components and exit - wrapper for Get-PspktComponent -NIC.
        # Outputs a table of just Id and Name. No capture is started.
        [Parameter(Mandatory = $false)]
        [Alias('D')]
        [switch]
        $DumpInterfaces,

        # See wiki/Application-Filters-DNS.md for full reference.
        # Any of these parameters auto-bump -ParsingLevel to Detailed and -PacketSize
        # to a value large enough to hold a complete DNS message, with a warning.

        # Regex pattern(s) matched (case-insensitive) against the DNS QNAME of the
        # first question, with the trailing dot stripped. Multiple values are OR-combined.
        # Implies -DNS quick filter when neither -DNS nor a matching capture filter
        # is already present.
        [Parameter(Mandatory = $false)]
        [string[]]
        $DnsName,

        # DNS QTYPE filter. Accepts type names ('A','AAAA','MX','SRV','HTTPS','PTR',
        # 'CNAME','TXT','SOA','NS','ANY','CAA','OPT'), numeric values (1, 28),
        # or hex strings ('0x1c'). Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [string[]]
        $DnsType,

        # DNS RCODE filter on responses. Accepts rcode names ('NoError','FormErr',
        # 'ServFail','NXDomain','NotImp','Refused') or numeric values. Multiple
        # values are OR-combined. Queries (QR=0) are unaffected by this filter.
        [Parameter(Mandatory = $false)]
        [string[]]
        $DnsRcode,

        # Transaction-ID filter. Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [int[]]
        $DnsId,

        # Restrict to queries, responses, or either. Default 'Any'.
        [Parameter(Mandatory = $false)]
        [ValidateSet('Query', 'Response', 'Any')]
        [string]
        $DnsQR = 'Any',

        # When set, packets whose DNS parse couldn't complete (header missing or
        # name truncated mid-label by -PacketSize) match the predicate anyway.
        # Default is to drop truncated packets so partial-match false negatives
        # don't surprise the user.
        [Parameter(Mandatory = $false)]
        [switch]
        $DnsMatchTruncated,

        # See wiki/Application-Filters-TLS.md for full reference.

        # Regex pattern(s) matched case-insensitively against the ClientHello SNI.
        # Multiple values are OR-combined. SNI is only present in ClientHello; non-
        # ClientHello traffic is rejected when this is set. Implies the -HTTPS quick
        # filter (TCP 443) when no other TCP capture filter is configured.
        [Parameter(Mandatory = $false)]
        [string[]]
        $TlsSni,

        # TLS record version filter. Accepts short forms ('1.0','1.1','1.2','1.3'),
        # long forms ('TLS1.2','SSL3.0'), integers, or hex strings.
        [Parameter(Mandatory = $false)]
        [string[]]
        $TlsVersion,

        # TLS record content type. Accepts names ('ChangeCipherSpec','Alert',
        # 'Handshake','ApplicationData'/'AppData') or integers (20-23).
        [Parameter(Mandatory = $false)]
        [string[]]
        $TlsContentType,

        # TLS handshake message type. Accepts names ('ClientHello','ServerHello',
        # 'Certificate', etc.) or integers. Implicitly restricts to Handshake records.
        [Parameter(Mandatory = $false)]
        [string[]]
        $TlsHandshakeType,

        # When set, ClientHello records whose SNI extension couldn't be reached
        # because the packet was truncated still match the SNI filter. Default
        # is to drop truncated records.
        [Parameter(Mandatory = $false)]
        [switch]
        $TlsMatchTruncated,

        # See wiki/Application-Filters-HTTP.md for full reference.

        # HTTP method filter (request side). Accepts standard names ('GET','POST',
        # 'PUT','DELETE','HEAD','OPTIONS','PATCH','CONNECT','TRACE') or any custom
        # verb. Case-insensitive on input; normalized to uppercase. Multiple values
        # are OR-combined. Implies request-only matching (responses are rejected).
        [Parameter(Mandatory = $false)]
        [string[]]
        $HttpMethod,

        # Regex pattern(s) matched (case-insensitive) against the request path
        # (URI + optional query string). Multiple values are OR-combined. Implies
        # request-only matching.
        [Parameter(Mandatory = $false)]
        [string[]]
        $HttpPath,

        # Regex pattern(s) matched (case-insensitive) against the request Host:
        # header. Multiple values are OR-combined. Implies request-only matching.
        [Parameter(Mandatory = $false)]
        [string[]]
        $HttpHost,

        # HTTP response status filter. Accepts exact codes (200, 404, 503),
        # class patterns ('1xx','2xx','3xx','4xx','5xx'), or hex strings.
        # Multiple values are OR-combined. Implies response-only matching.
        [Parameter(Mandatory = $false)]
        [string[]]
        $HttpStatus,

        # Regex pattern(s) matched (case-insensitive) against the Content-Type:
        # header on either side. Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [string[]]
        $HttpContentType,

        # When set, packets whose HTTP header section couldn't be reached because
        # the packet was truncated still match. Default is to drop truncated
        # packets so partial-match false negatives don't surprise the user.
        [Parameter(Mandatory = $false)]
        [switch]
        $HttpMatchTruncated,

        # See wiki/Application-Filters-DHCP.md for full reference.

        # DHCP message-type filter. Accepts DHCPv4 names ('Discover','Offer',
        # 'Request','Decline','Ack','Nak','Release','Inform'), DHCPv6 names
        # ('Solicit','Advertise','Request','Confirm','Renew','Rebind','Reply',
        # 'Release','Decline','Reconfigure','Information-request','Relay-forward',
        # 'Relay-reply'), or integers / hex. Names unique to one family resolve
        # to that family only; names shared by both families (e.g. 'Request')
        # and numeric values apply to both. Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [string[]]
        $DhcpMessageType,

        # Regex pattern(s) matched (case-insensitive) against the DHCPv4 client
        # hardware address (chaddr) in canonical aa-bb-cc-dd-ee-ff form. Multiple
        # values are OR-combined. DHCPv6 packets are always rejected when this
        # is set (v1 doesn't decode DHCPv6 DUIDs).
        [Parameter(Mandatory = $false)]
        [string[]]
        $DhcpClientMac,

        # Restrict to one address family. 'V4' = DHCPv4 (ports 67/68) only,
        # 'V6' = DHCPv6 (ports 546/547) only, 'Any' (default) = either.
        [Parameter(Mandatory = $false)]
        [ValidateSet('Any', 'V4', 'V6')]
        [string]
        $DhcpFamily = 'Any',

        # When set, DHCPv4 packets whose option block couldn't be walked to
        # reach option-53 (typically because -PacketSize cut the payload mid-
        # options) still match the predicate. Default is to drop truncated
        # packets so a partial-match false negative isn't silent.
        [Parameter(Mandatory = $false)]
        [switch]
        $DhcpMatchTruncated,

        # See wiki/Application-Filters-SMB2.md for full reference.

        # SMB2 command filter. Accepts names ('Negotiate','SessionSetup','Logoff',
        # 'TreeConnect','TreeDisconnect','Create','Close','Flush','Read','Write',
        # 'Lock','Ioctl','Cancel','Echo','QueryDirectory','ChangeNotify','QueryInfo',
        # 'SetInfo','OplockBreak') or integers (0-18). Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [string[]]
        $SmbCommand,

        # Direction restriction. 'Request' = client->server only, 'Response' =
        # server->client only, 'Any' (default) = either.
        [Parameter(Mandatory = $false)]
        [ValidateSet('Any', 'Request', 'Response')]
        [string]
        $SmbDirection = 'Any',

        # NT status filter. Accepts class names ('Success','Informational','Info',
        # 'Warning','Error'), exact status names ('ACCESS_DENIED','NO_SUCH_FILE',
        # 'OBJECT_NAME_NOT_FOUND','LOGON_FAILURE','SHARING_VIOLATION', etc.),
        # hex strings ('0xC0000022'), or integers. Multiple values are OR-combined.
        [Parameter(Mandatory = $false)]
        [string[]]
        $SmbStatus,

        # Regex pattern(s) matched (case-insensitive) against the SMB2 Create
        # request filename. Multiple values are OR-combined. Implies request-only
        # matching and Create-only matching (other commands carry no filename).
        [Parameter(Mandatory = $false)]
        [string[]]
        $SmbFilename,

        # Regex pattern(s) matched (case-insensitive) against the SMB2 TreeConnect
        # request share path (e.g. \\server\share). Multiple values are OR-combined.
        # Implies request-only matching and TreeConnect-only matching.
        [Parameter(Mandatory = $false)]
        [string[]]
        $SmbTreePath,

        # When set, encrypted (SMB2 Transform header) packets match even when
        # other filter fields are configured. Default is to drop encrypted
        # packets as soon as any command/status/filename/tree-path filter is
        # set, because those fields aren't visible in encrypted packets.
        [Parameter(Mandatory = $false)]
        [switch]
        $SmbMatchEncrypted,

        # When set, packets whose per-command body extraction (filename / tree
        # path) couldn't be reached because -PacketSize truncated the payload
        # still match. Default is to drop truncated packets so a partial-match
        # false negative isn't silent.
        [Parameter(Mandatory = $false)]
        [switch]
        $SmbMatchTruncated,

        # See wiki/Application-Filters-ICMP.md for full reference.

        # IPv4 ICMP type filter. Accepts ICMP4_TYPE names (full 'ICMP4_ECHO_REQUEST'
        # or short 'EchoRequest'), integers (0-255), or hex strings. Multiple values
        # are OR-combined. Implicitly v4-only - IPv6 packets are rejected unless
        # -Icmpv6Type or -Icmpv6NdpTarget is also set.
        [Parameter(Mandatory = $false)]
        [string[]]
        $IcmpType,

        # ICMPv6 type filter. Accepts names ('NeighborSolicitation'/'NS',
        # 'NeighborAdvertisement'/'NA', 'RouterSolicitation'/'RS',
        # 'RouterAdvertisement'/'RA', 'Redirect', 'EchoRequest', 'EchoReply',
        # 'DestinationUnreachable', 'PacketTooBig', 'TimeExceeded',
        # 'ParameterProblem', 'MulticastListenerQuery', ...), integers, or hex
        # strings. Multiple values are OR-combined. Implicitly v6-only - IPv4
        # packets are rejected unless -IcmpType is also set.
        [Parameter(Mandatory = $false)]
        [string[]]
        $Icmpv6Type,

        # Regex pattern(s) matched (case-insensitive) against the NDP target
        # address (canonical IPv6 form) on Neighbor Solicitation (135) and
        # Neighbor Advertisement (136) packets. Multiple values are OR-combined.
        # Rejects every non-NS/NA packet (including IPv4 ICMP, RA, RS, Redirect).
        [Parameter(Mandatory = $false)]
        [string[]]
        $Icmpv6NdpTarget,

        # Suppress non-fatal setup warnings (auto-bumps, missing-MAC vmNIC skip,
        # non-numeric component value). Operational warnings about pcapng data
        # loss and writer errors are unaffected. For full suppression use the
        # standard -WarningAction SilentlyContinue.
        [Parameter(Mandatory = $false)]
        [switch]
        $NoWarning
    )

    process {
        if ($DumpInterfaces.IsPresent) {
            return Get-PspktComponent -NIC | Sort-Object Id | Select-Object Id, Name | Format-Table -AutoSize
        }

        # In Analysis mode the BoxyBox TUI takes over the screen, so setup warnings emitted
        # here (PacketSize/ParsingLevel auto-bumps, vmNIC skips, etc.) would scroll ABOVE the
        # TUI and look "outside" it. Collect them via a nested Write-Warning proxy (dynamic
        # command scoping routes every Write-Warning from this call tree to it) and hand them
        # to Invoke-PspktAnalysisLoop, which shows them in the in-TUI warning panel. The proxy
        # is removed right after the loop so cleanup warnings print normally. -NoWarning still
        # suppresses these at their source (the auto-bumps guard on it), so nothing is collected.
        $analysisPendingWarnings = [System.Collections.Generic.List[string]]::new()
        $analysisWarningCapture = ($ParsingLevel -eq [PspktParsingLevel]::Analysis)
        if ($analysisWarningCapture) {
            ${function:Write-Warning} = {
                param([Parameter(Position = 0, ValueFromPipeline = $true)][string] $Message)
                process { if (-not [string]::IsNullOrWhiteSpace($Message)) { $null = $analysisPendingWarnings.Add($Message.Trim()) } }
            }
        }

        # Detect *before* session creation so PacketSize bump propagates into the
        # session. ParsingLevel bump must also happen before Set-PspktDetailLevel.
        $dnsPredicateActive =
            $PSBoundParameters.ContainsKey('DnsName') -or
            $PSBoundParameters.ContainsKey('DnsType') -or
            $PSBoundParameters.ContainsKey('DnsRcode') -or
            $PSBoundParameters.ContainsKey('DnsId') -or
            $PSBoundParameters.ContainsKey('DnsQR') -or
            $DnsMatchTruncated.IsPresent

        $tlsPredicateActive =
            $PSBoundParameters.ContainsKey('TlsSni') -or
            $PSBoundParameters.ContainsKey('TlsVersion') -or
            $PSBoundParameters.ContainsKey('TlsContentType') -or
            $PSBoundParameters.ContainsKey('TlsHandshakeType') -or
            $TlsMatchTruncated.IsPresent

        $httpPredicateActive =
            $PSBoundParameters.ContainsKey('HttpMethod') -or
            $PSBoundParameters.ContainsKey('HttpPath') -or
            $PSBoundParameters.ContainsKey('HttpHost') -or
            $PSBoundParameters.ContainsKey('HttpStatus') -or
            $PSBoundParameters.ContainsKey('HttpContentType') -or
            $HttpMatchTruncated.IsPresent

        $dhcpPredicateActive =
            $PSBoundParameters.ContainsKey('DhcpMessageType') -or
            $PSBoundParameters.ContainsKey('DhcpClientMac') -or
            $PSBoundParameters.ContainsKey('DhcpFamily') -or
            $DhcpMatchTruncated.IsPresent

        $smbPredicateActive =
            $PSBoundParameters.ContainsKey('SmbCommand') -or
            $PSBoundParameters.ContainsKey('SmbDirection') -or
            $PSBoundParameters.ContainsKey('SmbStatus') -or
            $PSBoundParameters.ContainsKey('SmbFilename') -or
            $PSBoundParameters.ContainsKey('SmbTreePath') -or
            $SmbMatchEncrypted.IsPresent -or
            $SmbMatchTruncated.IsPresent

        # ICMP packets are small (typical < 100 bytes), so no -PacketSize bump
        # is needed even when -Icmpv6NdpTarget extracts the 16-byte target
        # address - it always fits in the default capture.
        $icmpV4PredicateActive = $PSBoundParameters.ContainsKey('IcmpType')
        $icmpV6PredicateActive = $PSBoundParameters.ContainsKey('Icmpv6Type') -or
                                 $PSBoundParameters.ContainsKey('Icmpv6NdpTarget')
        $icmpPredicateActive   = $icmpV4PredicateActive -or $icmpV6PredicateActive

        $appPredicateActive = $dnsPredicateActive -or $tlsPredicateActive -or $httpPredicateActive -or $dhcpPredicateActive -or $smbPredicateActive -or $icmpPredicateActive

        if ($appPredicateActive) {
            # Auto-bump ParsingLevel to Detailed. Application-layer parsing only
            # runs at Detailed/Analysis; a predicate on a lower level would
            # silently match nothing because the parser is never invoked.
            if ([int]$ParsingLevel -lt [int][PspktParsingLevel]::Detailed) {
                $previousLevel = $ParsingLevel
                $ParsingLevel = [PspktParsingLevel]::Detailed
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "Application-layer filter requires -ParsingLevel Detailed or higher; auto-bumping from '$previousLevel' to 'Detailed'."
                }
            }
        }

        if ($dnsPredicateActive) {
            # Auto-bump PacketSize to a value that comfortably holds a complete DNS
            # message. -PacketSize 0 (full packet) is left alone - user already opted
            # in to maximum payload. Below the floor, bump to 1500 and warn.
            $dnsPacketSizeFloor = 1500
            if ($PacketSize -ne 0 -and $PacketSize -lt $dnsPacketSizeFloor) {
                $previousSize = $PacketSize
                $PacketSize = [uint32]$dnsPacketSizeFloor
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "DNS name filter benefits from a larger -PacketSize; auto-bumping from $previousSize to $PacketSize bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        if ($tlsPredicateActive) {
            # ClientHello with extensions (ALPN, SNI, signature_algorithms, key_share,
            # supported_versions, ...) routinely exceeds 1500 bytes on modern stacks
            # - bump higher than DNS so SNI parsing doesn't silently fail on long
            # extension blocks. -PacketSize 0 (full packet) is preserved.
            $tlsPacketSizeFloor = 2048
            if ($PacketSize -ne 0 -and $PacketSize -lt $tlsPacketSizeFloor) {
                $previousSize = $PacketSize
                $PacketSize = [uint32]$tlsPacketSizeFloor
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "TLS SNI filter benefits from a larger -PacketSize; auto-bumping from $previousSize to $PacketSize bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        if ($httpPredicateActive) {
            # HTTP requests with large cookies, bearer tokens, or many headers
            # routinely exceed 1500 bytes - bump to 2048 so the Host: /
            # Content-Type: / Content-Length: headers are reliably reachable.
            # -PacketSize 0 (full packet) is preserved.
            $httpPacketSizeFloor = 2048
            if ($PacketSize -ne 0 -and $PacketSize -lt $httpPacketSizeFloor) {
                $previousSize = $PacketSize
                $PacketSize = [uint32]$httpPacketSizeFloor
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "HTTP header filter benefits from a larger -PacketSize; auto-bumping from $previousSize to $PacketSize bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        if ($dhcpPredicateActive) {
            # DHCPv4 minimum is 240 (BOOTP fixed) + 4 (magic) = 244 bytes, plus
            # options. Option-53 (message type) is typically among the first few
            # options so 590 is enough for the common case - matching the existing
            # -DHCP quick-filter auto-bump. Bumping further would be wasteful for
            # the typical DHCPv4 packet (~340 bytes on the wire).
            # -PacketSize 0 (full packet) is preserved.
            $dhcpPacketSizeFloor = 590
            if ($PacketSize -ne 0 -and $PacketSize -lt $dhcpPacketSizeFloor) {
                $previousSize = $PacketSize
                $PacketSize = [uint32]$dhcpPacketSizeFloor
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "DHCP message-type filter benefits from a larger -PacketSize; auto-bumping from $previousSize to $PacketSize bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        if ($smbPredicateActive) {
            # SMB2 Create filenames and TreeConnect share paths can be long
            # (MAX_PATH = 260 UTF-16 chars = 520 bytes), and Direct-TCP framing
            # + SMB2 header + Create body adds ~120 bytes. 1500 covers the
            # common case; SMB2 over the wire is sized to fit MTU anyway.
            # -PacketSize 0 (full packet) is preserved.
            $smbPacketSizeFloor = 1500
            if ($PacketSize -ne 0 -and $PacketSize -lt $smbPacketSizeFloor) {
                $previousSize = $PacketSize
                $PacketSize = [uint32]$smbPacketSizeFloor
                if (-not $NoWarning.IsPresent) {
                    Write-Warning "SMB2 filter benefits from a larger -PacketSize; auto-bumping from $previousSize to $PacketSize bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        $createdSession = $false
        $pcapngWriter = $null
        $createdStream = $null
        $sessionActivationAttempted = $false
        $preserveCapture = $false
        $captureOwnershipAcquired = $false
        $captureOwnerHandle = [IntPtr]::Zero
        $vmMacList = @()
        $vmScopeRequested = (
            $PSBoundParameters.ContainsKey('VM') -or
            ($PSBoundParameters.ContainsKey('VMName') -and -not [string]::IsNullOrEmpty($VMName))
        )
        if ($vmScopeRequested) {
            $vmLabel = if ($PSBoundParameters.ContainsKey('VM')) { "$($VM.Name)" } else { $VMName }
            $vmMacList = Get-PspktVMMacList -VM $VM -VMName $VMName -NoWarning:$NoWarning.IsPresent
            if ($vmMacList.Count -eq 0) {
                throw "VM '$vmLabel' has no usable vmNIC MAC addresses. Start the VM at least once to allocate a MAC, assign a static MAC via Set-VMNetworkAdapter -StaticMacAddress, or capture without -VM."
            }
        }

        if ($null -ne $Session -and $Session.Active) {
            throw "Session '$($Session.Name)' is already active. Stop it before starting again."
        }
        if (
            [PktMonApi]::HasCaptureOwner -or
            [PktMonApi]::IsCaptureActive -or
            $null -ne [PktMonApi]::FileWriter
        ) {
            throw "Another pspkt capture is already active in this PowerShell process."
        }

        if ($PSCmdlet.ParameterSetName -eq 'Default') {
            $Session = New-PspktSession -Name $Name
            $Session.CaptureType = $CaptureType
            $Session.PacketSize  = $PacketSize
            $Session.LogMode     = [PspktLogMode]::RealTime
            $createdSession = $true
        }

        $initialComponentCount = $Session.Components.Count
        $initialFilterCount = $Session.Filters.Count
        $initialVmScope = $Session.GetVmScopeSnapshot()
        $initialRingCapacity = [PktMonApi]::ConfiguredRingCapacity
        $initialSessionState = [pscustomobject]@{
            CaptureType = $Session.CaptureType
            LogMode = $Session.LogMode
            EventFlags = $Session.EventFlags
            PacketSize = $Session.PacketSize
            FileSize = $Session.FileSize
            FileName = $Session.FileName
            CountersOnly = $Session.CountersOnly
            CaptureCleanupPending = $Session.CaptureCleanupPending
        }
        if ($Session.Handle -eq [IntPtr]::Zero) {
            throw "Session '$($Session.Name)' has a null handle. It may have been torn down."
        }
        if ($null -eq $Session.Pspkt) {
            throw "Session '$($Session.Name)' has no associated pspkt instance."
        }

        $managedCaptureRequested = -not (
            $PSBoundParameters.ContainsKey('WriteEtl') -and
            -not [string]::IsNullOrEmpty($WriteEtl)
        )
        if ($managedCaptureRequested) {
            $captureOwnerHandle = $Session.Handle
            $captureOwnershipAcquired = [PktMonApi]::TryBeginCapture($captureOwnerHandle)
            if (-not $captureOwnershipAcquired) {
                if ($createdSession) {
                    try {
                        Stop-Pspkt -Session $Session -Teardown
                    } catch {
                        throw "Another pspkt capture is already active in this PowerShell process. Cleanup failed: $($_.Exception.Message)"
                    }
                }
                throw "Another pspkt capture is already active in this PowerShell process."
            }
            $Session.CaptureCleanupPending = $true
        }

        try {
        # Parse IPAddress early so it can be combined with quick filters and VM MAC filters.
        $parsedIP = $null
        if ($PSBoundParameters.ContainsKey('IPAddress') -and -not [string]::IsNullOrEmpty($IPAddress)) {
            $parsedIP = [System.Net.IPAddress]::Parse($IPAddress)
        }

        # Resolve VM MAC list up front. When -VM / -VMName is supplied, every
        # quick filter and app-imply filter built below will be AND-combined
        # with the VM-NIC MAC list (one filter per (filter, MAC) pair), so all
        # capture is constrained to the VM's network data path. The resolved
        # list is also reused later to skip the standalone QF-VM-MAC-* filters
        # when quick filters already provide the scope.
        $vmScopingActive = $vmScopeRequested

        # Persist VM scoping on the session object so any subsequent Add-PspktFilter
        # calls (outside Start-Pspkt) also auto-MAC-stamp their filters.
        if ($vmScopingActive) {
            $Session.SetVmScope($vmLabel, $vmMacList)
        }

        $quickFilters = [System.Collections.ArrayList]::new()

        if ($ARP.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ARP' -EtherType 'ARP'))
        }

        if ($NDP.IsPresent -or $AA.IsPresent -or $AAv6.IsPresent) {
            # NDP uses ICMPv6 types 133-137. Filter on ICMPv6 protocol (58).
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-NDP' -EtherType 'IPv6' -TransportProtocol 'IPv6_ICMP'))
        }

        if ($DHCP.IsPresent -or $AA.IsPresent -or $AAv4.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCP-Client' -TransportProtocol 'UDP' -EtherType 'IPv4' -Port1 68))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCP-Server' -TransportProtocol 'UDP' -EtherType 'IPv4' -Port1 67))
        }

        if ($DHCPv6.IsPresent -or $AA.IsPresent -or $AAv6.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCPv6-Client' -TransportProtocol 'UDP' -EtherType 'IPv6' -Port1 546))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCPv6-Server' -TransportProtocol 'UDP' -EtherType 'IPv6' -Port1 547))
        }

        if ($DNS.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DNS-UDP' -TransportProtocol 'UDP' -Port1 53))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DNS-TCP' -TransportProtocol 'TCP' -Port1 53))
        } elseif ($dnsPredicateActive) {
            # Auto-add DNS port capture filters when a -Dns* predicate is set so
            # DNS traffic actually reaches the consumer where the predicate runs.
            # Per-port coverage check so combining with another unrelated filter
            # (e.g. -ARP, -Ping) still adds the DNS capture, while combining with
            # an explicit -DNS (handled above) doesn't double-add.
            if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -TransportProtocol 'UDP' -Port 53)) {
                $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DNS-UDP-AUTO' -TransportProtocol 'UDP' -Port1 53))
            }
            if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -TransportProtocol 'TCP' -Port 53)) {
                $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DNS-TCP-AUTO' -TransportProtocol 'TCP' -Port1 53))
            }
        }

        if ($DNSoverHTTPS.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DoH' -TransportProtocol 'TCP' -Port1 443))
        }

        if ($DNSoverTLS.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DoT' -TransportProtocol 'TCP' -Port1 853))
        }

        if ($SMB.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-SMB' -TransportProtocol 'TCP' -Port1 445))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-Kerberos' -TransportProtocol 'TCP' -Port1 88))
        }

        if ($SMBoverQUIC.IsPresent) {
            $soqPort = if ($PSBoundParameters.ContainsKey('SMBoverQuicAltPort')) { $SMBoverQuicAltPort } else { 443 }
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-SMBoverQUIC' -TransportProtocol 'UDP' -Port1 $soqPort))
        }

        if ($SSH.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-SSH' -TransportProtocol 'TCP' -Port1 22))
        }

        if ($RDP.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-RDP' -TransportProtocol 'TCP' -Port1 3389))
        }

        if ($RPC.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-RPC' -TransportProtocol 'TCP' -Port1 135))
        }

        if ($RCP.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-RCP-TCP' -TransportProtocol 'TCP' -Port1 3343))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-RCP-UDP' -TransportProtocol 'UDP' -Port1 3343))
        }

        if ($HTTP.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-HTTP' -TransportProtocol 'TCP' -Port1 80))
        }

        if ($HTTPS.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-HTTPS' -TransportProtocol 'TCP' -Port1 443))
        }

        if ($WinRM.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-WinRM' -TransportProtocol 'TCP' -Port1 5985))
        }

        if ($WinRMS.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-WinRMS' -TransportProtocol 'TCP' -Port1 5986))
        }

        if ($Ping.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv4' -EtherType 'IPv4' -TransportProtocol 'ICMP'))
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv6' -EtherType 'IPv6' -TransportProtocol 'IPv6_ICMP'))
        }

        if ($Ping4.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv4' -EtherType 'IPv4' -TransportProtocol 'ICMP'))
        }

        if ($Ping6.IsPresent) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv6' -EtherType 'IPv6' -TransportProtocol 'IPv6_ICMP'))
        }

        # Auto-imply HTTPS (TCP 443) for TLS predicates unless an existing capture
        # filter already covers TCP 443. Coverage-based suppression replaces the
        # earlier "no other filter at all" guard, so combining a TLS predicate
        # with an unrelated capture filter (e.g. -ARP, -Ping) no longer hides
        # the TLS traffic the predicate is supposed to evaluate.
        if ($tlsPredicateActive -and -not (Test-PspktQuickFilterCoverage -Filters $quickFilters -TransportProtocol 'TCP' -Port 443)) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-HTTPS-TLS' -TransportProtocol 'TCP' -Port1 443))
        }

        # Auto-imply HTTP (TCP 80) for HTTP predicates unless covered.
        if ($httpPredicateActive -and -not (Test-PspktQuickFilterCoverage -Filters $quickFilters -TransportProtocol 'TCP' -Port 80)) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-HTTP-AUTO' -TransportProtocol 'TCP' -Port1 80))
        }

        # Auto-imply DHCP quick filters per family, suppressed per port when an
        # existing filter already covers that port. -DhcpFamily narrows which
        # families get auto-implied; coverage is checked port-by-port.
        if ($dhcpPredicateActive) {
            if ($DhcpFamily -ne 'V6') {
                if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv4' -TransportProtocol 'UDP' -Port 68)) {
                    $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCP-CLIENT-AUTO' -TransportProtocol 'UDP' -EtherType 'IPv4' -Port1 68))
                }
                if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv4' -TransportProtocol 'UDP' -Port 67)) {
                    $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCP-SERVER-AUTO' -TransportProtocol 'UDP' -EtherType 'IPv4' -Port1 67))
                }
            }
            if ($DhcpFamily -ne 'V4') {
                if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv6' -TransportProtocol 'UDP' -Port 546)) {
                    $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCPv6-CLIENT-AUTO' -TransportProtocol 'UDP' -EtherType 'IPv6' -Port1 546))
                }
                if (-not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv6' -TransportProtocol 'UDP' -Port 547)) {
                    $null = $quickFilters.Add((New-PspktFilter -Name 'QF-DHCPv6-SERVER-AUTO' -TransportProtocol 'UDP' -EtherType 'IPv6' -Port1 547))
                }
            }
        }

        # Auto-imply SMB2 (TCP 445) for SMB2 predicates unless covered. Unlike
        # the built-in -SMB switch (which adds TCP 445 + Kerberos 88), the
        # auto-imply only adds TCP 445 - Kerberos packets wouldn't match an
        # SMB2 predicate anyway.
        if ($smbPredicateActive -and -not (Test-PspktQuickFilterCoverage -Filters $quickFilters -TransportProtocol 'TCP' -Port 445)) {
            $null = $quickFilters.Add((New-PspktFilter -Name 'QF-SMB2-AUTO' -TransportProtocol 'TCP' -Port1 445))
        }

        # Auto-imply ICMPv4 / ICMPv6 capture filters per family, suppressed
        # when an existing filter already covers that family (e.g. -Ping covers
        # both, -NDP covers ICMPv6).
        if ($icmpPredicateActive) {
            if ($icmpV4PredicateActive -and -not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv4' -TransportProtocol 'ICMP')) {
                $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv4-AUTO' -EtherType 'IPv4' -TransportProtocol 'ICMP'))
            }
            if ($icmpV6PredicateActive -and -not (Test-PspktQuickFilterCoverage -Filters $quickFilters -EtherType 'IPv6' -TransportProtocol 'IPv6_ICMP')) {
                $null = $quickFilters.Add((New-PspktFilter -Name 'QF-ICMPv6-AUTO' -EtherType 'IPv6' -TransportProtocol 'IPv6_ICMP'))
            }
        }

        if ($null -ne $parsedIP) {
            if ($quickFilters.Count -gt 0) {
                foreach ($qf in $quickFilters) {
                    $qf.SetIp1($parsedIP)
                }
            } else {
                $ipEtherType = if (
                    $parsedIP.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
                ) {
                    'IPv4'
                } else {
                    'IPv6'
                }
                $null = $quickFilters.Add(
                    (New-PspktFilter -Name "QF-IP-$IPAddress" -EtherType $ipEtherType -Ip1 $parsedIP)
                )
            }
        }

        if ($quickFilters.Count -gt 0) {
            @($quickFilters) | Add-PspktFilter -Session $Session
        }

        # Real-time is enabled when: no -WriteFile (default), or -WriteFile + quick filter, or -WriteFile + -RealTime.
        $hasWriteFile = $PSBoundParameters.ContainsKey('WriteFile') -and -not [string]::IsNullOrEmpty($WriteFile)
        $hasWriteEtl = $PSBoundParameters.ContainsKey('WriteEtl') -and -not [string]::IsNullOrEmpty($WriteEtl)
        $useRealTime = $true
        if ($hasWriteFile) {
            $useRealTime = $RealTime.IsPresent -or ($quickFilters.Count -gt 0)
        }

        # -WriteEtl cannot be combined with real-time capture (pktmon only allows one session).
        if ($hasWriteEtl) {
            if ($hasWriteFile) {
                throw "-WriteEtl cannot be used with -WriteFile. Use one or the other."
            }
            if ($RealTime.IsPresent) {
                throw "-WriteEtl cannot be used with -RealTime. ETL capture uses pktmon's native session."
            }
            $useRealTime = $false
        }

        # Auto-increase PacketSize for protocols that need more payload (e.g., DHCP options at
        # byte 240+; SMB2 Create filenames / TreeConnect paths + compounded commands). Only bump
        # if the user did not explicitly specify a PacketSize.
        if ($quickFilters.Count -gt 0 -and -not $PSBoundParameters.ContainsKey('PacketSize')) {
            $needsDHCP = $DHCP.IsPresent -or $DHCPv6.IsPresent -or $AA.IsPresent -or $AAv4.IsPresent -or $AAv6.IsPresent
            $qfFloor = 0
            if ($needsDHCP)     { $qfFloor = [Math]::Max($qfFloor, 590) }
            if ($DNS.IsPresent) { $qfFloor = [Math]::Max($qfFloor, 512) }
            # SMB2 Create/TreeConnect bodies can reach MAX_PATH (520 bytes) and compounded
            # commands push later fields further out; 1500 (MTU) covers the common case and
            # matches the SMB2 app-filter / Analysis floors.
            if ($SMB.IsPresent) { $qfFloor = [Math]::Max($qfFloor, 1500) }
            if ($qfFloor -gt 0 -and $Session.PacketSize -lt $qfFloor) {
                $previousQfSize = $Session.PacketSize
                $Session.PacketSize = $qfFloor
                # Warn only for the large SMB bump (the small DNS/DHCP bumps stay quiet).
                if ($SMB.IsPresent -and $qfFloor -eq 1500 -and -not $NoWarning.IsPresent) {
                    Write-Warning "SMB2 parsing benefits from a larger -PacketSize; auto-bumping from $previousQfSize to 1500 bytes (use -PacketSize 0 to capture full packets)."
                }
            }
        }

        # Analysis mode does just-in-time full parsing of the selected packet in its Details
        # box, so it needs more than the 128-byte default. Bump PacketSize to a 1600-byte floor
        # unless the user already asked for more, or for full packets (-PacketSize 0). 1600 (not
        # 1500) so a full standard-MTU Ethernet frame - 1514 bytes for a 1500-byte IP packet, up
        # to 1518 with a VLAN tag - is captured in full, which cross-segment TLS reassembly
        # requires (a truncated MSS segment can't be reassembled).
        if ($ParsingLevel -eq [PspktParsingLevel]::Analysis -and $Session.PacketSize -ne 0 -and $Session.PacketSize -lt 1600) {
            $previousAnalysisSize = $Session.PacketSize
            $Session.PacketSize = 1600
            if (-not $NoWarning.IsPresent) {
                Write-Warning "Analysis mode benefits from a larger -PacketSize; auto-bumping from $previousAnalysisSize to 1600 bytes (use -PacketSize 0 to capture full packets)."
            }
        }

        # -AutoSave / -NoSave act on the Analysis retention buffer, so they only take effect in
        # Analysis mode; warn (and ignore) if used with any other parsing level.
        if (($AutoSave.IsPresent -or $NoSave.IsPresent) -and $ParsingLevel -ne [PspktParsingLevel]::Analysis) {
            if (-not $NoWarning.IsPresent) {
                Write-Warning "-AutoSave / -NoSave apply to Analysis mode only (-ParsingLevel Analysis); ignoring them for this capture."
            }
        }

        $hasValidStream = $false
        $needsRealtimeStream = $useRealTime -or $hasWriteFile
        if ($needsRealtimeStream) {
            foreach ($existingStream in @($Session.OutputStream)) {
                if ($null -ne $existingStream -and $existingStream.Handle -ne [IntPtr]::Zero) {
                    $hasValidStream = $true
                    break
                }
            }

            if (-not $hasValidStream) {
                $streamTruncation = $TruncationSize
                if ($streamTruncation -eq 0 -and $Session.PacketSize -gt 0) {
                    $streamTruncation = [uint16][Math]::Min($Session.PacketSize, 65535)
                } elseif ($streamTruncation -eq 0) {
                    $streamTruncation = [uint16]65535
                }

                $effectiveBufferMultiplier = Get-PspktBufferLevelMultiplier -BaseMultiplier $BufferSizeMultiplier -Level $BufferLevel

                $baseRingCap = 1048576
                $targetRingCap = if ($useRealTime) {
                    [long]$baseRingCap * [long]$effectiveBufferMultiplier
                } else {
                    [long]1024
                }
                if ($useRealTime -and $targetRingCap -lt $baseRingCap) { $targetRingCap = $baseRingCap }
                if ($targetRingCap -gt 67108864) { $targetRingCap = 67108864 } # cap at 64M entries
                $targetRingCap = [int]$targetRingCap
                $appliedRingCap = [PktMonApi]::ConfigureRingBuffer($targetRingCap)
                Write-Verbose "Ring buffer capacity: $appliedRingCap entries (multiplier=$effectiveBufferMultiplier, level=$BufferLevel)"

                $createdStream = $Session.Pspkt.CreateRealtimeStream($effectiveBufferMultiplier, $streamTruncation)
                $attachCompleted = $false
                $attachError = $null
                $attachCleanupError = $null
                try {
                    $Session.AttachOutputToSession($createdStream)
                    $attachCompleted = $true
                } catch {
                    $attachError = $_
                } finally {
                    if (-not $attachCompleted) {
                        try {
                            $Session.Pspkt.PacketMonitorCloseRealtimeStream($createdStream)
                        } catch {
                            $attachCleanupError = $_
                        }
                    }
                }
                if ($null -ne $attachError) {
                    $cleanupMessages = [System.Collections.ArrayList]::new()
                    if ($null -ne $attachCleanupError) {
                        $null = $cleanupMessages.Add($attachCleanupError.Exception.Message)
                    }
                    if ($cleanupMessages.Count -gt 0) {
                        throw "$($attachError.Exception.Message) Cleanup failed: $($cleanupMessages -join '; ')"
                    }
                    throw $attachError
                }
            }
        }

        # Only applies when the session has no components already added.
        if ($Session.Components.Count -eq 0) {
            $componentsToAdd = $null

            $isVmBranch = $PSBoundParameters.ContainsKey('VM') -or ($PSBoundParameters.ContainsKey('VMName') -and -not [string]::IsNullOrEmpty($VMName))

            if ($isVmBranch) {
                # Resolve the user-facing label up front so error/warning
                # messages name the right VM.
                $vmLabel = if ($PSBoundParameters.ContainsKey('VM')) { "$($VM.Name)" } else { $VMName }

                # Primary path: ask Get-PspktComponent for live vmNIC + data-
                # path components. This goes through pktmon and only finds
                # components for VMs whose vmNICs are currently bound to a
                # vmSwitch (typically Running / Starting / Paused VMs).
                if ($PSBoundParameters.ContainsKey('VM')) {
                    $componentsToAdd = Get-PspktComponent -VM $VM
                } else {
                    $componentsToAdd = Get-PspktComponent -VMName $VMName
                }

                # OFF / Saved VM fallback. pktmon does not enumerate vmNICs
                # whose VM is in an Off / Saved state (the NDIS filter isn't
                # attached), so Get-PspktComponent returns nothing. When we
                # *do* have a MAC list for the VM (from the Hyper-V cmdlets
                # in Get-PspktVMMacList, which work in any power state), we
                # can still capture by attaching to the parent NIC
                # components and letting the AND-combined MAC filter scope
                # the capture. As soon as the VM starts and its traffic
                # appears on the host NIC, the filter matches.
                if ($null -eq $componentsToAdd -or @($componentsToAdd).Count -eq 0) {
                    if (-not $NoWarning.IsPresent) {
                        Write-Warning "VM '$vmLabel' has no live pktmon vmNIC components (VM is Off / Saved?). Falling back to host NIC components; capture starts matching as soon as VM traffic appears on the wire."
                    }
                    $componentsToAdd = $Session.Pspkt.EnumPktmonDataSources($true, 1)
                }

            } elseif ($Component.Count -eq 1 -and $Component[0] -eq 'NICs') {
                $componentsToAdd = $Session.Pspkt.EnumPktmonDataSources($true, 1)
            } elseif ($Component.Count -eq 1 -and $Component[0] -eq 'All') {
                $allSources = $Session.Pspkt.EnumPktmonDataSources($true, 0)
                $nicSources = $Session.Pspkt.EnumPktmonDataSources($true, 1)
                $componentsToAdd = [System.Collections.ArrayList]::new()
                if ($null -ne $nicSources) { $null = $componentsToAdd.AddRange($nicSources) }
                if ($null -ne $allSources) { $null = $componentsToAdd.AddRange($allSources) }
            } else {
                $allSources = $Session.Pspkt.EnumPktmonDataSources($true, 0)
                $nicSources = $Session.Pspkt.EnumPktmonDataSources($true, 1)
                $all = [System.Collections.ArrayList]::new()
                if ($null -ne $nicSources) { $null = $all.AddRange($nicSources) }
                if ($null -ne $allSources) { $null = $all.AddRange($allSources) }

                [int[]]$ids = @()
                foreach ($c in $Component) {
                    $parsed = 0
                    if ([int]::TryParse($c, [ref]$parsed)) {
                        $ids += $parsed
                    } else {
                        if (-not $NoWarning.IsPresent) {
                            Write-Warning "Ignoring non-numeric component value: '$c'"
                        }
                    }
                }

                $componentsToAdd = $all | Where-Object { $_.Id -in $ids }
            }

            if ($null -ne $componentsToAdd) {
                foreach ($comp in $componentsToAdd) {
                    if ($null -ne $comp) {
                        $Session.AddSingleDataSourceToSession($comp)
                    }
                }
            }
            Write-Verbose "Total components added to session: $($Session.Components.Count)"
        }

        # Real-time blocking read loop. Ctrl+C triggers the finally block for cleanup.
        $packetCount = 0
        $droppedCount = 0
        [PktMonApi]::ClearPacketBuffer()
        [PktMonApi]::ResetDroppedCount()
        [PktMonApi]::ClearSeenComponentIds()
        [PktMonApi]::InitTimestampBaseline()
        $parserModule = $script:PspktParserModule
        & $parserModule { Reset-PspktLineCounter }

        Set-PspktDetailLevel -Level ([int]$ParsingLevel)
        Set-PspktDetailSpacing -Enabled ($ParsingLevel -ge [PspktParsingLevel]::Detailed -and $Spaced.IsPresent)
        Set-PspktShowTimestamp -Enabled $Timestamp.IsPresent

        # Always clear first so a predicate left over from a prior capture in the
        # same PS session can't silently filter this one.
        [PacketLineFormatter]::ClearAppPredicates()
        [PacketLineFormatter]::SetIcmpDisplayFilter($false, $false)
        # Clear the SMB2 TID/FID name tables so discovered tree/file names from a prior
        # capture in the same PS session never leak into this one.
        [Smb2Parser]::ResetState()
        # Clear any in-progress TLS handshake reassembly from a prior capture.
        [TlsParser]::ResetReassembly()
        if ($dnsPredicateActive) {
            $dnsPredicate = [DnsAppPredicate]::new()

            if ($PSBoundParameters.ContainsKey('DnsName') -and $DnsName) {
                # Combine multiple regex patterns with OR. Each pattern is wrapped
                # in a non-capturing group so user alternation operators don't
                # change semantics. Compile once for the lifetime of the capture.
                $combined = ($DnsName | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                             [System.Text.RegularExpressions.RegexOptions]::Compiled
                $dnsPredicate.QNameRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('DnsType') -and $DnsType) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($t in $DnsType) {
                    $null = $resolved.Add((Resolve-PspktDnsType -Value $t))
                }
                $dnsPredicate.QTypes = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('DnsRcode') -and $DnsRcode) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($r in $DnsRcode) {
                    $null = $resolved.Add((Resolve-PspktDnsRcode -Value $r))
                }
                $dnsPredicate.Rcodes = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('DnsId') -and $DnsId) {
                $dnsPredicate.TxIds = [int[]]$DnsId
            }

            switch ($DnsQR) {
                'Query'    { $dnsPredicate.Qr = 0 }
                'Response' { $dnsPredicate.Qr = 1 }
                default    { $dnsPredicate.Qr = -1 }
            }

            $dnsPredicate.MatchTruncated = $DnsMatchTruncated.IsPresent

            [PacketLineFormatter]::SetDnsPredicate($dnsPredicate)
            Write-Verbose "DNS predicate active: QName='$($dnsPredicate.QNameRegex)'; QTypes=$($dnsPredicate.QTypes -join ','); Rcodes=$($dnsPredicate.Rcodes -join ','); TxIds=$($dnsPredicate.TxIds -join ','); Qr=$($dnsPredicate.Qr); MatchTruncated=$($dnsPredicate.MatchTruncated)"
        }

        if ($tlsPredicateActive) {
            $tlsPredicate = [TlsAppPredicate]::new()

            if ($PSBoundParameters.ContainsKey('TlsSni') -and $TlsSni) {
                $combined = ($TlsSni | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                             [System.Text.RegularExpressions.RegexOptions]::Compiled
                $tlsPredicate.SniRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('TlsVersion') -and $TlsVersion) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($v in $TlsVersion) {
                    $null = $resolved.Add((Resolve-PspktTlsVersion -Value $v))
                }
                $tlsPredicate.Versions = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('TlsContentType') -and $TlsContentType) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($t in $TlsContentType) {
                    $null = $resolved.Add((Resolve-PspktTlsContentType -Value $t))
                }
                $tlsPredicate.ContentTypes = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('TlsHandshakeType') -and $TlsHandshakeType) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($t in $TlsHandshakeType) {
                    $null = $resolved.Add((Resolve-PspktTlsHandshakeType -Value $t))
                }
                $tlsPredicate.HandshakeTypes = $resolved.ToArray()
            }

            $tlsPredicate.MatchTruncated = $TlsMatchTruncated.IsPresent

            [PacketLineFormatter]::SetTlsPredicate($tlsPredicate)
            Write-Verbose "TLS predicate active: Sni='$($tlsPredicate.SniRegex)'; Versions=$($tlsPredicate.Versions -join ','); ContentTypes=$($tlsPredicate.ContentTypes -join ','); HandshakeTypes=$($tlsPredicate.HandshakeTypes -join ','); MatchTruncated=$($tlsPredicate.MatchTruncated)"
        }

        if ($httpPredicateActive) {
            $httpPredicate = [HttpAppPredicate]::new()

            if ($PSBoundParameters.ContainsKey('HttpMethod') -and $HttpMethod) {
                $resolved = [System.Collections.Generic.List[string]]::new()
                foreach ($m in $HttpMethod) {
                    $null = $resolved.Add((Resolve-PspktHttpMethod -Value $m))
                }
                $httpPredicate.Methods = $resolved.ToArray()
            }

            $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                         [System.Text.RegularExpressions.RegexOptions]::Compiled

            if ($PSBoundParameters.ContainsKey('HttpPath') -and $HttpPath) {
                $combined = ($HttpPath | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $httpPredicate.PathRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('HttpHost') -and $HttpHost) {
                $combined = ($HttpHost | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $httpPredicate.HostRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('HttpContentType') -and $HttpContentType) {
                $combined = ($HttpContentType | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $httpPredicate.ContentTypeRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('HttpStatus') -and $HttpStatus) {
                $codes   = [System.Collections.Generic.List[int]]::new()
                $classes = [System.Collections.Generic.List[int]]::new()
                foreach ($s in $HttpStatus) {
                    $r = Resolve-PspktHttpStatus -Value $s
                    if ($r.Code -ne 0)  { $null = $codes.Add($r.Code) }
                    if ($r.Class -ne 0) { $null = $classes.Add($r.Class) }
                }
                if ($codes.Count   -gt 0) { $httpPredicate.StatusCodes   = $codes.ToArray() }
                if ($classes.Count -gt 0) { $httpPredicate.StatusClasses = $classes.ToArray() }
            }

            $httpPredicate.MatchTruncated = $HttpMatchTruncated.IsPresent

            [PacketLineFormatter]::SetHttpPredicate($httpPredicate)
            Write-Verbose "HTTP predicate active: Methods=$($httpPredicate.Methods -join ','); Path='$($httpPredicate.PathRegex)'; Host='$($httpPredicate.HostRegex)'; ContentType='$($httpPredicate.ContentTypeRegex)'; StatusCodes=$($httpPredicate.StatusCodes -join ','); StatusClasses=$($httpPredicate.StatusClasses -join ','); MatchTruncated=$($httpPredicate.MatchTruncated)"
        }

        if ($dhcpPredicateActive) {
            $dhcpPredicate = [DhcpAppPredicate]::new()

            switch ($DhcpFamily) {
                'V4'    { $dhcpPredicate.Family = 4 }
                'V6'    { $dhcpPredicate.Family = 6 }
                default { $dhcpPredicate.Family = 0 }
            }

            if ($PSBoundParameters.ContainsKey('DhcpMessageType') -and $DhcpMessageType) {
                $v4 = [System.Collections.Generic.List[int]]::new()
                $v6 = [System.Collections.Generic.List[int]]::new()
                foreach ($m in $DhcpMessageType) {
                    $r = Resolve-PspktDhcpMessageType -Value $m
                    if ($null -ne $r.V4) { $null = $v4.Add([int]$r.V4) }
                    if ($null -ne $r.V6) { $null = $v6.Add([int]$r.V6) }
                }
                if ($v4.Count -gt 0) { $dhcpPredicate.V4MessageTypes = $v4.ToArray() }
                if ($v6.Count -gt 0) { $dhcpPredicate.V6MessageTypes = $v6.ToArray() }
            }

            if ($PSBoundParameters.ContainsKey('DhcpClientMac') -and $DhcpClientMac) {
                $combined = ($DhcpClientMac | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                             [System.Text.RegularExpressions.RegexOptions]::Compiled
                $dhcpPredicate.ClientMacRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            $dhcpPredicate.MatchTruncated = $DhcpMatchTruncated.IsPresent

            [PacketLineFormatter]::SetDhcpPredicate($dhcpPredicate)
            Write-Verbose "DHCP predicate active: Family=$($dhcpPredicate.Family); V4MessageTypes=$($dhcpPredicate.V4MessageTypes -join ','); V6MessageTypes=$($dhcpPredicate.V6MessageTypes -join ','); ClientMac='$($dhcpPredicate.ClientMacRegex)'; MatchTruncated=$($dhcpPredicate.MatchTruncated)"
        }

        if ($smbPredicateActive) {
            $smbPredicate = [Smb2AppPredicate]::new()

            switch ($SmbDirection) {
                'Request'  { $smbPredicate.Direction = 0 }
                'Response' { $smbPredicate.Direction = 1 }
                default    { $smbPredicate.Direction = -1 }
            }

            if ($PSBoundParameters.ContainsKey('SmbCommand') -and $SmbCommand) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($c in $SmbCommand) {
                    $null = $resolved.Add((Resolve-PspktSmb2Command -Value $c))
                }
                $smbPredicate.Commands = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('SmbStatus') -and $SmbStatus) {
                $codes   = [System.Collections.Generic.List[uint32]]::new()
                $classes = [System.Collections.Generic.List[int]]::new()
                foreach ($s in $SmbStatus) {
                    $r = Resolve-PspktSmb2Status -Value $s
                    if ($r.Class -ge 0) { $null = $classes.Add([int]$r.Class) }
                    else                { $null = $codes.Add([uint32]$r.Code)  }
                }
                if ($codes.Count   -gt 0) { $smbPredicate.StatusCodes   = $codes.ToArray() }
                if ($classes.Count -gt 0) { $smbPredicate.StatusClasses = $classes.ToArray() }
            }

            $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                         [System.Text.RegularExpressions.RegexOptions]::Compiled

            if ($PSBoundParameters.ContainsKey('SmbFilename') -and $SmbFilename) {
                $combined = ($SmbFilename | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $smbPredicate.FilenameRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            if ($PSBoundParameters.ContainsKey('SmbTreePath') -and $SmbTreePath) {
                $combined = ($SmbTreePath | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $smbPredicate.TreePathRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            $smbPredicate.MatchEncrypted = $SmbMatchEncrypted.IsPresent
            $smbPredicate.MatchTruncated = $SmbMatchTruncated.IsPresent

            [PacketLineFormatter]::SetSmb2Predicate($smbPredicate)
            Write-Verbose "SMB2 predicate active: Direction=$($smbPredicate.Direction); Commands=$($smbPredicate.Commands -join ','); StatusCodes=$($smbPredicate.StatusCodes -join ','); StatusClasses=$($smbPredicate.StatusClasses -join ','); Filename='$($smbPredicate.FilenameRegex)'; TreePath='$($smbPredicate.TreePathRegex)'; MatchEncrypted=$($smbPredicate.MatchEncrypted); MatchTruncated=$($smbPredicate.MatchTruncated)"
        }

        if ($icmpPredicateActive) {
            $icmpPredicate = [IcmpAppPredicate]::new()

            if ($PSBoundParameters.ContainsKey('IcmpType') -and $IcmpType) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($t in $IcmpType) {
                    $null = $resolved.Add((Resolve-PspktIcmp4Type -Value $t))
                }
                $icmpPredicate.V4Types = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('Icmpv6Type') -and $Icmpv6Type) {
                $resolved = [System.Collections.Generic.List[int]]::new()
                foreach ($t in $Icmpv6Type) {
                    $null = $resolved.Add((Resolve-PspktIcmpv6Type -Value $t))
                }
                $icmpPredicate.V6Types = $resolved.ToArray()
            }

            if ($PSBoundParameters.ContainsKey('Icmpv6NdpTarget') -and $Icmpv6NdpTarget) {
                $combined = ($Icmpv6NdpTarget | ForEach-Object { '(?:' + $_ + ')' }) -join '|'
                $regexOpts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
                             [System.Text.RegularExpressions.RegexOptions]::Compiled
                $icmpPredicate.NdpTargetRegex = [System.Text.RegularExpressions.Regex]::new($combined, $regexOpts)
            }

            [PacketLineFormatter]::SetIcmpPredicate($icmpPredicate)
            Write-Verbose "ICMP predicate active: V4Types=$($icmpPredicate.V4Types -join ','); V6Types=$($icmpPredicate.V6Types -join ','); NdpTarget='$($icmpPredicate.NdpTargetRegex)'"
        }

        try {
            $components = Get-PspktComponent
            Register-PspktComponentMap -Components $components
        } catch {
            Write-Verbose "Could not enumerate components: $_"
        }

        if ($PSBoundParameters.ContainsKey('WriteFile') -and -not [string]::IsNullOrEmpty($WriteFile)) {
            $pcapngPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteFile)
            if (-not $pcapngPath.EndsWith('.pcapng', [StringComparison]::OrdinalIgnoreCase)) {
                $pcapngPath = $pcapngPath + '.pcapng'
            }

            $pcapngWriter = [PcapngWriter]::new()

            if ($null -ne $components) {
                foreach ($comp in $components) {
                    if ($null -ne $comp.Id) {
                        $pcapngWriter.RegisterComponent([int]$comp.Id, $comp.Name, $comp.Group, [int]$comp.ParentId)
                        if ($null -ne $comp.SecondaryId -and [int]$comp.SecondaryId -ne [int]$comp.Id) {
                            $pcapngWriter.RegisterComponent([int]$comp.SecondaryId, $comp.Name, $comp.Group, [int]$comp.ParentId)
                        }
                    }
                }
            }

            # Always run the pcapng writer in async (writer thread) mode so file I/O never
            # blocks the pktmon callback. -FlushDisk controls flush frequency only:
            # true = Flush() after every batch (durability), false = flush only on stop (throughput).
            # -FileSize (MiB) + -NumFiles control circular rotation.
            $useAsync = $true
            $ringCap = 65536
            # FileSize parameter is in MiB; convert to bytes. NumFiles > 1 enables rotation.
            [long]$maxBytes = if ($NumFiles -gt 1) { [long]$FileSize * 1MB } else { 0 }
            $pcapngWriter.Start($pcapngPath, $useAsync, $ringCap, $FlushDisk.IsPresent, $maxBytes, [int]$NumFiles)

            $Session.CaptureFileWriter = $pcapngWriter
            [PktMonApi]::FileWriter = $pcapngWriter

            if ($FlushDisk.IsPresent) { $modeLabel = "FlushDisk" } else { $modeLabel = "WriteOnStop" }
            $rotInfo = if ($NumFiles -gt 1) { " [rotation: $NumFiles x $($FileSize)MiB]" } else { '' }
            Write-Host "File writer started: $pcapngPath ($modeLabel)$rotInfo" -ForegroundColor DarkCyan
        }

        try {
            [PktMonApi]::SetConsoleCaptureEnabled($useRealTime)
            $sessionActivationAttempted = $true
            $Session.SetSessionActive($true)
            [PktMonApi]::SetCaptureActive($true)
        }
        catch {
            $activationError = $_
            $activationCleanupErrors = [System.Collections.ArrayList]::new()
            if ($null -ne $pcapngWriter) {
                try {
                    if ([object]::ReferenceEquals([PktMonApi]::FileWriter, $pcapngWriter)) {
                        [PktMonApi]::FileWriter = $null
                    }
                    $pcapngWriter.Stop()
                    $Session.CaptureFileWriter = $null
                } catch {
                    $null = $activationCleanupErrors.Add($_.Exception.Message)
                }
            }
            if ($null -ne $createdStream -and $createdStream.Handle -ne [IntPtr]::Zero) {
                try {
                    $Session.Pspkt.PacketMonitorCloseRealtimeStream($createdStream)
                } catch {
                    $null = $activationCleanupErrors.Add($_.Exception.Message)
                }
            }
            if ($activationCleanupErrors.Count -gt 0) {
                throw "$($activationError.Exception.Message) Cleanup failed: $($activationCleanupErrors -join '; ')"
            }
            throw $activationError
        }

        # The real-time consumer loop writes formatted output directly via
        # [Console]::Write, bypassing PowerShell's normal output pipeline. That
        # bypass means the packet line's Unicode characters (component prefix
        # arrows, box-drawing, etc.) are encoded using [Console]::OutputEncoding
        # - which on many Windows Powershell 5.1 hosts defaults to a legacy OEM
        # codepage that can't represent those characters, causing them to print
        # as '?' or vanish. Force UTF-8 for the duration of the capture and
        # restore the previous encoding in the finally block below. Wrapped in
        # try/catch because the setter throws when stdout is redirected/piped
        # (no console to reconfigure) - in that case leave encoding untouched.
        $originalOutputEncoding = $null
        try {
            $originalOutputEncoding = [Console]::OutputEncoding
            if ($originalOutputEncoding.CodePage -ne [System.Text.Encoding]::UTF8.CodePage) {
                [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            } else {
                $originalOutputEncoding = $null
            }
        } catch {
            $originalOutputEncoding = $null
            Write-Verbose "Could not set console output encoding to UTF-8: $_"
        }

        # All setup warnings have now been collected (when Analysis). Restore the real
        # Write-Warning so the capture loop and cleanup warn to the console normally - this
        # runs on every branch (Analysis, standard real-time, ETL), so the proxy never leaks
        # past setup even when -pl Analysis is combined with a non-TUI path like -WriteEtl.
        if ($analysisWarningCapture) { Remove-Item -Path function:Write-Warning -ErrorAction SilentlyContinue }

        $filterModule = $script:PspktFilterModule
        $resolveEnumValue = {
            param($enumType, $value)
            & $filterModule {
                param($targetEnumType, $targetValue)
                Resolve-PspktEnumValue -EnumType $targetEnumType -Value $targetValue
            } $enumType $value
        }

        try {
          if ($useRealTime -and ($ParsingLevel -eq [PspktParsingLevel]::Analysis)) {
            & $parserModule { $script:ComponentRefreshLocked = $true }

            # Resolve drop-trigger values (mirrors the standard real-time branch).
            [int]$aPauseLoc = 0; [int]$aPauseReason = 0; [int]$aStopLoc = 0; [int]$aStopReason = 0
            if ($PSBoundParameters.ContainsKey('PauseOnLocation') -and $PauseOnLocation) {
                $aPauseLoc = [int](& $resolveEnumValue ([PKTMON_DROP_LOCATION]) $PauseOnLocation)
            }
            if ($PSBoundParameters.ContainsKey('PauseOnReason') -and $PauseOnReason) {
                $aPauseReason = [int](& $resolveEnumValue ([PKTMON_DROP_REASON]) $PauseOnReason)
            }
            if ($PSBoundParameters.ContainsKey('StopOnLocation') -and $StopOnLocation) {
                $aStopLoc = [int](& $resolveEnumValue ([PKTMON_DROP_LOCATION]) $StopOnLocation)
            }
            if ($PSBoundParameters.ContainsKey('StopOnReason') -and $StopOnReason) {
                $aStopReason = [int](& $resolveEnumValue ([PKTMON_DROP_REASON]) $StopOnReason)
            }

            [PacketLineFormatter]::SetDropTriggers(
                $StopOnDrop.IsPresent, $PauseOnDrop.IsPresent,
                $aStopReason, $aStopLoc, $aPauseReason, $aPauseLoc)
            $icmpEchoOnly = $Ping.IsPresent -or $Ping4.IsPresent -or $Ping6.IsPresent
            $icmpNdpOnly  = $NDP.IsPresent -or $AA.IsPresent -or $AAv6.IsPresent
            [PacketLineFormatter]::SetIcmpDisplayFilter($icmpEchoOnly, $icmpNdpOnly)

            # Build the quick-filter tag for the auto-save / save-on-exit file name from the
            # user-facing quick-filter switches that were specified (falls back to 'all').
            $qfSwitchNames = @('ARP','NDP','AA','AAv4','AAv6','DHCP','DHCPv6','DNS','DNSoverHTTPS',
                'DNSoverTLS','SMB','SMBoverQUIC','SSH','RDP','RPC','RCP','HTTP','HTTPS','WinRM',
                'WinRMS','Ping','Ping4','Ping6')
            $activeQf = foreach ($qn in $qfSwitchNames) {
                if ($PSBoundParameters.ContainsKey($qn) -and $PSBoundParameters[$qn]) { $qn }
            }
            $autoSaveTag = if ($activeQf) { ($activeQf -join '-') } else { 'all' }

            # Hand the setup warnings collected before the TUI took over to the loop so they
            # appear in the in-TUI warning panel (the Write-Warning proxy was already restored
            # above, before this dispatch, so cleanup warns to the console normally).
            $analysisResult = Invoke-PspktAnalysisLoop -Session $Session -PollingIntervalMs $PollingIntervalMs -InitialWarnings $analysisPendingWarnings.ToArray() -AutoSave:$AutoSave -NoSave:$NoSave -AutoSaveTag $autoSaveTag
            $packetCount += $analysisResult.PacketCount
            $droppedCount += $analysisResult.DroppedCount
            if (-not [string]::IsNullOrEmpty($analysisResult.SaveResult)) {
                Write-Host $analysisResult.SaveResult -ForegroundColor DarkCyan
            }
          }
          elseif ($useRealTime) {
            $pauseEnabled = $Pause.IsPresent -or $PauseOnDrop.IsPresent -or
                $PSBoundParameters.ContainsKey('PauseOnLocation') -or
                $PSBoundParameters.ContainsKey('PauseOnReason') -or
                $StopOnDrop.IsPresent -or
                $PSBoundParameters.ContainsKey('StopOnLocation') -or
                $PSBoundParameters.ContainsKey('StopOnReason')

            # Resolve trigger values at capture start for fast comparison in loop.
            [int]$pauseLocValue = 0
            [int]$pauseReasonValue = 0
            [int]$stopLocValue = 0
            [int]$stopReasonValue = 0
            if ($PSBoundParameters.ContainsKey('PauseOnLocation') -and $PauseOnLocation) {
                $pauseLocValue = [int](& $resolveEnumValue ([PKTMON_DROP_LOCATION]) $PauseOnLocation)
            }
            if ($PSBoundParameters.ContainsKey('PauseOnReason') -and $PauseOnReason) {
                $pauseReasonValue = [int](& $resolveEnumValue ([PKTMON_DROP_REASON]) $PauseOnReason)
            }
            if ($PSBoundParameters.ContainsKey('StopOnLocation') -and $StopOnLocation) {
                $stopLocValue = [int](& $resolveEnumValue ([PKTMON_DROP_LOCATION]) $StopOnLocation)
            }
            if ($PSBoundParameters.ContainsKey('StopOnReason') -and $StopOnReason) {
                $stopReasonValue = [int](& $resolveEnumValue ([PKTMON_DROP_REASON]) $StopOnReason)
            }

            $pauseHint = if ($pauseEnabled -and $Pause.IsPresent) { " Press 'p' to pause." } else { '' }
            Write-Host "Capturing packets in real-time. Press Ctrl+C to stop...$pauseHint" -ForegroundColor Cyan
            Write-Host (Get-PspktCaptureHeader)
            # Lock component refresh during capture to prevent stalling the consumer.
            & $parserModule { $script:ComponentRefreshLocked = $true }
            $stream = $Session.OutputStream[0]
            $paused = $false
            $stopRequested = $false

            # Drop triggers are handled in C# FormatBatch.
            $useBulkFormat = $true
            $bulkLineCounter = 0

            [PacketLineFormatter]::SetDropTriggers(
                $StopOnDrop.IsPresent,
                $PauseOnDrop.IsPresent,
                $stopReasonValue,
                $stopLocValue,
                $pauseReasonValue,
                $pauseLocValue
            )

            # StopDelay support: when a stop trigger fires we record a deadline and let
            # capture continue normally until it expires. Console + pcapng writer keep
            # running because both run on their own threads and the consumer loop continues
            # to drain/format. We disable further stop triggers in C# so they don't reset
            # the deadline (pause triggers stay active).
            $stopDelayMs = [int]$StopDelay
            $stopDelayActive = $false
            $stopDelayWatch = [System.Diagnostics.Stopwatch]::new()

            # Configure ICMP display filter. pktmon driver filters can't constrain on ICMP type,
            # so -Ping (echo only) and -NDP (types 133-137 only) are enforced at display time.
            $icmpEchoOnly = $Ping.IsPresent -or $Ping4.IsPresent -or $Ping6.IsPresent
            $icmpNdpOnly  = $NDP.IsPresent -or $AA.IsPresent -or $AAv6.IsPresent
            [PacketLineFormatter]::SetIcmpDisplayFilter($icmpEchoOnly, $icmpNdpOnly)

            # Mark capture active so the C# ring buffer wakes its waiter on stop.
            [PktMonApi]::SetCaptureActive($true)
            [PktMonApi]::SetConsumerActive($true)

            while ($Session.Active -and -not $stopRequested) {
                if ($pauseEnabled -and [Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    $ch = [char]::ToLower($key.KeyChar)
                    if (-not $paused -and $ch -eq 'p' -and $Pause.IsPresent) {
                        $paused = $true
                        # Drain remaining ring buffer before showing pause message.
                        $drainCount = $Session.DrainAllRawPackets()
                        if ($drainCount -gt 0) {
                            try {
                                $result = [PacketLineFormatter]::WriteBatch($stream.PacketBuffer, $drainCount, $bulkLineCounter)
                                if ($null -ne $result) {
                                    $bulkLineCounter = $result.LineCounter
                                    $packetCount += $result.PacketCount
                                    $droppedCount += $result.DroppedCount
                                    # Output was written straight to the console by WriteBatch.
                                }
                            } finally {
                                [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $drainCount)
                            }
                        }
                        Write-Host "=====  Real-time mode is Paused. Press 'r' to resume or 'q' to quit... =====" -ForegroundColor Yellow
                        continue
                    }
                    if ($paused -and $ch -eq 'r') {
                        $paused = $false
                        Write-Host "  Resumed." -ForegroundColor Green
                        continue
                    }
                    if ($paused -and $ch -eq 'q') {
                        $stopRequested = $true
                        continue
                    }
                }

                if ($paused) {
                    $discarded = $Session.DrainAllRawPackets()
                    if ($discarded -gt 0) {
                        # Return pooled buffers even on discard to prevent pool leak.
                        [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $discarded)
                    } else {
                        # Use the signaled wait (wakes on next packet or timeout).
                        $null = [PktMonApi]::WaitForPackets($PollingIntervalMs)
                    }
                    continue
                }

                # Drop triggers are checked in C# and reported via TriggerAction.
                $pktCount = $Session.DrainAllRawPackets()
                if ($pktCount -gt 0) {
                    try {
                        $result = [PacketLineFormatter]::WriteBatch($stream.PacketBuffer, $pktCount, $bulkLineCounter)
                        if ($null -ne $result) {
                            $bulkLineCounter = $result.LineCounter
                            $packetCount += $result.PacketCount
                            $droppedCount += $result.DroppedCount
                            # Output was written straight to the console by WriteBatch (no LOH string).

                            if ($result.TriggerAction -eq 2) {
                                if ($stopDelayMs -gt 0 -and -not $stopDelayActive) {
                                    # Stop trigger fired with -StopDelay set - keep capturing.
                                    # Disable further stop triggers in C# so the same packet
                                    # type doesn't restart the deadline; pause triggers stay.
                                    [PacketLineFormatter]::SetDropTriggers(
                                        $false,
                                        $PauseOnDrop.IsPresent,
                                        0,
                                        0,
                                        $pauseReasonValue,
                                        $pauseLocValue
                                    )
                                    $stopDelayWatch.Restart()
                                    $stopDelayActive = $true
                                    Write-Host "Stop trigger fired; continuing capture for $stopDelayMs ms before stopping..." -ForegroundColor Yellow
                                } elseif (-not $stopDelayActive) {
                                    # No StopDelay - original behavior, stop immediately.
                                    $stopRequested = $true
                                }
                                # If $stopDelayActive is already true, ignore further stop triggers
                                # (the deadline check below will end the capture when it expires).
                            } elseif ($result.TriggerAction -eq 1 -and -not $paused) {
                                # Pause trigger fired - drain remaining and enter pause.
                                $paused = $true
                                $drainCount = $Session.DrainAllRawPackets()
                                if ($drainCount -gt 0) {
                                    try {
                                        $drainResult = [PacketLineFormatter]::WriteBatch($stream.PacketBuffer, $drainCount, $bulkLineCounter)
                                        if ($null -ne $drainResult) {
                                            $bulkLineCounter = $drainResult.LineCounter
                                            $packetCount += $drainResult.PacketCount
                                            $droppedCount += $drainResult.DroppedCount
                                            # Output was written straight to the console by WriteBatch.
                                        }
                                    } finally {
                                        [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $drainCount)
                                    }
                                }
                                Write-Host "=====  Real-time mode is Paused. Press 'r' to resume or 'q' to quit... =====" -ForegroundColor Yellow
                            }
                        }
                    } finally {
                        # Always return pooled buffers, even on exception or trigger.
                        [PktMonApi]::ReturnPacketBuffers($stream.PacketBuffer, $pktCount)
                    }
                } else {
                    # No packets available - wait for the producer to signal or timeout.
                    # This eliminates the fixed PollingIntervalMs latency floor and idle CPU usage.
                    $null = [PktMonApi]::WaitForPackets($PollingIntervalMs)
                }

                # StopDelay deadline check - runs every iteration regardless of packet count
                # so an idle delay-period still terminates promptly.
                if ($stopDelayActive -and $stopDelayWatch.ElapsedMilliseconds -ge $stopDelayMs) {
                    $stopRequested = $true
                }
            }
          } elseif ($hasWriteEtl) {
            $etlPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteEtl)
            if (-not $etlPath.EndsWith('.etl', [StringComparison]::OrdinalIgnoreCase)) {
                $etlPath = $etlPath + '.etl'
            }

            $pktmonArgs = @('start', '--capture')
            $pktmonArgs += '--file-name', $etlPath
            $pktmonArgs += '--file-size', $FileSize.ToString()
            $pktmonArgs += '--pkt-size', $Session.PacketSize.ToString()
            $pktmonArgs += '--log-mode', 'circular'

            if ($PSBoundParameters.ContainsKey('Component') -and $Component.Count -ge 1 -and $Component[0] -ne 'All') {
                $pktmonArgs += '--comp'
                $pktmonArgs += $Component
            }

            $null = pktmon stop 2>$null

            # We don't need the pspkt session for ETL mode - tear it down.
            Stop-Pspkt -Session $Session -Teardown

            Write-Host "Starting ETL capture: $etlPath" -ForegroundColor Cyan
            $pktmonOutput = & pktmon @pktmonArgs 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "pktmon start failed (exit $LASTEXITCODE): $pktmonOutput"
            }
            Write-Host "ETL capture active. Use 'pktmon stop' to stop and save the file." -ForegroundColor Cyan
            Write-Host $pktmonOutput -ForegroundColor DarkGray
            return
          } else {
            $preserveCapture = $true
            Write-Host "Capturing to file: $pcapngPath" -ForegroundColor Cyan
            Write-Host "Use Stop-Pspkt to stop capture and save the file." -ForegroundColor Cyan
            return $Session
          }
        }
        finally {
            & $parserModule {                         $script:ComponentRefreshLocked = $false }

            if ($null -ne $originalOutputEncoding) {
                try {
                    [Console]::OutputEncoding = $originalOutputEncoding
                } catch {
                    Write-Verbose "Could not restore console output encoding: $_"
                }
            }

            # Clear any application-layer predicate so it can't leak into a later capture.
            [PacketLineFormatter]::ClearAppPredicates()
            [PacketLineFormatter]::SetIcmpDisplayFilter($false, $false)
            # Free the SMB2 TID/FID name tables (can grow large on long captures).
            [Smb2Parser]::ResetState()
            # Free any in-progress TLS handshake reassembly buffers.
            [TlsParser]::ResetReassembly()

            if (-not $preserveCapture) {
                [PktMonApi]::SetCaptureActive($false)
                [PktMonApi]::SetConsoleCaptureEnabled($true)

                if ($null -ne $pcapngWriter) {
                    if ([object]::ReferenceEquals([PktMonApi]::FileWriter, $pcapngWriter)) {
                        [PktMonApi]::FileWriter = $null
                    }
                    $pcapngWriter.Stop()
                    $Session.CaptureFileWriter = $null
                    $fileDrops = $pcapngWriter.FileDroppedCount
                    $dropSuffix = if ($fileDrops -gt 0) { "; FileDrops: $fileDrops" } else { '' }
                    Write-Host "File saved: $($pcapngWriter.FileName) ($($pcapngWriter.PacketCount) packets$dropSuffix)" -ForegroundColor DarkCyan
                    if ($fileDrops -gt 0) {
                        Write-Warning "Pcapng file writer dropped $fileDrops packet(s) because the writer thread couldn't keep up. The file is missing data - consider a faster disk, larger -BufferSizeMultiplier, or remove -FlushDisk."
                    }
                    $lastErr = $pcapngWriter.LastError
                    if (-not [string]::IsNullOrEmpty($lastErr)) {
                        Write-Warning "Pcapng writer reported an error: $lastErr"
                    }
                }

                [PktMonApi]::ClearPacketBuffer()

                if ($useRealTime) {
                    $missedWrite = [PacketData]::MissedPacketWriteCount
                    $missedRead  = [PacketData]::MissedPacketReadCount
                    $missedTotal = $missedWrite + $missedRead
                    $bufferDropped = [PktMonApi]::DroppedCount
                    Write-Host "`nStopping capture... [Captured: $packetCount; Drops: $droppedCount; Missed: $missedTotal; BufferOverflow: $bufferDropped]" -ForegroundColor Cyan

                    $seenIds = [PktMonApi]::GetSeenComponentIds()
                    if ($seenIds.Count -gt 0 -and $null -ne $components) {
                        Write-Host "`nComponents:" -ForegroundColor DarkGray
                        foreach ($comp in $components) {
                            if ([int]$comp.Id -in $seenIds) {
                                $compLine = "  {0}:{1} {2}" -f [int]$comp.ParentId, [int]$comp.Id, $comp.Name
                                Write-Host $compLine -ForegroundColor DarkGray
                            }
                        }
                    }

                    if ($Session.Filters.Count -gt 0) {
                        Write-Host "Filters:" -ForegroundColor DarkGray
                        foreach ($f in $Session.Filters) {
                            Write-Host "  $($f.Name)" -ForegroundColor DarkGray
                        }
                    }
                } else {
                    Write-Host "`nStopping capture..." -ForegroundColor Cyan
                }
                Stop-Pspkt -Session $Session -Teardown -ConsumerContext
            }
        }
        }
        catch {
            $setupError = $_
            $setupCleanupErrors = [System.Collections.ArrayList]::new()
            if ($analysisWarningCapture) {
                Remove-Item -Path function:Write-Warning -ErrorAction SilentlyContinue
            }
            [PacketLineFormatter]::ClearAppPredicates()
            [Smb2Parser]::ResetState()
            [TlsParser]::ResetReassembly()
            if (
                $null -ne $Session -and
                $sessionActivationAttempted -and
                $Session.Active -and
                $Session.Handle -ne [IntPtr]::Zero
            ) {
                try {
                    $Session.SetSessionActive($false)
                } catch {
                    $null = $setupCleanupErrors.Add($_.Exception.Message)
                }
            }
            [PktMonApi]::SetConsoleCaptureEnabled($true)
            if ($null -ne $pcapngWriter) {
                try {
                    if ([object]::ReferenceEquals([PktMonApi]::FileWriter, $pcapngWriter)) {
                        [PktMonApi]::FileWriter = $null
                    }
                    $pcapngWriter.Stop()
                    $Session.CaptureFileWriter = $null
                } catch {
                    $null = $setupCleanupErrors.Add($_.Exception.Message)
                }
            }
            if (
                $null -ne $createdStream -and
                $createdStream.Handle -ne [IntPtr]::Zero -and
                $null -ne $Session -and
                $null -ne $Session.Pspkt
            ) {
                try {
                    $Session.Pspkt.PacketMonitorCloseRealtimeStream($createdStream)
                } catch {
                    $null = $setupCleanupErrors.Add($_.Exception.Message)
                }
            }
            if (($createdSession -or $Session.Faulted) -and $null -ne $Session) {
                try {
                    Stop-Pspkt -Session $Session -Teardown
                } catch {
                    $null = $setupCleanupErrors.Add($_.Exception.Message)
                }
            } elseif ($null -ne $Session) {
                try {
                    $Session.RollbackConfiguration(
                        $initialComponentCount,
                        $initialFilterCount,
                        $initialVmScope
                    )
                    $Session.CaptureType = $initialSessionState.CaptureType
                    $Session.LogMode = $initialSessionState.LogMode
                    $Session.EventFlags = $initialSessionState.EventFlags
                    $Session.PacketSize = $initialSessionState.PacketSize
                    $Session.FileSize = $initialSessionState.FileSize
                    $Session.FileName = $initialSessionState.FileName
                    $Session.CountersOnly = $initialSessionState.CountersOnly
                    $Session.CaptureCleanupPending = $initialSessionState.CaptureCleanupPending
                    if ([PktMonApi]::ConfiguredRingCapacity -ne $initialRingCapacity) {
                        [void][PktMonApi]::ConfigureRingBuffer($initialRingCapacity)
                    }
                } catch {
                    $null = $setupCleanupErrors.Add($_.Exception.Message)
                }
            }
            if ($setupCleanupErrors.Count -gt 0) {
                if ($captureOwnershipAcquired) {
                    [PktMonApi]::EndCapture($captureOwnerHandle)
                    $Session.CaptureCleanupPending = $initialSessionState.CaptureCleanupPending
                }
                throw "$($setupError.Exception.Message) Cleanup failed: $($setupCleanupErrors -join '; ')"
            }
            if ($captureOwnershipAcquired) {
                [PktMonApi]::EndCapture($captureOwnerHandle)
                $Session.CaptureCleanupPending = $initialSessionState.CaptureCleanupPending
            }
            throw $setupError
        }
    }
}

<#
.SYNOPSIS
Stops a packet monitor session.

.DESCRIPTION
Deactivates the session. With -Teardown, also closes all real-time streams,
the session handle, and uninitializes the pktmon API.

Without -Teardown the session can be restarted with Start-Pspkt.
With -Teardown the session object is no longer usable.

.PARAMETER Session
The pspktSession to stop.

.PARAMETER Teardown
Fully close the session and release all native resources. The session
object cannot be reused after teardown.

.OUTPUTS
pspktSession (without -Teardown) or nothing (with -Teardown).
#>
function Stop-Pspkt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)]
        [ValidateNotNull()]
        [pspktSession]
        $Session,

        [Parameter(Mandatory = $false)]
        [switch]
        $Teardown,

        [Parameter(Mandatory = $false, DontShow = $true)]
        [switch]
        $ConsumerContext
    )

    process {
        $captureOwnerHandle = $Session.Handle
        $ownsCapture = (
            [PktMonApi]::IsCaptureOwner($captureOwnerHandle) -or
            ($Session.CaptureCleanupPending -and -not [PktMonApi]::HasCaptureOwner)
        )

        if ($ownsCapture -and [PktMonApi]::IsConsumerActive -and -not $ConsumerContext.IsPresent) {
            if ($Session.Active -and $Session.Handle -ne [IntPtr]::Zero) {
                $Session.SetSessionActive($false)
            }
            $consumerDeadline = [DateTime]::UtcNow.AddSeconds(5)
            while ([PktMonApi]::IsConsumerActive -and [DateTime]::UtcNow -lt $consumerDeadline) {
                Start-Sleep -Milliseconds 10
            }
            if ([PktMonApi]::IsConsumerActive) {
                throw "Capture consumer did not stop within 5 seconds."
            }
            return
        }

        if ($Teardown) {
            $cleanupErrors = [System.Collections.ArrayList]::new()

            if ($Session.Active -and $Session.Handle -ne [IntPtr]::Zero) {
                try {
                    $Session.SetSessionActive($false)
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            $fw = $Session.CaptureFileWriter
            if ($null -ne $fw) {
                try {
                    if ([object]::ReferenceEquals([PktMonApi]::FileWriter, $fw)) {
                        [PktMonApi]::FileWriter = $null
                    }
                    $fw.Stop()
                    $Session.CaptureFileWriter = $null
                    if (-not [string]::IsNullOrEmpty($fw.LastError)) {
                        Write-Warning "Pcapng writer reported an error: $($fw.LastError)"
                    }
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            if ($null -ne $Session.Pspkt) {
                $streams = @($Session.OutputStream)
                foreach ($stream in $streams) {
                    if ($null -ne $stream -and $stream.Handle -ne [IntPtr]::Zero) {
                        try {
                            $Session.Pspkt.PacketMonitorCloseRealtimeStream($stream)
                        } catch {
                            $null = $cleanupErrors.Add($_.Exception.Message)
                        }
                    }
                }
            }

            # Free the managed capture buffers now that the native producer is stopped. Under a
            # large -BufferLevel the user-mode SPSC ring is hundreds of MB (up to ~1.8 GB) and the
            # packet byte[] pool can retain hundreds of MB more; both are static and would
            # otherwise persist until the next capture. Clear the managed flag first so
            # ConfigureRingBuffer is allowed to shrink the ring, then drop the pooled arrays.
            if ($ownsCapture) {
                try {
                    [PktMonApi]::SetCaptureActive($false)
                    [PktMonApi]::SetConsoleCaptureEnabled($true)
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
                try {
                    [void][PktMonApi]::ConfigureRingBuffer(1024)
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
                try {
                    [PacketBytePool]::Clear()
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            # The above freed the buffers on the managed heap, but .NET keeps the segments
            # committed and Windows keeps the pages resident, so the process working set doesn't
            # drop on its own. Force a GC (with LOH compaction) and trim the working set so the
            # memory actually returns to the OS after a large capture.
            if ($ownsCapture) {
                try {
                    [PktMonApi]::ReleaseCaptureMemory()
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            # Reset the SPSC ring buffer dropped counter for a clean next session.
            if ($ownsCapture) {
                try {
                    [PktMonApi]::ResetDroppedCount()
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            if ($ownsCapture) {
                [PktMonApi]::EndCapture($captureOwnerHandle)
                $Session.CaptureCleanupPending = $false
            } elseif ($Session.CaptureCleanupPending) {
                $Session.CaptureCleanupPending = $false
            }
            if ($Session.Handle -ne [IntPtr]::Zero) {
                try {
                    if ($null -ne $Session.Pspkt) {
                        $Session.Pspkt.PacketMonitorCloseSessionHandle($Session)
                    } else {
                        $Session.CloseSessionHandle()
                    }
                } catch {
                    $null = $cleanupErrors.Add($_.Exception.Message)
                }
            }

            $sessionOwner = $Session.Pspkt
            if ($null -ne $sessionOwner) {
                $uninitialized = $false
                if (
                    $sessionOwner.OpenPktmonSessions.Count -eq 0 -and
                    $sessionOwner.OpenPktmonRealTimeStreams.Count -eq 0
                ) {
                    try {
                        $sessionOwner.PacketMonitorUninitialize()
                        $uninitialized = $true
                    } catch {
                        $null = $cleanupErrors.Add($_.Exception.Message)
                    }
                } else {
                    $uninitialized = $true
                }
                if ($uninitialized -and $Session.Handle -eq [IntPtr]::Zero) {
                    $Session.Pspkt = $null
                }
            }

            if ($cleanupErrors.Count -gt 0) {
                if ($ConsumerContext.IsPresent) {
                    [PktMonApi]::SetConsumerActive($false)
                }
                throw "Session teardown failed: $($cleanupErrors -join '; ')"
            }

            if ($ConsumerContext.IsPresent) {
                [PktMonApi]::SetConsumerActive($false)
            }
            return
        }

        if ($Session.Active -or $ownsCapture) {
            if ($Session.Handle -eq [IntPtr]::Zero) {
                throw "Session '$($Session.Name)' has a null handle."
            }
            $Session.SetSessionActive($false)
        } else {
            Write-Verbose "Session '$($Session.Name)' is already inactive."
        }

        if ($ownsCapture) {
            $fw = $Session.CaptureFileWriter
            if ($null -ne $fw) {
                if ([object]::ReferenceEquals([PktMonApi]::FileWriter, $fw)) {
                    [PktMonApi]::FileWriter = $null
                }
                $fw.Stop()
                $Session.CaptureFileWriter = $null
                $fileDrops = $fw.FileDroppedCount
                $dropSuffix = if ($fileDrops -gt 0) { "; FileDrops: $fileDrops" } else { '' }
                Write-Host "File saved: $($fw.FileName) ($($fw.PacketCount) packets$dropSuffix)" -ForegroundColor DarkCyan
                if ($fileDrops -gt 0) {
                    Write-Warning "Pcapng file writer dropped $fileDrops packet(s) because the writer thread couldn't keep up."
                }
                $lastErr = $fw.LastError
                if (-not [string]::IsNullOrEmpty($lastErr)) {
                    Write-Warning "Pcapng writer reported an error: $lastErr"
                }
            }
            [PktMonApi]::SetCaptureActive($false)
            [PktMonApi]::SetConsoleCaptureEnabled($true)
            [PktMonApi]::ClearPacketBuffer()
            [PktMonApi]::EndCapture($captureOwnerHandle)
            $Session.CaptureCleanupPending = $false
        }

        if ($null -ne $Session.Pspkt) {
            foreach ($stream in @($Session.OutputStream)) {
                if ($null -ne $stream -and $stream.Handle -ne [IntPtr]::Zero) {
                    $Session.Pspkt.PacketMonitorCloseRealtimeStream($stream)
                }
            }
        }

        return $Session
    }
}

Set-Alias -Name pspkt -Value Start-Pspkt

<#
.SYNOPSIS
Converts a .NET type to the short display name pspkt uses in its parameter trees.

.DESCRIPTION
Maps common .NET types to concise lowercase names (SwitchParameter -> 'switch',
String -> 'string', Int32 -> 'int', UInt16 -> 'uint16', etc.), appending '[]' for array
types. Unknown types fall back to their .NET short name.

.PARAMETER Type
The System.Type to convert.

.OUTPUTS
System.String
#>
function ConvertTo-PspktShortTypeName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [type]
        $Type
    )

    if ($null -eq $Type) { return '' }
    $isArray = $Type.IsArray
    $base = if ($isArray) { $Type.GetElementType() } else { $Type }
    $name = switch ($base.Name) {
        'SwitchParameter' { 'switch' }
        'String'          { 'string' }
        'Int32'           { 'int' }
        'UInt16'          { 'uint16' }
        'UInt32'          { 'uint32' }
        'Int64'           { 'long' }
        'Boolean'         { 'bool' }
        'Object'          { 'object' }
        default           { $base.Name }
    }
    if ($isArray) { return "$name[]" }
    return $name
}

<#
.SYNOPSIS
Returns reflection metadata for every non-common Start-Pspkt parameter.

.DESCRIPTION
Builds a hashtable keyed by parameter name, each value carrying the short display Type
(via ConvertTo-PspktShortTypeName), Aliases, and the parameter Sets the parameter belongs to.
Used by the parameter-tree discovery cmdlets so displayed types/aliases/sets are always
derived from the live Start-Pspkt definition and can never go stale.

.OUTPUTS
System.Collections.Hashtable
#>
function Get-PspktStartParamMeta {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $meta = @{}
    $cmd = Get-Command -Name Start-Pspkt -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return $meta }
    # PowerShell common + optional common parameters that aren't part of the pspkt surface.
    $common = @(
        'Verbose','Debug','ErrorAction','WarningAction','InformationAction','ProgressAction',
        'ErrorVariable','WarningVariable','InformationVariable','OutVariable','OutBuffer',
        'PipelineVariable','WhatIf','Confirm'
    )
    foreach ($p in $cmd.Parameters.Values) {
        if ($p.Name -in $common) { continue }
        $meta[$p.Name] = [pscustomobject]@{
            Type    = ConvertTo-PspktShortTypeName -Type $p.ParameterType
            Aliases = @($p.Aliases)
            Sets    = @($p.ParameterSets.Keys)
        }
    }
    return $meta
}

<#
.SYNOPSIS
Renders a pspkt parameter/quick-filter tree (ordered group -> entries) to box-drawing text lines.

.DESCRIPTION
Shared renderer for Get-PspktQuickFilter and Get-PspktParameterTree. Each group maps to an
array of entry hashtables with keys Name, Desc, Alias (optional), Type (optional, shown as
'<type>' after the name), and Params (optional array of PSCustomObjects with .N .T .D shown as
indented child nodes). Returns the lines (leading blank + titled tree); the caller adds any
footer and joins them.

.PARAMETER Tree
An ordered dictionary of group-name -> entry-array.

.PARAMETER Title
The heading shown at the root of the tree.

.OUTPUTS
System.String[]
#>
function Format-PspktFilterTree {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.Specialized.OrderedDictionary]
        $Tree,

        [Parameter(Mandatory = $true)]
        [string]
        $Title
    )

    $lines = [System.Collections.ArrayList]::new()
    $null = $lines.Add('')
    $null = $lines.Add("  $([char]0x250C)$([char]0x2500) $Title")
    $null = $lines.Add("  $([char]0x2502)")

    $groupKeys = @($Tree.Keys)
    for ($gi = 0; $gi -lt $groupKeys.Count; $gi++) {
        $groupName = $groupKeys[$gi]
        $entries   = $Tree[$groupName]
        $isLastGroup = ($gi -eq $groupKeys.Count - 1)
        $groupPrefix = if ($isLastGroup) { [char]0x2514 } else { [char]0x251C }  # U+2514 or U+251C
        $groupLine   = if ($isLastGroup) { ' ' } else { [char]0x2502 }           # U+2502 or space

        $null = $lines.Add("  $groupPrefix$([char]0x2500)$([char]0x2500) $groupName")

        for ($ei = 0; $ei -lt $entries.Count; $ei++) {
            $entry = $entries[$ei]
            $isLastEntry = ($ei -eq $entries.Count - 1)
            $entryPrefix = if ($isLastEntry) { [char]0x2514 } else { [char]0x251C }
            $entryLine   = if ($isLastEntry) { ' ' } else { [char]0x2502 }

            $aliasStr = if ($entry.Alias) { " (alias: $($entry.Alias))" } else { '' }
            $typeStr  = if ($entry.Type)  { " <$($entry.Type)>" } else { '' }
            $nameStr  = "$($entry.Name)$aliasStr$typeStr"
            $null = $lines.Add("  $groupLine   $entryPrefix$([char]0x2500)$([char]0x2500) $nameStr  $([char]0x2500)$([char]0x2500) $($entry.Desc)")

            if ($entry.Params -and $entry.Params.Count -gt 0) {
                $null = $lines.Add("  $groupLine   $entryLine       Application-layer filters:")
                for ($pi = 0; $pi -lt $entry.Params.Count; $pi++) {
                    $p = $entry.Params[$pi]
                    $isLastParam = ($pi -eq $entry.Params.Count - 1)
                    $paramPrefix = if ($isLastParam) { [char]0x2514 } else { [char]0x251C }
                    $null = $lines.Add("  $groupLine   $entryLine       $paramPrefix$([char]0x2500) $($p.N) <$($p.T)>  $([char]0x2500) $($p.D)")
                }
            }
        }
    }

    return $lines.ToArray()
}

<#
.SYNOPSIS
Returns the structured quick-filter / application-layer-predicate tree (shared data source).

.DESCRIPTION
Private data provider shared by Get-PspktQuickFilter and Get-PspktParameterTree. Returns an
ordered dictionary of protocol-group -> entry hashtables. Each entry's app-layer predicate
types and switch aliases are resolved from the live Start-Pspkt definition (via
Get-PspktStartParamMeta) so they always reflect the current parameter set. Optionally filters
to specific protocol families by tag.

.PARAMETER Protocol
Optional protocol family name(s) to include (matched against each entry's Tags). When omitted,
the full tree is returned.

.OUTPUTS
System.Collections.Specialized.OrderedDictionary
#>
function Get-PspktQuickFilterTree {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [string[]]
        $Protocol
    )

    # Define the complete tree structure. Each entry is a hashtable:
    #   Name, Desc, Alias, Tags, Params (array of PSCustomObjects with .N .T .D)
    # PSCustomObject avoids PS array-flattening that destroys nested arrays.
    $tree = [ordered]@{
        'Network Layer' = @(
            @{
                Name   = '-ARP'
                Desc   = 'EtherType ARP'
                Alias  = $null
                Params = @()
                Tags   = @('ARP')
            }
        )

        'ICMPv4 / ICMPv6 / NDP' = @(
            @{
                Name   = '-Ping'
                Desc   = 'ICMPv4 + ICMPv6 (echo types only)'
                Alias  = $null
                Params = @()
                Tags   = @('Ping','ICMP')
            }
            @{
                Name   = '-Ping4'
                Desc   = 'ICMPv4 echo only'
                Alias  = $null
                Params = @()
                Tags   = @('Ping4','ICMP')
            }
            @{
                Name   = '-Ping6'
                Desc   = 'ICMPv6 echo only'
                Alias  = $null
                Params = @()
                Tags   = @('Ping6','ICMP')
            }
            @{
                Name   = '-NDP'
                Desc   = 'IPv6 ICMPv6 (NDP types 133-137 only)'
                Alias  = $null
                Params = @()
                Tags   = @('NDP','ICMP')
            }
            @{
                Name   = '(ICMP app filters)'
                Desc   = 'Application-layer predicates for ICMP/ICMPv6/NDP'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-IcmpType';        T = 'string[]'; D = 'ICMPv4 type name, hex, or int (arrays OK)' }
                    [pscustomobject]@{ N = '-Icmpv6Type';      T = 'string[]'; D = 'ICMPv6 type name, hex, or int (arrays OK)' }
                    [pscustomobject]@{ N = '-Icmpv6NdpTarget'; T = 'string';   D = 'IPv6 target address in NS/NA frames' }
                )
                Tags   = @('ICMP','NDP','Ping','Ping4','Ping6')
            }
        )

        'Address Resolution' = @(
            @{
                Name   = '-AA'
                Desc   = 'NDP + DHCP + DHCPv6'
                Alias  = $null
                Params = @()
                Tags   = @('AA')
            }
            @{
                Name   = '-AAv4'
                Desc   = 'DHCP (IPv4 only)'
                Alias  = $null
                Params = @()
                Tags   = @('AAv4')
            }
            @{
                Name   = '-AAv6'
                Desc   = 'NDP + DHCPv6'
                Alias  = $null
                Params = @()
                Tags   = @('AAv6')
            }
            @{
                Name   = '-DHCP'
                Desc   = 'UDP/IPv4 ports 67+68'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-DhcpMessageType';    T = 'string[]'; D = 'DHCP message type name or number (v4 and/or v6)' }
                    [pscustomobject]@{ N = '-DhcpClientMac';      T = 'string';   D = 'Client hardware address (chaddr) regex' }
                    [pscustomobject]@{ N = '-DhcpFamily';         T = 'string';   D = 'V4, V6, or Both (default: Both)' }
                    [pscustomobject]@{ N = '-DhcpMatchTruncated'; T = 'switch';   D = 'Include packets too short to fully parse' }
                )
                Tags   = @('DHCP','AA','AAv4')
            }
            @{
                Name   = '-DHCPv6'
                Desc   = 'UDP/IPv6 ports 546+547'
                Alias  = $null
                Params = @()
                Tags   = @('DHCPv6','AA','AAv6')
            }
        )

        'DNS' = @(
            @{
                Name   = '-DNS'
                Desc   = 'TCP+UDP port 53'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-DnsName';           T = 'string';   D = 'Query/response name regex' }
                    [pscustomobject]@{ N = '-DnsType';           T = 'string[]'; D = 'DNS RR type name or number (arrays OK)' }
                    [pscustomobject]@{ N = '-DnsRcode';          T = 'string[]'; D = 'Response code name or number (arrays OK)' }
                    [pscustomobject]@{ N = '-DnsId';             T = 'uint16[]'; D = 'Transaction ID(s)' }
                    [pscustomobject]@{ N = '-DnsQR';             T = 'string';   D = 'Query or Response' }
                    [pscustomobject]@{ N = '-DnsMatchTruncated'; T = 'switch';   D = 'Include packets too short to fully parse' }
                )
                Tags   = @('DNS')
            }
            @{
                Name   = '-DNSoverHTTPS'
                Desc   = 'TCP port 443'
                Alias  = '-DoH'
                Params = @()
                Tags   = @('DNSoverHTTPS')
            }
            @{
                Name   = '-DNSoverTLS'
                Desc   = 'TCP port 853'
                Alias  = '-DoT'
                Params = @()
                Tags   = @('DNSoverTLS')
            }
        )

        'TLS / HTTPS' = @(
            @{
                Name   = '-HTTPS'
                Desc   = 'TCP port 443'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-TlsSni';             T = 'string';   D = 'Server Name Indication regex' }
                    [pscustomobject]@{ N = '-TlsVersion';         T = 'string[]'; D = 'TLS version (e.g. TLS12, TLS13)' }
                    [pscustomobject]@{ N = '-TlsContentType';     T = 'string[]'; D = 'Record content type name or number' }
                    [pscustomobject]@{ N = '-TlsHandshakeType';   T = 'string[]'; D = 'Handshake message type name or number' }
                    [pscustomobject]@{ N = '-TlsMatchTruncated';  T = 'switch';   D = 'Include packets too short to fully parse' }
                )
                Tags   = @('HTTPS','TLS')
            }
        )

        'HTTP' = @(
            @{
                Name   = '-HTTP'
                Desc   = 'TCP port 80'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-HttpMethod';         T = 'string[]'; D = 'HTTP method (GET, POST, etc.)' }
                    [pscustomobject]@{ N = '-HttpHost';           T = 'string';   D = 'Host header regex' }
                    [pscustomobject]@{ N = '-HttpPath';           T = 'string';   D = 'Request path regex' }
                    [pscustomobject]@{ N = '-HttpStatus';         T = 'int[]';    D = 'Response status code(s)' }
                    [pscustomobject]@{ N = '-HttpContentType';    T = 'string';   D = 'Content-Type header regex' }
                    [pscustomobject]@{ N = '-HttpMatchTruncated'; T = 'switch';   D = 'Include packets too short to fully parse' }
                )
                Tags   = @('HTTP')
            }
        )

        'SMB / File Sharing' = @(
            @{
                Name   = '-SMB'
                Desc   = 'TCP ports 445 (SMB) + 88 (Kerberos)'
                Alias  = $null
                Params = @(
                    [pscustomobject]@{ N = '-SmbCommand';        T = 'string[]'; D = 'SMB2 command name or number (arrays OK)' }
                    [pscustomobject]@{ N = '-SmbDirection';      T = 'string';   D = 'Request or Response' }
                    [pscustomobject]@{ N = '-SmbStatus';         T = 'string[]'; D = 'NT status code, hex, or class name (arrays OK)' }
                    [pscustomobject]@{ N = '-SmbFilename';       T = 'string';   D = 'Filename regex (from Create requests)' }
                    [pscustomobject]@{ N = '-SmbTreePath';       T = 'string';   D = 'Tree path regex (from TreeConnect)' }
                    [pscustomobject]@{ N = '-SmbMatchEncrypted'; T = 'switch';   D = 'Include encrypted (SMB 3.x) packets' }
                    [pscustomobject]@{ N = '-SmbMatchTruncated'; T = 'switch';   D = 'Include packets too short to fully parse' }
                )
                Tags   = @('SMB')
            }
            @{
                Name   = '-SMBoverQUIC'
                Desc   = 'UDP port 443 (or -SMBoverQuicAltPort)'
                Alias  = '-SoQ'
                Params = @()
                Tags   = @('SMBoverQUIC')
            }
        )

        'Remote Access' = @(
            @{
                Name   = '-SSH'
                Desc   = 'TCP port 22'
                Alias  = $null
                Params = @()
                Tags   = @('SSH')
            }
            @{
                Name   = '-RDP'
                Desc   = 'TCP port 3389'
                Alias  = $null
                Params = @()
                Tags   = @('RDP')
            }
            @{
                Name   = '-WinRM'
                Desc   = 'TCP port 5985'
                Alias  = $null
                Params = @()
                Tags   = @('WinRM')
            }
            @{
                Name   = '-WinRMS'
                Desc   = 'TCP port 5986'
                Alias  = $null
                Params = @()
                Tags   = @('WinRMS')
            }
        )

        'Infrastructure' = @(
            @{
                Name   = '-RPC'
                Desc   = 'TCP port 135'
                Alias  = $null
                Params = @()
                Tags   = @('RPC')
            }
            @{
                Name   = '-RCP'
                Desc   = 'TCP+UDP port 3343 (Cluster RCP)'
                Alias  = $null
                Params = @()
                Tags   = @('RCP')
            }
        )
    }

    # Resolve each app-layer predicate's display type and each switch's alias from the live
    # Start-Pspkt definition so the tree always reflects the current parameter set (types/aliases
    # can never go stale relative to the actual cmdlet).
    $meta = Get-PspktStartParamMeta
    foreach ($groupName in @($tree.Keys)) {
        foreach ($entry in $tree[$groupName]) {
            $ekey = ($entry.Name -replace '^-', '')
            if ($meta.ContainsKey($ekey)) {
                $al = $meta[$ekey].Aliases
                if ($al -and $al.Count -gt 0) { $entry.Alias = '-' + $al[0] }
            }
            foreach ($p in $entry.Params) {
                $pkey = ($p.N -replace '^-', '')
                if ($meta.ContainsKey($pkey)) { $p.T = $meta[$pkey].Type }
            }
        }
    }

    $filteredTree = [ordered]@{}
    foreach ($group in $tree.Keys) {
        $entries = $tree[$group]
        if ($null -ne $Protocol -and $Protocol.Count -gt 0) {
            $matched = @()
            foreach ($entry in $entries) {
                foreach ($tag in $entry.Tags) {
                    if ($tag -in $Protocol) {
                        $matched += $entry
                        break
                    }
                }
            }
            if ($matched.Count -gt 0) {
                $filteredTree[$group] = $matched
            }
        } else {
            $filteredTree[$group] = $entries
        }
    }

    return $filteredTree
}

<#
.SYNOPSIS
Displays all available quick filters and their associated application-layer
filter parameters in a tree view.

.DESCRIPTION
Get-PspktQuickFilter outputs a formatted tree showing every quick filter
switch available on Start-Pspkt, grouped by protocol family. Under each
quick filter that has associated application-layer predicate parameters,
the predicate parameters are listed as child nodes. Parameter types and
switch aliases are resolved from the live Start-Pspkt definition, so the
output always reflects the current parameter set.

This is a discovery / help tool - it does not modify any session state.

.PARAMETER Protocol
Optional filter to show only a specific protocol family. Accepts one or
more names (e.g. 'DNS', 'SMB', 'ICMP'). When omitted, all protocols are
shown.

.EXAMPLE
Get-PspktQuickFilter

Shows the full tree of all quick filters and app-layer predicates.

.EXAMPLE
Get-PspktQuickFilter -Protocol DNS, TLS

Shows only the DNS and TLS quick filters with their predicates.

.OUTPUTS
System.String
Formatted tree-view text written to the output stream.
#>
function Get-PspktQuickFilter {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [ValidateSet('ARP','NDP','AA','AAv4','AAv6','DHCP','DHCPv6','DNS','DNSoverHTTPS','DNSoverTLS','SMB','SMBoverQUIC','SSH','RDP','RPC','RCP','HTTP','HTTPS','WinRM','WinRMS','Ping','Ping4','Ping6','TLS','ICMP')]
        [string[]]
        $Protocol
    )

    $tree = if ($Protocol -and $Protocol.Count -gt 0) {
        Get-PspktQuickFilterTree -Protocol $Protocol
    } else {
        Get-PspktQuickFilterTree
    }

    if ($tree.Count -eq 0) {
        Write-Host "No quick filters match the specified protocol filter." -ForegroundColor Yellow
        return
    }

    $lines = [System.Collections.ArrayList]::new()
    foreach ($l in (Format-PspktFilterTree -Tree $tree -Title 'Quick Filters and Application-Layer Predicates')) { $null = $lines.Add($l) }
    $null = $lines.Add('')
    $null = $lines.Add("  Tip: Application-layer filters auto-imply the parent quick filter if")
    $null = $lines.Add("  not already covered. Use 'Get-Help Start-Pspkt -Parameter Dns*' for")
    $null = $lines.Add("  full parameter documentation, or see wiki/Application-Filters.md.")
    $null = $lines.Add('')

    return ($lines -join "`n")
}

<#
.SYNOPSIS
Displays every Start-Pspkt parameter in a tree view, grouped by function and quick filter.

.DESCRIPTION
Get-PspktParameterTree is an expanded version of Get-PspktQuickFilter: it shows a "General
Parameters" section (session, buffer, display, save, scope, triggers, file output, and
diagnostics parameters - each with its short type, alias, brief description, and parameter-set
annotation) followed by the full quick-filter / application-layer-predicate tree (shared with
Get-PspktQuickFilter). Parameters are enumerated from the live Start-Pspkt definition, so every
current parameter is shown - any unrecognized parameter falls into an 'Other' group rather than
being dropped. This is a discovery / help tool; it does not modify session state.

.PARAMETER Protocol
Optional filter to show only a specific quick-filter protocol family (e.g. 'DNS', 'SMB').
When specified, only the matching quick-filter subtree is shown (the general-parameter section
is omitted). When omitted, the full parameter tree is shown.

.EXAMPLE
Get-PspktParameterTree

Shows the full Start-Pspkt parameter tree (general parameters + quick filters).

.EXAMPLE
Get-PspktParameterTree -Protocol SMB

Shows only the SMB quick filter and its application-layer predicates.

.OUTPUTS
System.String
Formatted tree-view text written to the output stream.
#>
function Get-PspktParameterTree {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [ValidateSet('ARP','NDP','AA','AAv4','AAv6','DHCP','DHCPv6','DNS','DNSoverHTTPS','DNSoverTLS','SMB','SMBoverQUIC','SSH','RDP','RPC','RCP','HTTP','HTTPS','WinRM','WinRMS','Ping','Ping4','Ping6','TLS','ICMP')]
        [string[]]
        $Protocol
    )

    $meta = Get-PspktStartParamMeta

    # Names shown in the Quick Filters section (so the general section excludes them).
    $qfTree  = Get-PspktQuickFilterTree
    $qfNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($g in @($qfTree.Keys)) {
        foreach ($e in $qfTree[$g]) {
            [void]$qfNames.Add(($e.Name -replace '^-', ''))
            foreach ($p in $e.Params) { [void]$qfNames.Add(($p.N -replace '^-', '')) }
        }
    }

    # Group + brief description for each non-QF parameter. Group order defines display order.
    $groupsOrder = @('Session & Identity','Buffer & Performance','Display','Analysis Save',
                     'Scope / Targeting','Protocol Options','Pause / Stop Triggers',
                     'File / ETL Output','Diagnostics','Other')
    $paramGroup = @{
        Session              = @('Session & Identity',    'Existing pspktSession to capture with (pipeline)')
        Name                 = @('Session & Identity',    'Name for a new session')
        CaptureType          = @('Session & Identity',    'All / Flow / Drop capture type')
        PacketSize           = @('Session & Identity',    'Bytes captured per packet (0 = full packet)')
        BufferSizeMultiplier = @('Buffer & Performance',  'Base multiplier for the driver + SPSC ring buffers')
        BufferLevel          = @('Buffer & Performance',  'Relative buffer size (Tiny..Massive)')
        TruncationSize       = @('Buffer & Performance',  'Stream-level packet truncation (0 = from PacketSize)')
        PollingIntervalMs    = @('Buffer & Performance',  'Consumer wait upper bound when idle')
        ParsingLevel         = @('Display',               'Output detail: Minimal/Default/Detailed/Analysis')
        Spaced               = @('Display',               'Blank line between packets')
        Timestamp            = @('Display',               'Show per-packet timestamps')
        AutoSave             = @('Analysis Save',         'Analysis: auto-save buffer to unique pcapng on exit')
        NoSave               = @('Analysis Save',         'Analysis: suppress the save-on-exit prompt')
        Component            = @('Scope / Targeting',     'Components to capture (All / NICs / IDs)')
        VM                   = @('Scope / Targeting',     'Hyper-V VM object to constrain capture to')
        VMName               = @('Scope / Targeting',     'Hyper-V VM name to constrain capture to')
        IPAddress            = @('Scope / Targeting',     'AND-merge an IP into every quick filter')
        SMBoverQuicAltPort   = @('Protocol Options',      'Alternate UDP port for -SMBoverQUIC')
        Pause                = @('Pause / Stop Triggers', 'Enable p=pause / r=resume')
        PauseOnDrop          = @('Pause / Stop Triggers', 'Pause when any drop is seen')
        PauseOnLocation      = @('Pause / Stop Triggers', 'Pause on a matching drop location')
        PauseOnReason        = @('Pause / Stop Triggers', 'Pause on a matching drop reason')
        StopOnDrop           = @('Pause / Stop Triggers', 'Stop when any drop is seen')
        StopOnLocation       = @('Pause / Stop Triggers', 'Stop on a matching drop location')
        StopOnReason         = @('Pause / Stop Triggers', 'Stop on a matching drop reason')
        StopDelay            = @('Pause / Stop Triggers', 'Keep capturing N ms after a stop trigger')
        WriteFile            = @('File / ETL Output',     'Write a pcapng file (async writer)')
        RealTime             = @('File / ETL Output',     'Console output alongside -WriteFile')
        FileSize             = @('File / ETL Output',     'Max MB per pcapng file before rotation')
        FlushDisk            = @('File / ETL Output',     'Flush the writer after every batch')
        NumFiles             = @('File / ETL Output',     'Number of files in the rotation')
        WriteEtl             = @('File / ETL Output',     'Write an ETL file via the pktmon CLI')
        DumpInterfaces       = @('Diagnostics',           'List capturable interfaces and exit')
        NoWarning            = @('Diagnostics',           'Suppress advisory warnings')
    }

    # Build the general (non-QF) tree, dynamically including every non-QF parameter so a newly
    # added parameter always appears (unknown ones land in 'Other').
    $nonQf = [ordered]@{}
    foreach ($grp in $groupsOrder) { $nonQf[$grp] = [System.Collections.ArrayList]::new() }
    foreach ($name in ($meta.Keys | Sort-Object)) {
        if ($qfNames.Contains($name)) { continue }
        $grp  = if ($paramGroup.ContainsKey($name)) { $paramGroup[$name][0] } else { 'Other' }
        $desc = if ($paramGroup.ContainsKey($name)) { $paramGroup[$name][1] } else { '(see Get-Help Start-Pspkt)' }
        $m = $meta[$name]
        $aliasStr = if ($m.Aliases.Count -gt 0) { '-' + $m.Aliases[0] } else { $null }
        # Parameter-set annotation for parameters that aren't common to every set.
        $setTag = ''
        if ($m.Sets -notcontains '__AllParameterSets') {
            $setTag = ' [' + (($m.Sets | Where-Object { $_ -ne '__AllParameterSets' }) -join '/') + ']'
        }
        $null = $nonQf[$grp].Add(@{
            Name   = "-$name"
            Desc   = "$desc$setTag"
            Alias  = $aliasStr
            Type   = $m.Type
            Params = @()
        })
    }
    $nonQfTree = [ordered]@{}
    foreach ($grp in @($nonQf.Keys)) {
        if ($nonQf[$grp].Count -gt 0) { $nonQfTree[$grp] = @($nonQf[$grp]) }
    }

    # QF section (respects -Protocol). An explicitly empty array is treated as "no filter".
    $hasProtocol = ($Protocol -and $Protocol.Count -gt 0)
    $qfSection = if ($hasProtocol) {
        Get-PspktQuickFilterTree -Protocol $Protocol
    } else {
        $qfTree
    }

    $lines = [System.Collections.ArrayList]::new()
    $null = $lines.Add('')
    $null = $lines.Add("  Start-Pspkt parameter tree")
    $null = $lines.Add("  Parameter sets: Default (new session -Name/-CaptureType/-PacketSize) | WithSession (-Session);")
    $null = $lines.Add("  all other parameters are common to both sets.")
    if (-not $hasProtocol -and $nonQfTree.Count -gt 0) {
        foreach ($l in (Format-PspktFilterTree -Tree $nonQfTree -Title 'General Parameters')) { $null = $lines.Add($l) }
    }
    if ($qfSection.Count -gt 0) {
        foreach ($l in (Format-PspktFilterTree -Tree $qfSection -Title 'Quick Filters and Application-Layer Predicates')) { $null = $lines.Add($l) }
    }
    $null = $lines.Add('')
    $null = $lines.Add("  Tip: switch quick filters auto-create capture filters; application-layer")
    $null = $lines.Add("  filters auto-imply their parent quick filter. Use 'Get-Help Start-Pspkt -Full'")
    $null = $lines.Add("  for complete parameter documentation.")
    $null = $lines.Add('')

    return ($lines -join "`n")
}

Export-ModuleMember -Function New-PspktSession, Get-PspktSession, Set-PspktSession, Start-Pspkt, Stop-Pspkt, Get-PspktQuickFilter, Get-PspktParameterTree -Alias pspkt
