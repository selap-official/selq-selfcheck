# SELQ 침해 흔적 자가 점검 (윈도우) — 판 1.0 (2026-12) · SELap
#
# 이 스크립트가 하는 일
#   · 이 컴퓨터에서 흔히 보이는 침해 흔적을 읽어서 살펴봅니다:
#     계정, 로그인(비밀번호 대입), 자동 실행(예약 작업·Run·서비스·WMI), 백신·로그·방화벽 무력화,
#     복구 방해 명령, PowerShell 기록, 공격 도구·원격 제어 도구, 바깥 연결, IIS 웹셸, (선택) IIS 접근 로그.
#   · 결과를 '위험 / 주의 / 참고' 로 나눠 화면과 결과 폴더(report.html · report.txt · details\*.tsv)에 남깁니다.
#
# 이 스크립트가 하지 않는 일
#   · 아무것도 설치·삭제·변경하지 않습니다(설정·서비스·파일·레지스트리 그대로). 쓰는 곳은 결과 폴더 하나뿐입니다.
#   · 인터넷에 접속해 무엇을 보내거나 받지 않습니다(업데이트 확인·전송 없음). 결과는 이 컴퓨터에만 남습니다.
#     알아 둘 예외 두 가지(둘 다 윈도우가 평소 하는 동작이며 점검 결과는 보내지 않음):
#     - 도메인에 가입한 컴퓨터는 관리자 그룹 구성원 이름을 표시할 때 윈도우가 사내 도메인 컨트롤러에 물을 수 있습니다.
#     - 임시 폴더에서 돌며 인터넷과 연결된 프로그램 등 몇 개 파일(최대 40개)만 디지털 서명을 확인합니다.
#       이때 윈도우가 인증서 폐기 여부를 인증 기관에 물을 수 있습니다.
#   · 네트워크 공유(\\서버\…)·네트워크 드라이브에 있는 웹 폴더는 읽지 않습니다.
#   · 다른 사용자 폴더·웹 폴더의 파일은 경로 중간에 정션·링크(재분석 지점)가 없을 때만 읽습니다.
#   · 점검 중 오류가 나면 그 항목을 '이상 없음' 이 아니라 '점검 실패' 로 적고 details\errors.tsv 에 남깁니다.
#   · 비밀번호 해시·계정 데이터베이스는 읽지 않습니다. 명령줄은 200자로 자르고 비밀번호·토큰·해시 모양의 값은 *** 로 가립니다.
#   · 윈도우에 들어 있는 PowerShell 기능만 씁니다. 다른 프로그램을 받지 않습니다. 따로 실행하는 것은 연결 목록을
#     PowerShell 로 못 읽을 때 대신 쓰는 윈도우 기본 명령(netstat) 하나뿐입니다.
#
# 결과 폴더
#   · 실행한 계정·Administrators·SYSTEM 만 열 수 있게 만듭니다(그 폴더에만 권한을 정하고, 다른 곳은 바꾸지 않음).
#   · 웹 폴더·공용 폴더·네트워크 공유·윈도우 폴더에서 실행하면 결과가 새지 않도록 바탕화면에 만듭니다.
#   · 같은 이름의 폴더가 이미 있으면 덮어쓰지 않고 멈춥니다.
#
# 사용 (관리자 권한 PowerShell 권장 — 아니면 볼 수 있는 것만 보고 나머지는 '권한 부족으로 건너뜀')
#   내려받은 .ps1 파일을 그대로 실행하세요. 메모장 등에 복사·붙여넣기 해서 새로 저장하면
#   글자(인코딩)가 깨져 제대로 돌지 않을 수 있습니다.
#   powershell -ExecutionPolicy Bypass -File .\selq_selfcheck_windows.ps1
#   옵션: -Days 30 (최근 며칠, 기본 30)   -OutDir 결과폴더   -NoColor   -WebLogDir C:\inetpub\logs\LogFiles (IIS 로그 분석)
#   -ExecutionPolicy Bypass 는 이번 실행에만 적용되며 컴퓨터 설정을 바꾸지 않습니다.
#   Windows PowerShell 3.0 이상이 필요합니다(윈도우 8·서버 2012 이상 기본, 윈도우 7·서버 2008 R2 는 WMF 5.1 설치).
#
# 등급: 위험 = 침해 흔적으로 보이는 확실한 모양 · 주의 = 확인이 필요한 것 · 참고 = 알아 두면 좋은 상태
#
# 이 점검은 무료 1차 자가 점검이며 완전한 침해사고 진단이 아닙니다. 결과와 관계없이 침해가 의심되면 SELap 에 문의해 주세요.

param(
    [string]$Days = '30',
    [string]$OutDir = '',
    [switch]$NoColor,
    [string]$WebLogDir = '',
    [switch]$Help
)

# PowerShell 2.0(윈도우 7·서버 2008 R2 기본)에서는 돌지 않는다 — 영어 오류 대신 한국어로 알리고 멈춘다.
# (이 파일은 2.0 도 읽을 수 있는 문법만 써서 여기까지는 온다.)
if ($PSVersionTable.PSVersion.Major -lt 3) {
    Write-Host ('이 점검은 Windows PowerShell 3.0 이상이 필요합니다(지금: ' + $PSVersionTable.PSVersion + ').')
    Write-Host 'Windows Management Framework 5.1 을 설치한 뒤 다시 실행하세요. 아무것도 바꾸지 않고 멈춥니다.'
    exit 2
}

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$Version = '1.0 (2026-12)'
$Product = 'SELQ 침해 흔적 자가 점검'
$Inquiry = 'https://selap.co.kr/support/inquiry/'
$Total = 10
$Limit = '이 점검은 흔히 보이는 침해 흔적을 빠르게 찾는 무료 1차 자가 점검으로, 완전한 침해사고 진단이 아닙니다. 결과와 관계없이 침해가 의심되면 SELap 에 문의해 주세요: https://selap.co.kr/support/inquiry/'

function Show-Usage {
    Write-Host ($Product + ' (윈도우) 판 ' + $Version)
    Write-Host '사용: powershell -ExecutionPolicy Bypass -File .\selq_selfcheck_windows.ps1 [-Days 30] [-OutDir 폴더] [-NoColor] [-WebLogDir IIS로그폴더]'
    Write-Host '  -Days N       최근 며칠을 볼지(기본 30, 1~3650)'
    Write-Host '  -OutDir 폴더  결과 폴더(기본: 현재 폴더 아래 selq_selfcheck_<컴퓨터>_<시각>, 웹·공용 폴더면 바탕화면)'
    Write-Host '  -NoColor      화면 색 끄기'
    Write-Host '  -WebLogDir    IIS 접근 로그 폴더(선택) — 출발지 상위·대량 조회를 봅니다'
    Write-Host '관리자 권한 PowerShell 에서 실행하면 더 많이 봅니다. 아무것도 바꾸지 않고, 점검 결과를 바깥으로 보내지 않습니다.'
    Write-Host '내려받은 .ps1 파일을 그대로 실행하세요(메모장에 복사·붙여넣기 하면 글자가 깨질 수 있음).'
    Write-Host $Limit
}

if ($Help) { Show-Usage; exit 0 }
if ($args.Count -gt 0) { Write-Host ('알 수 없는 인자: ' + ($args -join ' ')); Show-Usage; exit 2 }
if ($Days -notmatch '^\d{1,4}$' -or [int]$Days -lt 1 -or [int]$Days -gt 3650) { Write-Host '-Days 는 1~3650 사이 숫자여야 합니다.'; exit 2 }
$DaysN = [int]$Days
if ($WebLogDir -and -not (Test-Path -LiteralPath $WebLogDir -PathType Container)) { Write-Host ('-WebLogDir 폴더가 없습니다: ' + $WebLogDir); exit 2 }
$UseColor = -not $NoColor

# ───────────────────────── 기본 정보 ─────────────────────────
$IsAdmin = $false
try { $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
$Now = Get-Date
$Since = $Now.AddDays(-$DaysN)
$HostName = $env:COMPUTERNAME
$IsDC = $false; $IsServer = $false; $OsName = ''; $InstallDate = $null
try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; $IsDC = ([int]$cs.DomainRole -ge 4) } catch { }
try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop; $IsServer = ([int]$os.ProductType -ne 1); $OsName = [string]$os.Caption; $InstallDate = $os.InstallDate } catch { }
# 이번 실행 자신(자기 PowerShell 기록을 빼는 데만 씀): 프로세스 번호·스크립트 전체 경로·시작 시각
$SelfPath = [string]$PSCommandPath
$SelfPid = $PID
$SelfStart = $Now.AddMinutes(-1)
try { $SelfStart = (Get-Process -Id $PID -ErrorAction Stop).StartTime.AddSeconds(-2) } catch { }
$LocalSidPrefix = ''
$Utf8Bom = New-Object System.Text.UTF8Encoding($true)
$WebRootsCache = $null
$SigCount = 0
$SigCapNoted = $false
$SigCache = @{}

# ───────────────────────── 도우미 ─────────────────────────
# 결과 폴더 안에만 쓴다(이 스크립트가 파일을 쓰는 곳은 여기 한 군데).
function Save-Text([string]$Rel, [string]$Text) {
    $p = Join-Path $script:OutDir $Rel
    try { [System.IO.File]::WriteAllText($p, $Text, $script:Utf8Bom) } catch { }
}

function Clean-Cell($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [datetime]) { return $v.ToString('yyyy-MM-dd HH:mm:ss') }
    $s = Clean-Ctl (([string]$v) -replace "[`t`r`n]+", ' ')
    # 엑셀이 수식으로 읽지 않게(= + - @ 로 시작하면 앞에 ')
    if ($s -match '^[=+\-@]') { $s = "'" + $s }
    return $s
}

function Save-Tsv([string]$Name, $Rows) {
    $list = @($Rows | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) { return }
    $cols = @($list[0].PSObject.Properties | ForEach-Object { $_.Name })
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine(($cols -join "`t"))
    foreach ($r in $list) {
        $vals = @(foreach ($c in $cols) { Clean-Cell $r.$c })
        [void]$sb.AppendLine(($vals -join "`t"))
    }
    Save-Text ('details\' + $Name + '.tsv') $sb.ToString()
}

# 정규식은 모두 시간 제한(1초)을 둔다 — 고객 컴퓨터의 글(명령 기록·웹 파일)이 정규식을 끝없이 돌게 만들지 못하게.
# 시간이 넘으면 그 항목만 '판정 못 함(시간 초과)' 으로 넘기고 계속한다.
$RxTimeout = [TimeSpan]::FromSeconds(1)
$RxTimeoutCount = 0
$RxTmoCheck = 0
$RxLimitHit = $false
function Add-RxTimeout { $script:RxTimeoutCount++; $script:RxTmoCheck++ }
$RxTimedOut = $false
function New-Rx([string]$Pattern) {
    return (New-Object System.Text.RegularExpressions.Regex($Pattern, [System.Text.RegularExpressions.RegexOptions]::None, $script:RxTimeout))
}

# 비밀값 가리기 — 주소 속 암호, 토큰, 이름=값, -p 값, /rp 값, net use·net user 암호, curl -u, 해시 인자 등은 *** 로.
# (규칙 하나하나를 시험에서 가짜 값으로 확인한다. 반복 길이는 모두 묶어 두어 긴 글에서도 금방 끝난다)
$SecretRx = @(
    @{ P = '(?i)(://)[^/\s:@]+:[^/\s@]+@'; T = '$1***@' }
    @{ P = '(?i)(://)[^/\s@:]{16,}@'; T = '$1***@' }
    @{ P = '\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)'; T = '***' }
    @{ P = '(?i)(\b\w{0,40}?(password|passwd|passphrase|pwd|pw|pass|token|secret|api[_-]?key|access[_-]?key|client[_-]?secret|credential|requirepass)\w{0,40})(\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s;&,]+)'; T = '$1$3***' }
    @{ P = '(?i)(\$\w{0,40}?(pw|pwd|cred|secret|key|token)\w{0,40}\s*=\s*)("[^"]*"|''[^'']*'')'; T = '$1***' }
    @{ P = '(?i)(\s-\w{0,40}?(secret|token|password|passwd|apikey|accesskey|credential)\w{0,40}\s+)(?!-)("[^"]*"|''[^'']*''|\S+)'; T = '$1***' }
    @{ P = '(?i)(["''][\w-]*(api[-_]?key|token|secret|password|auth[\w-]*)["'']\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s;},]+)'; T = '$1***' }
    @{ P = '(?i)(\baws\s+configure\s+set\s+\S*(secret|token|key)\S*\s+)(\S+)'; T = '$1***' }
    @{ P = '(?i)(\bsqlplus(\.exe)?\s+(-\w+\s+)*[^\s/@-][^\s/]*/)([^\s@]+)'; T = '$1***' }
    @{ P = '(?i)(authorization\s*:\s*)((bearer|basic|negotiate|ntlm|digest)\s+)?\S+'; T = '$1$2***' }
    @{ P = '(?i)(\s--?(password|passwd|pwd|pw|pass|requirepass|token|secret|api-?key|access-?key)(\s+|=))("[^"]*"|''[^'']*''|\S+)'; T = '$1***' }
    @{ P = '(?i)(\s-p\s+)(?!\d{1,5}(\s|$))("[^"]*"|''[^'']*''|\S+)'; T = '$1***' }
    @{ P = '(?i)(?<=\s)-p(?!(ath|assthru|roperty|rocess\w*|ort|olicy\w*|riority|rofile|rotocol|arameter\w*|refix|attern|in|rinter)\b)(?=[^\s-])\S+'; T = '-p***' }
    @{ P = '(?i)(\s/(p|pass|password|ntlm|aes128|aes256|rc4|des|hash|key|ticket):)("[^"]*"|\S+)'; T = '$1***' }
    @{ P = '(?i)(\s/(rp|p)\s+)(?!/)("[^"]*"|\S+)'; T = '$1***' }
    @{ P = '(?i)(\s(-u|--user)(\s+|=)["'']?[^\s:"'']+:)([^\s"'']+)'; T = '$1***' }
    @{ P = '(?i)(-hashes?\s+)\S+'; T = '$1***' }
    @{ P = '(?i)(\bnet1?(\.exe)?\s+user\s+("[^"]+"|\S+)\s+)(?!/)("[^"]*"|\S+)'; T = '$1***' }
    @{ P = '(?i)(\bnet1?(\.exe)?\s+use\s+([a-z]:\s+|\*\s+)?\\\\\S+\s+)(?!/)("[^"]*"|\S+)'; T = '$1***' }
    @{ P = '(?i)(\bnet1?(\.exe)?\s+use\b.{0,400}?/user:\S+\s+)(?!/)("[^"]*"|\S+)'; T = '$1***' }
    @{ P = '(?i)(convertto-securestring(\s+-(asplaintext|force|string))*\s+)("[^"]*"|''[^'']*''|[^\s|;)]+)'; T = '$1***' }
    @{ P = '(?i)\b[0-9a-f]{32}(:[0-9a-f]{32})?\b'; T = '***' }
)
foreach ($h in $SecretRx) { $h.X = New-Rx $h.P }

# 입력은 언제나 4000자에서 자른다. Max 가 0 이면 결과를 따로 자르지 않는다.
function Hide-Secret([string]$s, [int]$Max = 200) {
    if (-not $s) { return '' }
    if ($s.Length -gt 4000) { $s = $s.Substring(0, 4000) }
    $s = $s -replace '[\r\n\t]+', ' '
    try { foreach ($h in $script:SecretRx) { $s = $h.X.Replace($s, $h.T) } }
    catch { Add-RxTimeout; return '(비밀 가림이 시간 안에 끝나지 않아 내용을 싣지 않음)' }
    if ($Max -gt 0 -and $s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '…' }
    return $s
}

# 화면·보고서에 싣는 글에서 제어 문자(터미널 조작 글자·방향 바꿈 글자)를 지운다. 줄바꿈만 남긴다.
function Clean-Ctl([string]$s) {
    if (-not $s) { return $s }
    return ($s -replace '[\x00-\x09\x0B-\x1F\x7F-\x9F‪-‮⁦-⁩]', ' ')
}

# 명령 기록 한 항목은 8KB 까지만 본다(일반 계정이 수 MB 한 줄을 넣어 점검을 오래 붙잡지 못하게)
function Cut-Text([string]$s) {
    if ($s -and $s.Length -gt 8192) { return $s.Substring(0, 8192) }
    return $s
}

function Format-Time($t) {
    if ($t -is [datetime]) { return $t.ToString('yyyy-MM-dd HH:mm:ss') }
    return ''
}

function Join-Lines($Lines, [int]$Max = 10) {
    $a = @($Lines)
    $s = (@($a | Select-Object -First $Max)) -join "`n"
    if ($a.Count -gt $Max) { $s += "`n" + ('… 외 {0}건 (details 폴더 참고)' -f ($a.Count - $Max)) }
    return $s
}

# 이벤트 로그 읽기 — 기간·개수 제한. 권한이 없으면 denied, 로그가 없으면 missing, 그 밖의 조회 오류는 failed.
# 개수 상한에 닿으면 '실제로 본 가장 오래된 시각' 을 그 점검 메모와 종합에 남긴다.
function Get-Ev([hashtable]$Filter = $null, [int]$Max = 1000, [string]$Log = '', [string]$XPath = '', [string]$Label = '') {
    $r = @{ ok = $true; denied = $false; missing = $false; failed = $false; msg = ''; ev = @() }
    try {
        if ($XPath) { $r.ev = @(Get-WinEvent -LogName $Log -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop) }
        else { $r.ev = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    } catch {
        $id = [string]$_.FullyQualifiedErrorId
        if ($id -like 'NoMatchingEventsFound*') { }
        elseif ($id -like 'NoMatchingLogsFound*') { $r.ok = $false; $r.missing = $true }
        elseif (-not $script:IsAdmin -or $_.Exception -is [System.UnauthorizedAccessException]) { $r.ok = $false; $r.denied = $true }
        else { $r.ok = $false; $r.failed = $true; $r.msg = ([string]$_.Exception.Message -split "`n")[0] }
    }
    if ($r.failed -and $script:Cur) {
        $lb = $Label
        if (-not $lb) { if ($XPath) { $lb = $Log + ' 로그 조회' } else { $lb = [string]$Filter['LogName'] + ' 로그 ' + ((@($Filter['Id'])) -join '·') + '번' } }
        Add-Fail ('이벤트 조회 실패 — ' + $lb + ': ' + $r.msg)
    }
    if ($Max -gt 0 -and $r.ev.Count -ge $Max) {
        if (-not $Label) {
            if ($XPath) { $Label = $Log + ' 로그 조회' } else { $Label = [string]$Filter['LogName'] + ' 로그 ' + ((@($Filter['Id'])) -join '·') + '번' }
        }
        $old = $r.ev[$r.ev.Count - 1].TimeCreated
        Add-CapNote ('{0}: 상한 {1}건에 닿아 최근 {2}일 중 {3} 이후만 봄' -f $Label, $Max, $script:DaysN, (Format-Time $old))
    }
    return $r
}

function Add-CapNote([string]$Msg) {
    if ($script:Cur) { Add-Note $Msg }
    if (-not $script:CapNotes.Contains($Msg)) { [void]$script:CapNotes.Add($Msg) }
}

$RxData = New-Rx '<Data Name=[''"]([^''"]+)[''"]>([^<]*)</Data>'
$RxUserData = New-Rx '(?s)<UserData>(.*)</UserData>'
$RxEventData = New-Rx '(?s)<EventData>(.*)</EventData>'
$RxCmdPaths = New-Rx '(?i)[a-z]:\\(?:(?![a-z]:\\)[^"<>|\r\n*?])*?\.(exe|dll|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|cpl|com|msi|lnk)(?=$|["''\s,;)])'
$RxPhysPath = New-Rx 'physicalPath="([^"]+)"'
$RxUrlHost = New-Rx '(?i)https?://([a-z0-9.-]+)'

# 이벤트의 EventData 를 이름별로(이름이 있는 로그용).
function Get-EvData($Ev) {
    $d = @{}
    try {
        foreach ($m in $script:RxData.Matches($Ev.ToXml())) {
            $d[$m.Groups[1].Value] = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
        }
    } catch { }
    return $d
}

# UserData(없으면 EventData) 안의 태그 값. <System> 머리말에도 같은 이름 태그(Channel 등)가 있어
# 문서 전체에서 처음 나오는 것을 집으면 '로그 이름' 대신 '이 이벤트가 적힌 로그(System)' 를 집는다.
function Get-UserDataTag($Ev, [string]$Tag) {
    try {
        $x = $Ev.ToXml()
        $m = $script:RxUserData.Match($x)
        if (-not $m.Success) { $m = $script:RxEventData.Match($x) }
        if (-not $m.Success) { return '' }
        $t = (New-Rx ('<' + $Tag + '>([^<]*)</' + $Tag + '>')).Match($m.Groups[1].Value)
        if ($t.Success) { return [System.Net.WebUtility]::HtmlDecode($t.Groups[1].Value) }
    } catch { }
    return ''
}

# 다른 프로그램이 쓰는 중인 파일도 읽기만 하도록 연다.
# 최대 MaxBytes 바이트만 읽는다(Tail 이면 끝에서). 목록을 만든 뒤 파일이 커져도(희소 파일 등) 정한 만큼만 잡는다.
function Read-TextShared([string]$Path, [long]$MaxBytes = 2097152, [switch]$Tail) {
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
        $len = $fs.Length
        $n = [long][Math]::Min($len, $MaxBytes)
        if ($Tail -and $len -gt $n) { [void]$fs.Seek($len - $n, [System.IO.SeekOrigin]::Begin) }
        $buf = New-Object byte[] ([int]$n)
        $got = 0
        while ($got -lt $n) {
            $k = $fs.Read($buf, $got, [int]($n - $got))
            if ($k -le 0) { break }
            $got += $k
        }
        $ms = New-Object System.IO.MemoryStream($buf, 0, $got)
        $sr = New-Object System.IO.StreamReader($ms, $true)
        return $sr.ReadToEnd()
    } catch { return '' } finally { if ($fs) { $fs.Dispose() } }
}

function Get-CleanIp([string]$s) {
    if (-not $s) { return '' }
    $s = $s.Trim().Trim('[', ']')
    if ($s -match '^::ffff:(\d{1,3}(\.\d{1,3}){3})$') { $s = $matches[1] }
    if ($s -match '^\d{1,3}(\.\d{1,3}){3}$' -or ($s -match ':' -and $s -match '^[0-9A-Fa-f:.%]+$')) {
        $a = $null
        if ([System.Net.IPAddress]::TryParse($s, [ref]$a)) {
            if ([System.Net.IPAddress]::IsLoopback($a)) { return '' }
            if ($s -eq '0.0.0.0' -or $s -eq '::') { return '' }
            return $s
        }
    }
    return ''
}

# 공인 IP 인가(사설·루프백·링크 로컬·CGNAT 100.64/10·멀티캐스트는 아님).
function Test-PublicIp([string]$s) {
    $s = Get-CleanIp $s
    if (-not $s) { return $false }
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
        return $true
    }
    if ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv6Multicast) { return $false }
    if (($b[0] -band 0xfe) -eq 0xfc) { return $false }
    return $true
}

# SID → 이름. 도메인 SID 는 바깥(도메인 컨트롤러)에 묻지 않도록 이 컴퓨터 것·잘 알려진 것만 바꾼다.
# 화면·보고서용 계정 이름: 이 컴퓨터·잘 알려진 SID 는 이름으로, 아니면 프로필 목록(로컬 레지스트리)의 폴더 이름,
# 그래도 모르면 '다른 계정'. 날 SID 는 details 표에만 남긴다.
function Get-SidLabel([string]$Sid) {
    if (-not $Sid) { return '' }
    $n = Get-SidName $Sid
    if ($n -and $n -notlike 'S-1-*') { return $n }
    try {
        $pp = (Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $Sid) -ErrorAction Stop).ProfileImagePath
        if ($pp) { return ('사용자 ' + (Split-Path -Leaf ([string]$pp))) }
    } catch { }
    return '다른 계정'
}

function Get-SidName([string]$Sid) {
    if (-not $Sid) { return '' }
    $local = ($script:LocalSidPrefix -and $Sid.StartsWith($script:LocalSidPrefix))
    if ($script:IsDC -or $local -or $Sid -like 'S-1-5-32-*' -or @('S-1-5-18', 'S-1-5-19', 'S-1-5-20') -contains $Sid) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
    }
    return $Sid
}

# 경로가 사용자가 쓸 수 있는 폴더인가: strong = 임시·공용 폴더 등 실행 파일이 있을 곳이 아닌 자리, weak = AppData·ProgramData 등.
$StrongPathRx = @(
    '\\appdata\\local\\temp\\', '^[a-z]:\\windows\\temp\\', '\\users\\public\\', '^[a-z]:\\perflogs\\', '\\\$recycle\.bin\\',
    '\\windows\\(tasks|tracing)\\', '\\spool\\drivers\\color\\', '^[a-z]:\\programdata\\[^\\]+$', '\\appdata\\(roaming|local|locallow)\\[^\\]+$'
)
$TempPathRx = @('\\(temp|tmp)\\')
$WeakPathRx = @('\\appdata\\', '^[a-z]:\\programdata\\', '^[a-z]:\\users\\[^\\]+\\[^\\]+$', '^[a-z]:\\users\\[^\\]+\\(downloads|desktop|documents|music|videos|pictures)\\')
function Get-PathClass([string]$p) {
    if (-not $p) { return '' }
    $q = $p.ToLower().Replace('/', '\').Trim('"')
    foreach ($x in $script:StrongPathRx) { if ($q -match $x) { return 'strong' } }
    foreach ($x in $script:TempPathRx) { if ($q -match $x) { return 'temp' } }
    foreach ($x in $script:WeakPathRx) { if ($q -match $x) { return 'weak' } }
    return ''
}

function Get-ExePath([string]$Cmd) {
    $c = [Environment]::ExpandEnvironmentVariables([string]$Cmd).Trim()
    if ($c -match '^"([^"]+)"') { return $matches[1] }
    if ($c -match '^(\\\?\?\\)?([a-zA-Z]:\\.*?\.(exe|com|bat|cmd|scr|dll))(\s|$|,)') { return $matches[2] }
    return (@($c -split '\s+'))[0]
}

function Get-CmdPaths([string]$c) {
    $out = @()
    try { foreach ($m in $script:RxCmdPaths.Matches((Cut-Text $c))) { $out += $m.Value } } catch { Add-RxTimeout }
    return $out
}

function Compile-Rules($Rules) {
    foreach ($r in $Rules) {
        $r.RX = @(foreach ($s in @($r.R)) { New-Rx $s })
        if ($r.N) { $r.NX = New-Rx $r.N }
    }
    return $Rules
}

function Test-RuleRx([string]$t, $Rxs) {
    # 한 점검에서 시간 초과가 50번이면 그 점검의 나머지 판정을 멈춘다 — 그 점검은 '점검 실패' 로 남는다(이상 없음으로 보이지 않게)
    if ($script:RxTmoCheck -ge 50) { $script:RxLimitHit = $true; $script:RxTimedOut = $true; return $false }
    try {
        foreach ($x in $Rxs) { if (-not $x.IsMatch($t)) { return $false } }
        return $true
    } catch { Add-RxTimeout; $script:RxTimedOut = $true; return $false }
}

# 규칙 목록에서 처음 맞는 것의 이름(없으면 빈 글자).
function Test-Rules([string]$Text, $Rules) {
    if (-not $Text) { return '' }
    foreach ($r in $Rules) {
        if ($r.NX -and (Test-RuleRx $Text @($r.NX))) { continue }
        if (Test-RuleRx $Text $r.RX) { return $r.L }
    }
    return ''
}

# ───────────────────────── 결과 폴더 ─────────────────────────
# 웹 폴더 목록: IIS 설정(applicationHost.config)의 physicalPath 와 흔한 웹 폴더. 네트워크 공유도 목록에는 넣되 읽지는 않는다.
function Get-WebRoots {
    if ($null -ne $script:WebRootsCache) { return $script:WebRootsCache }
    $list = New-Object System.Collections.ArrayList
    $script:AppHostUnread = $false
    $ah = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $ah) {
        $txt = Read-TextShared $ah 16777216
        if (-not $txt) { $script:AppHostUnread = $true }
        try { foreach ($m in $script:RxPhysPath.Matches($txt)) { [void]$list.Add([Environment]::ExpandEnvironmentVariables($m.Groups[1].Value)) } } catch { Add-RxTimeout }
    }
    [void]$list.Add((Join-Path $env:SystemDrive 'inetpub\wwwroot'))
    foreach ($extra in @('xampp\htdocs', 'Apache24\htdocs', 'wamp64\www', 'wamp\www')) { [void]$list.Add((Join-Path $env:SystemDrive $extra)) }
    foreach ($tp in @(Resolve-Path -Path (Join-Path $env:ProgramFiles 'Apache Software Foundation\Tomcat*\webapps') -ErrorAction SilentlyContinue)) { [void]$list.Add($tp.ProviderPath) }
    $script:WebRootsCache = @($list)
    return $script:WebRootsCache
}

# 네트워크 공유(\\서버\…)·네트워크 드라이브인가 — 이런 곳은 읽지도 쓰지도 않는다
function Test-NetPath([string]$p) {
    if (-not $p) { return $false }
    if ($p.StartsWith('\\')) { return $true }
    try {
        $root = [System.IO.Path]::GetPathRoot($p)
        if ($root) { $dv = New-Object System.IO.DriveInfo($root); if ($dv.DriveType -eq [System.IO.DriveType]::Network) { return $true } }
    } catch { }
    return $false
}

# 경로를 드라이브 맨 위부터 한 단계씩 '폴더 목록으로만' 확인한다(그 항목 자체를 열지 않음).
# 중간에 정션·심볼릭 링크(재분석 지점)가 있으면 그 아래는 열지 않는다 — 다른 사용자·웹 앱 계정이 자기 폴더를 정션으로 바꿔
# 관리자 권한 읽기를 바깥 서버(SMB)로 돌려 관리자 인증을 빼 가는 것을 막는다.
# 돌려줌: '' = 안전(마지막 항목은 $script:ChainItem), 그 밖 = 건너뛴 까닭('없음' 은 그냥 없는 것)
function Test-LocalChain([string]$Path) {
    $script:ChainItem = $null
    if (-not $Path -or $Path -notmatch '^[A-Za-z]:\\') { return '로컬 경로 아님' }
    if (Test-NetPath $Path) { return '네트워크 드라이브' }
    $walk = $Path.Substring(0, 3)
    foreach ($pt in @($Path.Substring(3).Split('\') | Where-Object { $_ })) {
        if ($pt.IndexOfAny([char[]]'*?') -ge 0) { return '경로 이상' }
        $hit = @()
        try { $hit = @((New-Object System.IO.DirectoryInfo($walk)).GetFileSystemInfos($pt)) } catch { return '목록을 읽지 못함' }
        if ($hit.Count -ne 1) { return '없음' }
        if (($hit[0].Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return ('재분석 지점(정션·링크): ' + $hit[0].FullName) }
        $walk = $hit[0].FullName
        $script:ChainItem = $hit[0]
    }
    return ''
}

# 결과를 두면 새어 나갈 수 있는 자리인가: 네트워크 공유·공용 폴더·웹 폴더
function Test-ExposedDir([string]$p) {
    if (Test-NetPath $p) { return '네트워크 공유' }
    $q = $p.ToLower().TrimEnd('\') + '\'
    $pub = @((Join-Path $env:SystemDrive 'Users\Public'))
    if ($env:PUBLIC) { $pub += $env:PUBLIC }
    foreach ($b in $pub) { if ($q.StartsWith($b.ToLower().TrimEnd('\') + '\')) { return '공용 폴더' } }
    $web = @((Join-Path $env:SystemDrive 'inetpub')) + @(Get-WebRoots | Where-Object { $_ -and -not ([string]$_).StartsWith('\\') })
    foreach ($b in $web) { if ($q.StartsWith(([string]$b).ToLower().TrimEnd('\') + '\')) { return '웹 폴더' } }
    return ''
}

# 결과 폴더를 만든다 — 이 폴더에만 권한을 정한다(상속을 끊고 Administrators·SYSTEM·실행한 계정만). 다른 곳은 바꾸지 않는다.
function New-ResultDir([string]$Path) {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) {
        $idr = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($idr, $full, $inh, $prop, $allow)))
    }
    try { [void][System.IO.Directory]::CreateDirectory($Path, $sec); return $true }
    catch {
        # 권한을 지원하지 않는 드라이브(FAT·USB 등) — 권한 없이 만들고 알린다
        [void][System.IO.Directory]::CreateDirectory($Path)
        return $false
    }
}

# 상위 폴더에 관리자가 아닌 다른 계정의 쓰기·지우기 권한이 있는가(예: 일반 사용자가 만든 C:\temp) —
# 그런 곳에서는 결과 폴더를 만드는 사이에 누가 끼어들 수 있어 만들지 않는다.
# 위험한 권한: 쓰기(파일 만들기)·덧붙이기(하위 폴더 만들기)·하위 지우기·지우기·권한/소유자 바꾸기·일반 쓰기/모든 권한
$RiskyParentRights = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$TrustedSids = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
function Test-AceRisky([string]$Sid, [long]$Rights, [bool]$InheritOnly, [bool]$Allow, [string]$Me) {
    if (-not $Allow -or $InheritOnly) { return $false }
    if ($script:TrustedSids -contains $Sid -or $Sid -eq $Me) { return $false }
    return (($Rights -band $script:RiskyParentRights) -ne 0)
}
function Test-OthersCanWrite([string]$Dir) {
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl = (New-Object System.IO.DirectoryInfo($Dir)).GetAccessControl()
        foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $io = (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
            $al = ($ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow)
            if (Test-AceRisky ([string]$ace.IdentityReference.Value) ([long][int]$ace.FileSystemRights) $io $al $me) { return (Get-SidLabel ([string]$ace.IdentityReference.Value)) }
        }
        return ''
    } catch { return '권한을 읽지 못함' }
}

$OutMoved = ''
$OutAclOk = $true
$dirName = 'selq_selfcheck_{0}_{1}' -f $HostName, $Now.ToString('yyyyMMdd_HHmmss')
if (-not $OutDir) {
    $base = ''
    $loc = Get-Location
    if ($loc.Provider.Name -eq 'FileSystem') { $base = $loc.ProviderPath }
    $why = ''
    if (-not $base) { $why = '파일 폴더가 아닌 곳' }
    else {
        $why = Test-ExposedDir $base
        if (-not $why -and $env:windir -and ($base.ToLower().TrimEnd('\') + '\').StartsWith($env:windir.ToLower().TrimEnd('\') + '\')) { $why = '윈도우 폴더' }
    }
    if (-not $why -and (Test-LocalChain $base)) { $why = '정션·링크·네트워크 경로' }
    if (-not $why) { $ow = Test-OthersCanWrite $base; if ($ow) { $why = '다른 계정도 쓸 수 있는 폴더(' + $ow + ')' } }
    if ($why) {
        $base = [Environment]::GetFolderPath('Desktop')
        # 바탕화면이 OneDrive 등 재분석 지점 아래거나 다른 계정이 쓸 수 있으면 사용자 프로필로
        if (-not $base -or (Test-ExposedDir $base) -or (Test-LocalChain $base) -or (Test-OthersCanWrite $base)) { $base = $env:USERPROFILE }
        $OutMoved = ('현재 폴더가 ' + $why + ' 안이라, 결과가 새지 않도록 ' + $base + ' 에 결과 폴더를 만듭니다.')
    }
    $OutDir = Join-Path $base $dirName
} else {
    $OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
    $why = Test-ExposedDir $OutDir
    if (-not $why) { $pc = Test-LocalChain (Split-Path -Parent $OutDir); if ($pc) { $why = '정션·링크·네트워크 경로(' + $pc + ')' } }
    if (-not $why) { $ow = Test-OthersCanWrite (Split-Path -Parent $OutDir); if ($ow) { $why = '다른 계정도 쓸 수 있는 폴더(' + $ow + ')' } }
    if ($why) { Write-Host ('-OutDir 이 ' + $why + ' 안입니다. 결과가 새지 않도록 다른 곳(예: 바탕화면)을 주세요: ' + $OutDir); exit 2 }
}
if (Test-Path -LiteralPath $OutDir) { Write-Host ('결과 폴더가 이미 있습니다 — 덮어쓰지 않습니다: ' + $OutDir); exit 2 }
$parent = Split-Path -Parent $OutDir
if (-not $parent -or -not (Test-Path -LiteralPath $parent -PathType Container)) { Write-Host ('결과 폴더를 둘 상위 폴더가 없습니다: ' + $parent); exit 2 }
try {
    $OutAclOk = New-ResultDir $OutDir
    # 확인과 만들기 사이에 누가 같은 이름 폴더·정션을 끼워 넣었으면 멈춘다: 경로·소유자·권한을 다시 본다
    $chk = Test-LocalChain $OutDir
    if ($chk) { throw ('경로 확인 실패 — ' + $chk) }
    $acl = (New-Object System.IO.DirectoryInfo($OutDir)).GetAccessControl()
    $own = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (@($me, 'S-1-5-32-544', 'S-1-5-18') -notcontains $own) { throw ('소유자가 이 계정이 아님 — ' + (Get-SidLabel $own)) }
    if ($OutAclOk -and -not $acl.AreAccessRulesProtected) { throw '권한이 정한 대로가 아님' }
    [void][System.IO.Directory]::CreateDirectory((Join-Path $OutDir 'details'))
    $chk = Test-LocalChain (Join-Path $OutDir 'details')
    if ($chk) { throw ('경로 확인 실패 — ' + $chk) }
} catch { Write-Host ('결과 폴더를 안전하게 만들지 못해 멈춥니다(' + $_.Exception.Message + '): ' + $OutDir); exit 2 }

# ── 찾는 모양(일반적인 보안 상식 수준의 공개된 공격 모양). 낱말 가운데 [x] 는 이 스크립트 자신의
#    PowerShell 기록이 같은 모양으로 잡히지 않게(그리고 백신이 이 파일을 공격 코드로 오해하지 않게) 넣은 것.
# 자동 실행 자리(예약 작업·Run·서비스·WMI)에 있으면 수상한 명령 모양
$BadCmd = Compile-Rules @(
    @{ V = '위험'; L = '인코딩해 숨긴 PowerShell 명령'; R = @('(?i)(powershell|pwsh)(\.exe)?["'']?\s+(.{0,400}?\s)?[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+["'']?[A-Za-z0-9+/]{30,}') }
    @{ V = '위험'; L = '문자열을 명령으로 바로 실행'; R = @('(?i)(\bie[x]\b|invoke-e[x]pression)') }
    @{ V = '위험'; L = '인터넷에서 받아 실행'; R = @('(?i)(download[s]tring|download[d]ata|download[f]ile|net\.web[c]lient|start-bits[t]ransfer)') }
    @{ V = '위험'; L = 'base64 를 풀어 실행'; R = @('(?i)frombase64[s]tring') }
    @{ V = '위험'; L = 'mshta 로 스크립트 실행'; R = @('(?i)(^|[\\"\s])msh[t]a(\.exe)?("|\s|$)') }
    @{ V = '위험'; L = 'rundll32·regsvr32 로 원격·스크립트 불러오기'; R = @('(?i)(rundll32|regsvr32)(\.exe)?["'']?\s.{0,400}(https?://|javascript:|vbscript:|scrob[j]|/i:\s*https?)') }
    @{ V = '위험'; L = 'certutil 로 내려받기·풀기'; R = @('(?i)certutil(\.exe)?["'']?\s.{0,400}[-/](urlcac[h]e|decod[e]|decodehe[x])\b') }
    @{ V = '위험'; L = 'bitsadmin 으로 내려받기'; R = @('(?i)bitsadmin(\.exe)?["'']?\s.{0,400}/(transf[e]r|addfil[e]|setnotifycmdlin[e])\b') }
    @{ V = '위험'; L = 'msiexec 로 인터넷 설치 파일 실행'; R = @('(?i)msiexec(\.exe)?["'']?\s.{0,400}https?://') }
    @{ V = '주의'; L = '스크립트가 인터넷 주소를 부름'; R = @('(?i)(^|[\\"\s])(powershell|pwsh|wscript|cscript|cmd)(\.exe)?("|\s).{0,400}https?://(?!(localhost|127\.0\.0\.1|\[::1\])[:/])') }
)

# 명령 기록(4688·Sysmon·PowerShell 기록·입력 기록)에서 찾는 모양 — 같은 기록은 목록에서 처음 맞는 것 하나로만 센다.
$DefenseRules = Compile-Rules @(
    @{ V = '위험'; L = '보안·시스템 등 주요 이벤트 로그를 지우는 명령'; R = @('(?i)(wevtutil(\.exe)?["'']?\s+(cl|clear-lo[g])\s+["'']?(security|system|windows powershell|microsoft-windows-(powershell|sysmon|windows defender|terminalservices)\S*)|clear-even[t]log\b.{0,400}-logname\s+["'']?(security|system|windows powershell)\b)') }
    @{ V = '주의'; L = '이벤트 로그를 지우는 명령'; R = @('(?i)(wevtutil(\.exe)?["'']?\s+(cl|clear-lo[g])\s|clear-even[t]log\b|remove-even[t]log\b)') }
    @{ V = '위험'; L = '파일 변경 기록(USN 저널)을 지우는 명령'; R = @('(?i)fsutil(\.exe)?["'']?\s+usn\s+deletejourna[l]') }
    @{ V = '주의'; L = '백신(Defender)을 끄거나 검사 제외를 넣는 명령'; R = @('(?i)(set-mp[p]reference\b.{0,400}-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|intrusionpreventionsystem)\s+(\$true|1)|add-mp[p]reference\b.{0,400}-exclusion(path|process|extension)|\bsc(\.exe)?\s+(stop|delete|config)\s+windefen[d])') }
    @{ V = '주의'; L = '방화벽을 끄는 명령'; R = @('(?i)netsh(\.exe)?["'']?\s+(advfirewall\s+set\s+\w+\s+state\s+of[f]|firewall\s+set\s+opmode\s+(mode=)?disabl[e])') }
)

$RecoveryRules = Compile-Rules @(
    @{ V = '위험'; L = '볼륨 섀도 복사본을 모두 지우는 명령'; R = @('(?i)vssadmin(\.exe)?["'']?\s+delete\s+shadow[s]\b.{0,400}(/all|/quiet)') }
    @{ V = '위험'; L = '섀도 복사본 저장 공간을 아주 작게 줄이는 명령'; R = @('(?i)vssadmin(\.exe)?["'']?\s+resize\s+shadowstorag[e]\b.{0,400}maxsize\s*=\s*\d{1,3}\s*mb\b') }
    @{ V = '위험'; L = 'WMI 로 섀도 복사본을 지우는 명령'; R = @('(?i)(wmic(\.exe)?["'']?\s.{0,400}shadowcop[y]\s+delete|win32_shadowcop[y].{0,400}(\.delete\(\)|remove-ciminstance|remove-wmiobject))') }
    @{ V = '위험'; L = '백업 목록(카탈로그)을 지우는 명령'; R = @('(?i)wbadmin(\.exe)?["'']?\s+delete\s+catalo[g]') }
    @{ V = '위험'; L = '윈도우 자동 복구를 끄는 명령'; R = @('(?i)bcdedit(\.exe)?["'']?\s.{0,400}(recoveryenable[d]\s+(no|off|false|0)\b|bootstatuspolic[y]\s+ignoreallfailures)') }
    @{ V = '주의'; L = '섀도 복사본을 지우는 명령'; R = @('(?i)vssadmin(\.exe)?["'']?\s+delete\s+shadow[s]\b') }
    @{ V = '주의'; L = '백업을 지우는 명령(보관 개수 정리일 수도 있음)'; R = @('(?i)wbadmin(\.exe)?["'']?\s+delete\s+(systemstatebacku[p]|backu[p])\b') }
)

$CredRules = Compile-Rules @(
    @{ V = '위험'; L = 'LSASS 메모리 덤프(비밀번호 탈취 시도)'; R = @('(?i)(comsvc[s](\.dll)?["'']?[\s,]+(#\s*24|mini[d]ump)|procdump(64)?(\.exe)?["'']?\s.{0,400}\bl[s]ass\b|\bout-mini[d]ump\b)') }
    @{ V = '위험'; L = '계정 데이터베이스(SAM·SECURITY) 복사'; R = @('(?i)reg(\.exe)?["'']?\s+save\s+["'']?(hklm|hkey_local_machine)\\(s[a]m|securit[y])\b') }
    @{ V = '위험'; L = 'AD 데이터베이스(ntds.dit) 복사'; R = @('(?i)(esentutl(\.exe)?["'']?\s.{0,400}/y\s.{0,400}ntds\.di[t]|harddiskvolumeshadowcopy\d*\\.*ntds\.di[t]|\b(copy|xcopy|robocopy|copy-item|cp)\b.{0,400}\\ntds\.di[t])') }
    @{ V = '위험'; L = '알려진 공격 도구 실행'; R = @('(?i)\b(mimi[k]atz|lazag[n]e|rub[e]us|sharp[h]ound|nano[d]ump|safety[k]atz)\b') }
    @{ V = '주의'; L = 'AD 데이터베이스 내보내기(IFM — 백업일 수도 있음)'; R = @('(?i)ntdsutil(\.exe)?["'']?\s.{0,400}\b(ifm|create\s+full)\b') }
    @{ V = '주의'; L = 'SYSTEM 레지스트리 복사'; R = @('(?i)reg(\.exe)?["'']?\s+save\s+["'']?(hklm|hkey_local_machine)\\syste[m]\b') }
    @{ V = '위험'; L = '채굴 풀 접속·채굴 프로그램 실행'; R = @('(?i)(stratum\+(tc[p]|ssl|tls)://|(^|[\\/\s"])(xmri[g]|xmr-stak|minerd|cpuminer|nbminer|lolminer|ethminer|phoenixminer|srbminer|teamredminer|nanominer)(\.exe)?(["\s]|$))') }
    @{ V = '주의'; L = '대량 복사 도구로 바깥에 올리기(rclone)'; R = @('(?i)rclon[e](\.exe)?["'']?\s+(copy|sync|move)\b') }
)

# 알려진 설치 스크립트(받아서 바로 실행하는 공식 설치 방법)는 '위험' 에서 뺀다 — 아래 '주의' 로 떨어진다.
$KnownInstall = '(?i)(chocolatey\.org/install|community\.chocolatey\.org|get\.scoop\.sh|dot\.net/v1/dotnet-install|aka\.ms/install-powershell|raw\.githubusercontent\.com/microsoft/|christitus\.com/win)'
$PsRules = Compile-Rules @(
    @{ V = '위험'; L = '비밀번호 탈취 도구 명령'; R = @('(?i)(invoke-mimi[k]atz|sekurl[s]a::|lsad[u]mp::|privilege::debu[g]|kerberos::(golde[n]|pt[t]))') }
    @{ V = '위험'; L = '백신 검사(AMSI) 우회'; R = @('(?i)(amsiinit[f]ailed|amsi[u]tils|amsiscan[b]uffer)') }
    @{ V = '위험'; L = 'AD·Kerberos 공격 도구'; R = @('(?i)(invoke-kerberoas[t]|invoke-bloodhoun[d]|invoke-sharphoun[d]|invoke-rubeu[s]|get-gpppasswor[d]|invoke-dcsyn[c]|invoke-smbexe[c]|invoke-wmiexe[c])') }
    @{ V = '위험'; L = '메모리에 코드를 넣어 실행'; R = @('(?i)(invoke-shellcod[e]|invoke-reflectivepeinjectio[n]|invoke-dllinjectio[n])') }
    @{ V = '위험'; L = '인터넷에서 받아 바로 실행'; N = $KnownInstall; A = 1; R = @('(?i)(download[s]tring|download[d]ata|invoke-web[r]equest|invoke-rest[m]ethod|\biw[r]\b|\bir[m]\b)', '(?i)(\bie[x]\b|invoke-e[x]pression)') }
    @{ V = '위험'; L = 'base64 를 풀어 바로 실행'; A = 1; R = @('(?i)frombase64[s]tring', '(?i)(\bie[x]\b|invoke-e[x]pression)') }
    @{ V = '위험'; L = '역방향 셸(바깥으로 명령 창 연결)'; R = @('(?i)net\.sockets\.tcp[c]lient', '(?i)getstrea[m]', '(?i)(\bie[x]\b|invoke-e[x]pression|cmd(\.exe)?["'']?\s+/c\b|start-proces[s]|diagnostics\.process\]::star[t])') }
    @{ V = '주의'; L = '인터넷에서 내려받기'; R = @('(?i)(download[s]tring|download[d]ata|download[f]ile|net\.web[c]lient)') }
    @{ V = '주의'; L = 'base64 를 풀어 프로그램(어셈블리) 불러오기'; R = @('(?i)frombase64[s]tring', '(?i)assembly\]::loa[d]\s*\(') }
)
$PsRisk = @($PsRules | Where-Object { $_.V -eq '위험' })
$EncRx = New-Rx '(?i)(powershell|pwsh)(\.exe)?["'']?\s+(.{0,400}?\s)?[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+["'']?([A-Za-z0-9+/]{40,}={0,2})'

# 이름으로 아는 도구(실행 중·실행 흔적)
$ToolRules = Compile-Rules @(
    @{ V = '위험'; L = '채굴 프로그램'; R = @('(?i)^(xmri[g]|xmr-stak\w*|minerd|cpuminer\w*|nbminer|lolminer|ethminer|phoenixminer|srbminer\w*|teamredminer|nanominer|t-rex|gminer)(\.exe)?$') }
    @{ V = '위험'; L = '비밀번호 탈취 도구'; R = @('(?i)^(mimi[k]atz|mimi[d]rv|lazag[n]e|safety[k]atz|pwdump\d*|fgdump|gsecdump|nano[d]ump)(\.exe)?$') }
    @{ V = '위험'; L = 'AD 공격·정찰 도구'; R = @('(?i)^(rub[e]us|sharp[h]ound|kerbrut[e]|sharpvie[w])(\.exe)?$') }
    @{ V = '주의'; L = '파일 대량 전송 도구(유출에 자주 쓰임)'; R = @('(?i)^(rclon[e]|megasync|megacmd\w*|mega-cmd\w*)(\.exe)?$') }
    @{ V = '주의'; L = '터널링·원격 포트 열기 도구'; R = @('(?i)^(ngrok|frpc|frps|chisel|plink|ligolo\w*)(\.exe)?$') }
    @{ V = '주의'; L = '네트워크 스캐너'; R = @('(?i)^(advanced_ip_scanner|advanced ip scanner|netscan|ipscan\w*|angryip\w*|nmap|masscan)(\.exe)?$') }
    @{ V = '주의'; L = 'AD 조회 도구'; R = @('(?i)^(adfind)(\.exe)?$') }
)

# 원격 제어 도구 — 정상 업무에도 쓰므로 '참고'(설치한 적 없다면 확인)
$RemoteTools = @(
    @{ L = 'AnyDesk'; R = 'anydesk' }
    @{ L = 'TeamViewer'; R = 'teamviewer' }
    @{ L = 'ScreenConnect(ConnectWise Control)'; R = 'screenconnect|connectwise control' }
    @{ L = 'Atera'; R = '\batera' }
    @{ L = 'Splashtop'; R = 'splashtop|\\srservice\.exe|\\srmanager\.exe' }
    @{ L = 'RustDesk'; R = 'rustdesk' }
    @{ L = 'Supremo'; R = 'supremo' }
    @{ L = 'Ammyy Admin'; R = 'ammyy' }
    @{ L = 'Remote Utilities'; R = 'rutserv|rfusclient|remote utilities' }
    @{ L = 'NetSupport'; R = 'netsupport|\\client32\.exe' }
    @{ L = 'LogMeIn·GoTo'; R = 'logmein|gotoassist|goto resolve|gotomypc' }
    @{ L = 'Chrome 원격 데스크톱'; R = 'remoting_host|chrome remote desktop' }
    @{ L = 'MeshCentral'; R = 'meshagent' }
    @{ L = 'VNC'; R = 'winvnc|tvnserver|vncserver|ultravnc|tightvnc|realvnc' }
    @{ L = 'DWService'; R = 'dwagent|dwservice' }
    @{ L = 'ToDesk'; R = 'todesk' }
    @{ L = 'Zoho Assist'; R = 'zohoassist|zoho assist|zaservice' }
    @{ L = 'NinjaOne'; R = 'ninjarmm' }
    @{ L = 'Tactical RMM'; R = 'tacticalrmm|tacticalagent' }
    @{ L = 'Kaseya'; R = 'kaseya|\\agentmon\.exe' }
    @{ L = 'Action1'; R = '\baction1' }
)

# 웹셸 — 확실한 모양(위험)과 최근 바뀐 파일에서만 보는 함수(주의)
$WebStrong = Compile-Rules @(
    @{ L = 'eval 로 요청값 실행(ASPX·ASP 웹셸 모양)'; R = @('(?i)eval\s*\(\s*request') }
    @{ L = '요청값을 unsafe 로 실행(JScript 웹셸 모양)'; R = @('(?i)request(\s*\.\s*(item|form|querystring))?\s*\[[^\]]{1,40}\]\s*,\s*["'']unsaf[e]["'']') }
    @{ L = 'Execute 로 요청값 실행(ASP 웹셸 모양)'; R = @('(?i)\b(execute|executeglobal)\s*\(?\s*request\b') }
    @{ L = '요청값을 명령·코드로 실행(PHP 웹셸 모양)'; R = @('(?i)(?<![\w$>:])(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*(?:@?(?:base64_decode|gzinflate|str_rot13)\s*\(\s*)*\$_(get|post|request|cookie|server)\b') }
    @{ L = '요청값을 함수 이름으로 호출(PHP 웹셸 모양)'; R = @('(?i)\$_(get|post|request|cookie)\s*\[[^\]]{1,40}\]\s*\(\s*\$_(get|post|request|cookie)') }
    @{ L = '압축·인코딩한 코드를 eval(PHP 난독화 웹셸 모양)'; R = @('(?i)(?<![\w$>:])eval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13)\s*\(') }
    @{ L = '요청값으로 시스템 명령 실행(JSP 웹셸 모양)'; R = @('(?i)(runtime\.getruntime\(\)\.exec|new\s+processbuilder)\s*\([^;]{0,80}request\.getparameter') }
    @{ L = '요청 데이터를 풀어 어셈블리로 불러옴(ASPX 고급 웹셸 모양)'; R = @('(?i)assembly\s*\.\s*load\s*\(', '(?i)request\s*\.\s*(binaryread|inputstream|form|item|cookies|params)', '(?i)(frombase64string|transformfinalblock|createdecryptor)') }
    @{ L = '요청 데이터를 풀어 클래스로 불러옴(JSP 고급 웹셸 모양)'; R = @('(?i)defineclass', '(?i)request', '(?i)(cipher|aes|base64)') }
    @{ L = '요청값으로 cmd 실행(ASPX 웹셸 모양)'; R = @('(?i)process(startinfo|\.start)', '(?i)request\s*(\.\s*(item|form|querystring|params))?\s*\[', '(?i)(cmd\.exe|"cmd"|''cmd'')') }
    @{ L = 'WScript.Shell 로 요청값 실행(ASP 웹셸 모양)'; R = @('(?i)wscript\.shell', '(?i)request\s*(\.\s*(form|querystring|item))?\s*\(', '(?i)\.(exec|run)\s*\(') }
)
# web.config 웹셸: 자기 자신(.config)을 ASP 로 실행하게 처리기를 붙이고 그 아래에 <% … %> 를 넣는 모양
$WebConfigRules = Compile-Rules @(
    @{ V = '위험'; L = 'web.config 가 자기 자신을 스크립트로 실행(웹셸 모양)'; R = @('<%', '(?i)(path\s*=\s*"\*?\.confi[g]"|scriptprocessor\s*=\s*"[^"]{0,200}asp\.dl[l]")') }
    @{ V = '주의'; L = 'web.config 안에 서버 스크립트 코드(<% … %>)'; R = @('<%') }
    @{ V = '주의'; L = 'web.config 가 .config 파일을 처리기로 실행하게 설정'; R = @('(?i)path\s*=\s*"\*?\.confi[g]"') }
)
$WebWeak = Compile-Rules @(
    @{ L = 'Process.Start'; R = @('(?i)process(startinfo|\.start)') }
    @{ L = 'cmd.exe'; R = @('(?i)cmd\.exe') }
    @{ L = 'WScript.Shell'; R = @('(?i)wscript\.shell') }
    @{ L = 'Assembly.Load'; R = @('(?i)assembly\s*\.\s*load\s*\(') }
    @{ L = 'FromBase64String'; R = @('(?i)frombase64string') }
    @{ L = 'shell_exec·passthru·system'; R = @('(?i)((?<![\w$>:])(shell_exec|passthru|proc_open|popen)\s*\(|(?<![\w$>:])system\s*\(\s*\$)') }
    @{ L = 'Runtime.exec'; R = @('(?i)runtime\.getruntime\(\)\.exec') }
)

# 수상한 자동 실행 명령인가 — @{ lvl; why } 또는 $null
function Get-CmdRisk([string]$Cmd) {
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd)
    foreach ($r in $script:BadCmd) { if (Test-RuleRx $c $r.RX) { return @{ lvl = $r.V; why = $r.L } } }
    $paths = @(Get-CmdPaths $c)
    foreach ($p in $paths) { if ((Get-PathClass $p) -eq 'strong') { return @{ lvl = '위험'; why = ('임시·공용 폴더의 파일을 실행: ' + $p) } } }
    foreach ($p in $paths) { if ((Get-PathClass $p) -eq 'temp') { return @{ lvl = '주의'; why = ('임시 폴더의 파일을 실행(관리 스크립트일 수도 있음): ' + $p) } } }
    if ($c -match '(?i)(^|[\\"\s])(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd)(\.exe)?("|\s|$)') {
        foreach ($p in $paths) { if ((Get-PathClass $p) -eq 'weak') { return @{ lvl = '주의'; why = ('사용자 폴더의 스크립트·DLL 을 실행: ' + $p) } } }
    }
    return $null
}

# 디지털 서명 확인 — 몇 개 파일(최대 40개)에만. 결과: '유효(서명자)' · '없음·깨짐(상태)' · ''(모름)
function Get-SignState([string]$Path) {
    if (-not $Path) { return '' }
    $ck = $Path.ToLower()
    if ($script:SigCache.ContainsKey($ck)) { return $script:SigCache[$ck] }
    if ($script:SigCount -ge 40) {
        # 상한에 닿으면 서명을 보지 않고(모름) 원래 등급으로 판정한다 — 그 사실을 점검 메모에 한 번 남긴다
        if (-not $script:SigCapNoted -and $script:Cur) { $script:SigCapNoted = $true; Add-Note '서명 확인 상한(40개)에 닿아 그 뒤 파일은 서명을 보지 않고 원래 등급으로 판정함' }
        return ''
    }
    $res = Get-SignStateRaw $Path
    $script:SigCache[$ck] = $res
    return $res
}

function Get-SignStateRaw([string]$Path) {
    $why = Test-LocalChain $Path
    if ($why) { if ($why -like '재분석*') { [void]$script:ReparseSkips.Add('서명 확인 ' + $why) }; return '' }
    $script:SigCount++
    try {
        $sg = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ([string]$sg.Status -eq 'Valid') {
            $who = ''
            if ($sg.SignerCertificate) { $who = ([string]$sg.SignerCertificate.Subject) -replace '^CN=("[^"]+"|[^,]+).*$', '$1' }
            return ('유효(' + $who + ')')
        }
        return ('없음·깨짐(' + [string]$sg.Status + ')')
    } catch { return '' }
}

# 대입 뒤 성공 고르기: 같은 출발지 실패가 20번 이상 쌓였고 마지막 실패가 성공 전 24시간 안일 때만.
# 성공(익명·컴퓨터 계정 빼고)이 있으면 셈을 0 으로 되돌린다 — 한 달 동안 드문드문 틀린 사무실 공인 IP 를 대입으로 보지 않게.
# Fails: 실패 시각(오름차순), Succs: 성공 @{ t = 시각 … }(오름차순). 돌려줌: 걸린 성공(before = 쌓인 실패 수)
function Find-BruteSuccess($Fails, $Succs) {
    $out = @()
    $fi = 0; $cnt = 0; $last = $null
    foreach ($sc in $Succs) {
        while ($fi -lt $Fails.Count -and $Fails[$fi] -lt $sc.t) { $cnt++; $last = $Fails[$fi]; $fi++ }
        if ($cnt -ge 20 -and $null -ne $last -and ($sc.t - $last).TotalHours -le 24) { $sc.before = $cnt; $out += $sc }
        $cnt = 0
    }
    return $out
}

# Defender 경로 제외 중 '너무 넓음(위험)': 시스템 드라이브 루트·윈도우 폴더·%windir%\Temp·사용자 프로필·
# 사용자 TEMP·AppData·공용·다운로드. 다른 드라이브 루트(D:\)·앱 전용 temp(D:\App\temp)·C:\Temp 는 주의.
$BadExclPathRx = @('^SYS:$', '^\*$', '^SYS:\\(windows|windows\\temp|programdata|perflogs|users)$', '^[a-z]:\\users\\[^\\]+$', '^[a-z]:\\users\\public$',
    '^[a-z]:\\users\\[^\\]+\\(downloads|desktop)$', '\\appdata(\\(local|roaming|locallow))?$', '\\appdata\\local\\temp$')
function Test-BadExclusionPath([string]$q) {
    $sd = ([string]$env:SystemDrive).ToLower().TrimEnd(':').TrimEnd('\')
    if (-not $sd) { $sd = 'c' }
    foreach ($x in $script:BadExclPathRx) { if ($q -match $x.Replace('SYS', [regex]::Escape($sd))) { return $true } }
    return $false
}

# 새로 설치한 지 30일 안인 윈도우에서 설치 시각 이전이나 설치 뒤 1시간 안에 지운 것 = 이미지 제작·첫 설정 때 남은 기록으로 본다
function Test-ImageBuildClear($When, $Install, $Now) {
    if (-not ($When -is [datetime]) -or -not ($Install -is [datetime])) { return $false }
    if (($Now - $Install).TotalDays -gt 30) { return $false }
    return ($When -le $Install.AddHours(1))
}

$RxPrintable = New-Rx '[^\x20-\x7E\t\r\n\uAC00-\uD7A3]'
# 인코딩된 명령(-EncodedCommand, UTF-16LE base64) 풀기. 기록이 잘려 4의 배수가 아니면 앞부분(4의 배수만큼)만 풀어 본다.
# 돌려줌: @{ ok; partial; text; why }
function Get-B64Text([string]$B64) {
    $r = @{ ok = $false; partial = $false; text = ''; why = '' }
    $s = ([string]$B64).Trim()
    $bytes = $null
    try { $bytes = [Convert]::FromBase64String($s) } catch { }
    if ($null -eq $bytes) {
        $c = $s.TrimEnd('=')
        $n = $c.Length - ($c.Length % 4)
        if ($n -lt 8) { $r.why = '기록이 잘려 풀지 못함'; return $r }
        try { $bytes = [Convert]::FromBase64String($c.Substring(0, $n)); $r.partial = $true } catch { $r.why = 'base64 모양이 아니라 풀지 못함'; return $r }
    }
    $len = $bytes.Length - ($bytes.Length % 2)
    if ($len -le 0) { $r.why = '기록이 잘려 풀지 못함'; return $r }
    $t = [System.Text.Encoding]::Unicode.GetString($bytes, 0, $len)
    # UTF-16LE 글로 풀리지 않으면(글자 대부분이 제어·이상한 글자) 까닭만 남긴다
    $ok = 0
    try { $ok = $script:RxPrintable.Replace($t, '').Length } catch { Add-RxTimeout }
    if ($t.Length -eq 0 -or $ok -lt ($t.Length * 0.8)) { $r.why = '글자로 풀리지 않음(UTF-16 이 아님)'; $r.partial = $false; return $r }
    $r.ok = $true; $r.text = $t
    return $r
}

function New-Row([string]$Kind, [string]$Level, [string]$Name, $Time, [string]$Text, [string]$Why, [string]$Sid = '') {
    [pscustomobject]@{ 종류 = $Kind; 등급 = $Level; 이름 = $Name; 시각 = (Format-Time $Time); 내용 = (Hide-Secret $Text); 이유 = $Why; SID = $Sid }
}

# ───────────────────────── 점검 틀 ─────────────────────────
$Checks = New-Object System.Collections.ArrayList
$F = New-Object System.Collections.ArrayList
$CmdRows = New-Object System.Collections.ArrayList
$CapNotes = New-Object System.Collections.ArrayList
$ErrRows = New-Object System.Collections.ArrayList
$ReparseSkips = New-Object System.Collections.ArrayList
$CorpusCapped = $false
$Cur = $null
$Corpus = $null
$WebShellNames = @()

function Write-Out([string]$Text, [string]$Color = '', [switch]$NoNewline) {
    $Text = Clean-Ctl $Text
    if ($script:UseColor -and $Color) { Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewline }
    else { Write-Host $Text -NoNewline:$NoNewline }
}

function Add-F([string]$Level, [string]$Title, [string]$Seen, [string]$Why, [string]$How) {
    [void]$script:F.Add([pscustomobject]@{ No = $script:Cur.No; Check = $script:Cur.Name; Level = $Level; Title = (Clean-Ctl $Title); Seen = (Clean-Ctl $Seen); Why = $Why; How = $How })
}

function Add-Note([string]$Msg) { [void]$script:Cur.Notes.Add((Clean-Ctl $Msg)) }

# 점검 일부가 오류로 끝났음을 남긴다 — 그 항목은 '이상 없음' 이 아니라 '점검 실패' 로 보인다
function Add-Fail([string]$Msg) {
    $m = Hide-Secret (([string]$Msg -split "`n")[0]) 160
    if (-not $script:Cur.Failed) { $script:Cur.Failed = $m }
    Add-Note ('점검 실패: ' + $m)
    [void]$script:ErrRows.Add([pscustomobject]@{ 점검 = $script:Cur.No; 이름 = $script:Cur.Name; 종류 = '실패'; 내용 = $m; 줄 = '' })
}

function Invoke-Check([int]$No, [string]$Name, [scriptblock]$Body) {
    $script:Cur = [pscustomobject]@{ No = $No; Name = $Name; Notes = (New-Object System.Collections.ArrayList); State = ''; Failed = ''; Risk = 0; Warn = 0; Info = 0 }
    [void]$script:Checks.Add($script:Cur)
    Write-Out ('[{0,2}/{1}] {2} ... ' -f $No, $script:Total, $Name) -NoNewline
    $global:Error.Clear()
    $script:RxTmoCheck = 0
    $script:RxLimitHit = $false
    $script:SigCapNoted = $false
    try { & $Body } catch {
        $msg = Hide-Secret (([string]$_.Exception.Message -split "`n")[0]) 160
        $ln = ''
        try { $ln = [string]$_.InvocationInfo.ScriptLineNumber } catch { }
        if (-not $script:Cur.Failed) { $script:Cur.Failed = $msg }
        Add-Note ('점검 실패(오류: ' + $msg + ')')
        [void]$script:ErrRows.Add([pscustomobject]@{ 점검 = $No; 이름 = $Name; 종류 = '실패(점검 중단)'; 내용 = $msg; 줄 = $ln })
    }
    # 조용히 넘어간 오류도 details\errors.tsv 에 남긴다(없는 이벤트·없는 로그는 빼고, 점검마다 20개까지)
    $k = 0
    foreach ($er in @($global:Error)) {
        $fq = ''
        try { $fq = [string]$er.FullyQualifiedErrorId } catch { }
        if ($fq -like 'NoMatching*') { continue }
        $k++
        if ($k -gt 20) { break }
        $ln = ''
        try { $ln = [string]$er.InvocationInfo.ScriptLineNumber } catch { }
        [void]$script:ErrRows.Add([pscustomobject]@{ 점검 = $No; 이름 = $Name; 종류 = '경고'; 내용 = (Hide-Secret (([string]$er -split "`n")[0]) 160); 줄 = $ln })
    }
    if ($script:RxTmoCheck -gt 0) { Add-Note ('정규식 시간 초과로 판정 못 한 곳 ' + $script:RxTmoCheck + '개') }
    if ($script:RxLimitHit) { Add-Fail '정규식 시간 초과가 이 점검에서 50번에 닿아 나머지 판정을 멈춤' }
    $mine = @($script:F | Where-Object { $_.No -eq $No })
    $script:Cur.Risk = @($mine | Where-Object { $_.Level -eq '위험' }).Count
    $script:Cur.Warn = @($mine | Where-Object { $_.Level -eq '주의' }).Count
    $script:Cur.Info = @($mine | Where-Object { $_.Level -eq '참고' }).Count
    if ($script:Cur.Risk -gt 0) { Write-Out ('위험 ' + $script:Cur.Risk + ' ') 'Red' -NoNewline }
    if ($script:Cur.Warn -gt 0) { Write-Out ('주의 ' + $script:Cur.Warn + ' ') 'Yellow' -NoNewline }
    if ($script:Cur.Failed) {
        if ($script:Cur.Risk -eq 0 -and $script:Cur.Warn -eq 0) { Write-Out ('점검 실패(오류: ' + $script:Cur.Failed + ') ') 'DarkYellow' -NoNewline }
        else { Write-Out '· 일부 점검 실패 ' 'DarkYellow' -NoNewline }
    } elseif ($script:Cur.Risk -eq 0 -and $script:Cur.Warn -eq 0) {
        if ($script:Cur.State) { Write-Out ($script:Cur.State + ' ') 'DarkGray' -NoNewline } else { Write-Out '이상 없음 ' 'Green' -NoNewline }
    }
    if ($script:Cur.Info -gt 0) { Write-Out ('참고 ' + $script:Cur.Info) 'Gray' -NoNewline }
    Write-Out ''
    foreach ($n in $script:Cur.Notes) { Write-Out ('        · ' + $n) 'DarkGray' }
}

# 명령 기록 모으기(4·5·6·7·9 번 점검이 함께 씀) — 기간·개수 제한
function Get-Corpus {
    if ($null -ne $script:Corpus) { return }
    $c = New-Object System.Collections.ArrayList
    $script:CorpusInfo = @{ c4688 = 0; c4688cmd = 0; d4688 = $false; sysmon = 0; ps400 = 0; ps4104 = 0; hist = 0 }
    $capBefore = $script:CapNotes.Count
    $ci = $script:CorpusInfo
    # 1) 보안 로그 4688 프로세스 생성(감사를 켠 경우만 있음)
    $r = Get-Ev -Filter @{ LogName = 'Security'; Id = 4688; StartTime = $script:Since } -Max 20000
    $ci.d4688 = $r.denied
    foreach ($ev in $r.ev) {
        $p = $ev.Properties
        $img = [string]$p[5].Value
        $cmd = ''
        if ($p.Count -gt 8) { $cmd = [string]$p[8].Value }
        if ($cmd) { $ci.c4688cmd++ } else { $cmd = $img }
        $par = ''
        if ($p.Count -gt 13) { $par = [string]$p[13].Value }
        [void]$c.Add([pscustomobject]@{ Src = '프로세스 생성(4688)'; Time = $ev.TimeCreated; Text = (Cut-Text $cmd); Image = $img; Parent = $par; Path = '' })
        $ci.c4688++
    }
    # 2) Sysmon 프로세스 생성(설치한 경우만)
    $r = Get-Ev -Filter @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $script:Since } -Max 5000
    foreach ($ev in $r.ev) {
        $d = Get-EvData $ev
        [void]$c.Add([pscustomobject]@{ Src = 'Sysmon 프로세스 생성'; Time = $ev.TimeCreated; Text = (Cut-Text ([string]$d['CommandLine'])); Image = [string]$d['Image']; Parent = [string]$d['ParentImage']; Path = '' })
        $ci.sysmon++
    }
    # 3) Windows PowerShell 400 — PowerShell 을 띄운 명령줄
    $r = Get-Ev -Filter @{ LogName = 'Windows PowerShell'; Id = 400; StartTime = $script:Since } -Max 3000
    foreach ($ev in $r.ev) {
        $t = ''
        try { $t = [string]$ev.Properties[2].Value } catch { }
        if ($t -notmatch 'HostApplication=([^\r\n]*)') { continue }
        $cmd = $matches[1]
        # 이번 실행 자신(같은 프로세스 번호 + 이번 실행 시작 뒤)만 뺀다 — 파일 이름으로 빼면 공격자가 그 이름 뒤에 숨을 수 있다
        if ($ev.ProcessId -eq $script:SelfPid -and $ev.TimeCreated -ge $script:SelfStart) { continue }
        [void]$c.Add([pscustomobject]@{ Src = 'PowerShell 시작 기록(400)'; Time = $ev.TimeCreated; Text = (Cut-Text $cmd); Image = ''; Parent = ''; Path = '' })
        $ci.ps400++
    }
    # 4) PowerShell 4104 스크립트 블록(이 스크립트 자신의 기록은 뺀다)
    $r = Get-Ev -Filter @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $script:Since } -Max 3000
    foreach ($ev in $r.ev) {
        $p = $ev.Properties
        $path = ''
        if ($p.Count -gt 4) { $path = [string]$p[4].Value }
        # 이번 실행 자신의 블록만 뺀다: 같은 프로세스 번호 + 스크립트 전체 경로 완전 일치(대소문자 무시) + 이번 실행 시작 뒤
        if ($script:SelfPath -and $path -eq $script:SelfPath -and $ev.ProcessId -eq $script:SelfPid -and $ev.TimeCreated -ge $script:SelfStart) { continue }
        # 윈도우에 딸린 마이크로소프트 모듈 폴더(System32·SysWOW64 의 WindowsPowerShell\v1.0\Modules)만 뺀다
        if ($path -match '(?i)^[a-z]:\\windows\\(system32|syswow64)\\windowspowershell\\v1\.0\\modules\\') { continue }
        [void]$c.Add([pscustomobject]@{ Src = 'PowerShell 스크립트 블록(4104)'; Time = $ev.TimeCreated; Text = (Cut-Text ([string]$p[2].Value)); Image = ''; Parent = ''; Path = $path })
        $ci.ps4104++
    }
    # 5) PowerShell 입력 기록(PSReadLine) — 사용자별, 끝 20000줄
    foreach ($ud in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)) {
        $hf = Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        $why = Test-LocalChain $hf
        if ($why -like '재분석*' -or $why -like '네트워크*') { [void]$script:ReparseSkips.Add('입력 기록 ' + $ud.Name + ': ' + $why); continue }
        if ($why) { continue }
        $fi = $script:ChainItem
        if (-not $fi) { continue }
        $lines = @((Read-TextShared $hf 4194304 -Tail) -split "`r?`n")
        if ($lines.Count -gt 20000) { $lines = $lines[($lines.Count - 20000)..($lines.Count - 1)] }
        $src = ('PowerShell 입력 기록({0}, 파일 수정 {1})' -f $ud.Name, $fi.LastWriteTime.ToString('yyyy-MM-dd'))
        foreach ($ln in $lines) {
            if (-not $ln.Trim()) { continue }
            [void]$c.Add([pscustomobject]@{ Src = $src; Time = $null; Text = (Cut-Text $ln); Image = ''; Parent = ''; Path = '' })
            $ci.hist++
        }
    }
    if ($script:CapNotes.Count -gt $capBefore) { $script:CorpusCapped = $true }
    $script:Corpus = $c
}

# 클라우드·관리 에이전트(Azure 확장·SCCM·AWS·Google 등)가 두는 자리의 스크립트가 그 회사 주소에서만 내려받는가
$AgentPathRx = New-Rx '(?i)^[a-z]:\\(packages\\plugins\\|windowsazure\\|program files\\microsoft\\exchange server\\|windows\\ccm\\|windows\\ccmcache\\|windows\\ccmsetup\\|program files\\amazon\\|programdata\\amazon\\|program files\\microsoft monitoring agent\\|program files\\azure connected machine agent\\|program files\\google\\compute engine\\)'
$VendorHostRx = New-Rx '(?i)^([a-z0-9-]+\.)*(microsoft\.com|windows\.net|azure\.com|azure\.net|azureedge\.net|msedge\.net|windowsupdate\.com|amazonaws\.com|amazon\.com|googleapis\.com|google\.com|gstatic\.com)$'
function Test-AgentScript($Item, [string]$Text) {
    $path = [string]$Item.Path
    if (-not $path -or -not (Test-RuleRx $path @($script:AgentPathRx))) { return $false }
    $hosts = @()
    try { $hosts = @($script:RxUrlHost.Matches($Text) | ForEach-Object { $_.Groups[1].Value }) } catch { Add-RxTimeout; return $false }
    if ($hosts.Count -eq 0) {
        # 주소가 변수에 담겨 글에 안 보이면: 그 스크립트 파일이 마이크로소프트·클라우드 회사 서명일 때만 에이전트로 본다
        return ((Get-SignState $path) -match '^유효\((Microsoft|Amazon|Google)')
    }
    foreach ($hn in $hosts) { if (-not (Test-RuleRx $hn @($script:VendorHostRx))) { return $false } }
    return $true
}

# 규칙에 맞는 기록을 규칙별로 모은다(한 기록은 처음 맞는 규칙 하나에만).
function Find-Rules($Items, $Rules) {
    $res = [ordered]@{}
    foreach ($e in $Items) {
        $t = [string]$e.Text
        if (-not $t) { continue }
        foreach ($r in $Rules) {
            if ($r.NX -and (Test-RuleRx $t @($r.NX))) { continue }
            if (-not (Test-RuleRx $t $r.RX)) { continue }
            $lvl = $r.V; $lab = $r.L
            # Program Files 의 PowerShell 모듈 폴더 스크립트가 마이크로소프트 서명이면(PowerShellGet 등) 내용 낱말만 같은 것 — 뺀다
            if ($lvl -eq '위험' -and [string]$e.Path -match '(?i)^[a-z]:\\program files( \(x86\))?\\(windowspowershell|powershell)\\(modules|7)\\' -and (Get-SignState ([string]$e.Path)) -like '유효(Microsoft*') { break }
            if ($lvl -eq '위험' -and $r.A -and (Test-AgentScript $e $t)) { $lvl = '주의'; $lab = $r.L + ' — 관리 에이전트 자리의 스크립트, 제조사 주소' }
            if (-not $res.Contains($lab)) { $res[$lab] = @{ rule = $r; lvl = $lvl; n = 0; f = $null; l = $null; ex = ''; src = @{} } }
            $h = $res[$lab]
            $h.n++
            $h.src[[string]$e.Src] = 1
            if ($e.Time) {
                $tt = [datetime]$e.Time
                if ($null -eq $h.f -or $tt -lt $h.f) { $h.f = $tt }
                if ($null -eq $h.l -or $tt -gt $h.l) { $h.l = $tt }
            }
            if (-not $h.ex) { $h.ex = Get-Excerpt $t $r.RX[0] }
            break
        }
    }
    return $res
}

# 맞은 곳 앞뒤를 비밀 가림 뒤 200자로.
function Get-Excerpt([string]$t, $Rx) {
    $at = 0
    try { $x0 = $Rx.Match($t); if ($x0.Success) { $at = $x0.Index } } catch { Add-RxTimeout }
    $st = [Math]::Max(0, $at - 1000)
    $m = Hide-Secret $t.Substring($st, [Math]::Min(2000, $t.Length - $st)) 0
    $x = $null
    try { $x = $Rx.Match($m) } catch { }
    $start = 0
    if ($x -and $x.Success) { $start = [Math]::Max(0, $x.Index - 40) }
    $len = [Math]::Min(400, $m.Length - $start)
    return (Hide-Secret $m.Substring($start, $len) 200)
}

function Format-Period($f, $l) {
    if ($f -is [datetime]) { return ($f.ToString('yyyy-MM-dd HH:mm') + ' ~ ' + $l.ToString('yyyy-MM-dd HH:mm')) }
    return '시각 없음(입력 기록 파일)'
}

function Add-RuleFindings($Res, [string]$Why, [string]$How, [string]$Tag) {
    foreach ($k in @($Res.Keys)) {
        $h = $Res[$k]
        $srcs = (@($h.src.Keys) | Sort-Object) -join ', '
        $seen = ('{0}건 · {1}' -f $h.n, (Format-Period $h.f $h.l)) + "`n" + '출처: ' + $srcs + "`n" + '예: ' + $h.ex
        Add-F $h.lvl $k $seen $Why $How
        [void]$script:CmdRows.Add([pscustomobject]@{ 점검 = $Tag; 등급 = $h.lvl; 내용 = $k; 건수 = $h.n; 처음 = (Format-Time $h.f); 마지막 = (Format-Time $h.l); 출처 = $srcs; 예 = $h.ex })
    }
}

# 실행 중인 프로세스(7·8·9 번 점검이 함께 씀)
$Procs = @{}
$ProcsErr = ''
try { foreach ($p in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) { $Procs[[int]$p.ProcessId] = $p } } catch { $ProcsErr = [string]$_.Exception.Message }

# ───────────────────────── 시작 ─────────────────────────
Write-Out ''
Write-Out ('  ' + $Product + ' (윈도우) 판 ' + $Version) 'Cyan'
Write-Out ('  컴퓨터 ' + $HostName + ' · ' + $OsName + ' · 최근 ' + $DaysN + '일 · ' + $Now.ToString('yyyy-MM-dd HH:mm'))
Write-Out ('  ' + $Limit) 'Cyan'
Write-Out '  읽기만 합니다. 아무것도 바꾸지 않고, 인터넷에 접속하거나 점검 결과를 바깥으로 보내지 않습니다.'
Write-Out '  (도메인 PC 는 관리자 그룹 이름을 표시할 때 윈도우가 사내 도메인 컨트롤러에 물을 수 있습니다. 서명 확인 몇 건은 머리말 참고.)' 'DarkGray'
if ($OutMoved) { Write-Out ('  ' + $OutMoved) 'Yellow' }
if (-not $OutAclOk) { Write-Out '  이 드라이브는 폴더 권한 설정을 지원하지 않아 결과 폴더 권한을 제한하지 못했습니다. 결과 폴더를 다른 사람이 볼 수 없는 곳으로 옮겨 두세요.' 'Yellow' }
if (-not $IsAdmin) { Write-Out '  관리자 권한이 아닙니다 — 볼 수 있는 것만 봅니다. 관리자 PowerShell 에서 다시 실행하면 더 많이 봅니다.' 'Yellow' }
Write-Out ''

# ── 1. 계정 ──
Invoke-Check 1 '계정(관리자 그룹·새 계정·숨은 계정)' {
    $rows = New-Object System.Collections.ArrayList
    $adminGroup = 'Administrators'
    try { $adminGroup = @(((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value -split '\\'))[-1] } catch { }
    $members = @()
    try {
        $g = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $adminGroup + ',group')
        $members = @($g.psbase.Invoke('Members') | ForEach-Object {
            $ap = [string]$_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
            $seg = @(($ap -replace '^WinNT://', '') -split '/')
            if ($seg.Count -ge 2) { $seg[$seg.Count - 2] + '\' + $seg[$seg.Count - 1] } else { $seg[0] }
        })
    } catch { Add-Fail ('관리자 그룹 구성원을 읽지 못함: ' + $_.Exception.Message) }
    foreach ($m in $members) { [void]$rows.Add([pscustomobject]@{ 구분 = '관리자 그룹'; 이름 = $m; 시각 = ''; 비고 = '' }) }
    if ($members.Count -gt 0) {
        Add-F '참고' ('관리자 그룹 구성원 ' + $members.Count + '명') ((@($members | Select-Object -First 20)) -join ', ') '관리자 권한 계정이 늘어나 있으면 침입자가 남긴 뒷문일 수 있습니다.' '모르는 계정이 있으면 누가 언제 넣었는지 보안 로그 4732 에서 확인하세요.'
    }

    if (-not $script:IsDC) {
        try {
            $users = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)
            if ($users.Count -gt 0) { $script:LocalSidPrefix = (([string]$users[0].SID) -replace '-\d+$', '') + '-' }
            foreach ($u in $users) {
                $state = '켜짐'
                if ($u.Disabled) { $state = '꺼짐' }
                [void]$rows.Add([pscustomobject]@{ 구분 = '로컬 계정'; 이름 = [string]$u.Name; 시각 = ''; 비고 = $state })
                if ([string]$u.Name -like '*$') {
                    Add-F '위험' ('이름이 $ 로 끝나는 숨은 로컬 계정: ' + $u.Name) ('계정 ' + $u.Name + ' (' + $state + ')') '이름 끝의 $ 는 net user 목록에서 계정을 숨기는 흔한 수법입니다. 정상 로컬 계정에는 거의 쓰지 않습니다.' '만든 사람·시각을 보안 로그 4720 에서 확인하세요. 지우기 전에 전문 조사를 받으세요(증거가 사라집니다).'
                }
                if ([string]$u.SID -match '-500$' -and -not $u.Disabled) { Add-F '참고' ('기본 관리자 계정(' + $u.Name + ')이 켜져 있음') ('계정 ' + $u.Name + ' 켜짐') '기본 관리자 계정은 이름이 알려져 있어 비밀번호 대입의 첫 대상이 됩니다.' '쓰지 않는다면 끄고, 쓴다면 길고 고유한 비밀번호인지 확인하세요.' }
                if ([string]$u.SID -match '-501$' -and -not $u.Disabled) { Add-F '참고' 'Guest 계정이 켜져 있음' ('계정 ' + $u.Name + ' 켜짐') 'Guest 계정은 비밀번호 없이 쓰일 수 있습니다.' '필요하지 않다면 끄는 것이 좋습니다.' }
            }
        } catch { Add-Fail ('로컬 계정 목록을 읽지 못함: ' + $_.Exception.Message) }
    }

    $r = Get-Ev -Filter @{ LogName = 'Security'; Id = 4720; StartTime = $Since } -Max 500
    if ($r.denied) { Add-Note '보안 로그(새 계정 4720·관리자 그룹 변경 4732): 권한 부족으로 건너뜀' }
    $made = @()
    foreach ($ev in $r.ev) {
        $nm = [string]$ev.Properties[0].Value
        $by = [string]$ev.Properties[4].Value
        $made += [pscustomobject]@{ T = $ev.TimeCreated; N = $nm; By = $by }
        [void]$rows.Add([pscustomobject]@{ 구분 = '새 계정(4720)'; 이름 = $nm; 시각 = (Format-Time $ev.TimeCreated); 비고 = ('만든 계정 ' + $by) })
    }
    foreach ($m in @($made | Where-Object { $_.N -like '*$' })) {
        Add-F '위험' ('이름이 $ 로 끝나는 계정을 만든 기록: ' + $m.N) ((Format-Time $m.T) + '  ' + $m.N + '  (만든 계정 ' + $m.By + ')') '컴퓨터 계정이 아닌 사용자 계정 이름 끝에 $ 를 붙이는 것은 계정을 숨기는 수법입니다.' '이 계정이 지금도 있는지, 관리자 그룹에 들어 있는지 확인하세요.'
    }
    $plain = @($made | Where-Object { $_.N -notlike '*$' })
    if ($plain.Count -gt 0) {
        $lvl = '주의'
        if ($script:IsDC) { $lvl = '참고' }
        $lines = @($plain | ForEach-Object { (Format-Time $_.T) + '  ' + $_.N + '  (만든 계정 ' + $_.By + ')' })
        Add-F $lvl ('최근 ' + $DaysN + '일 안에 만든 계정 ' + $plain.Count + '개') (Join-Lines $lines) '침입자는 다시 들어오려고 계정을 만들어 둡니다.' '직접 만든 계정인지 확인하세요. 모르는 계정이면 지우기 전에 전문 조사를 받으세요.'
    }

    $r = Get-Ev -Filter @{ LogName = 'Security'; Id = @(4732, 4728, 4756); StartTime = $Since } -Max 500
    $adds = @()
    foreach ($ev in $r.ev) {
        $gsid = [string]$ev.Properties[4].Value
        if ($gsid -ne 'S-1-5-32-544' -and $gsid -notmatch '-(512|518|519)$') { continue }
        $mname = [string]$ev.Properties[0].Value
        $msid = [string]$ev.Properties[1].Value
        if (-not $mname -or $mname -eq '-') { $mname = Get-SidLabel $msid } else { $mname = $mname -replace '^CN=([^,]+),.*$', '$1' }
        $adds += ((Format-Time $ev.TimeCreated) + '  ' + $mname + ' → ' + [string]$ev.Properties[2].Value + '  (넣은 계정 ' + [string]$ev.Properties[6].Value + ')')
        [void]$rows.Add([pscustomobject]@{ 구분 = '관리자 그룹에 추가(' + $ev.Id + ')'; 이름 = $mname; 시각 = (Format-Time $ev.TimeCreated); 비고 = ([string]$ev.Properties[2].Value + ' · SID ' + $msid) })
    }
    if ($adds.Count -gt 0) {
        Add-F '주의' ('최근 관리자 그룹에 계정을 넣은 기록 ' + $adds.Count + '건') (Join-Lines $adds) '침입자는 권한을 굳히려고 자기 계정을 관리자 그룹에 넣습니다.' '넣은 계정·시각이 실제 작업과 맞는지 확인하세요.'
    }
    Save-Tsv 'accounts' $rows
}

# ── 2. 로그인 ──
Invoke-Check 2 '로그인(비밀번호 대입·원격 데스크톱)' {
    $rows = New-Object System.Collections.ArrayList
    $ms = [int64]$DaysN * 86400000
    $r = Get-Ev -Filter @{ LogName = 'Security'; Id = 4625; StartTime = $Since } -Max 20000
    if ($r.denied) { Add-Note '보안 로그(로그인 4624·4625): 권한 부족으로 건너뜀' }
    $fs = @{}
    foreach ($ev in $r.ev) {
        $ip = Get-CleanIp ([string]$ev.Properties[19].Value)
        if (-not $ip) { continue }
        if (-not $fs.ContainsKey($ip)) { $fs[$ip] = @{ n = 0; f = [datetime]$ev.TimeCreated; l = [datetime]$ev.TimeCreated; u = (New-Object 'System.Collections.Generic.HashSet[string]'); t = (New-Object 'System.Collections.Generic.List[datetime]') } }
        $x = $fs[$ip]
        $x.n++
        $tc = [datetime]$ev.TimeCreated
        if ($tc -lt $x.f) { $x.f = $tc }
        if ($tc -gt $x.l) { $x.l = $tc }
        [void]$x.u.Add(([string]$ev.Properties[5].Value).ToLower())
        $x.t.Add($tc)
    }
    foreach ($k in $fs.Keys) { $fs[$k].t.Sort() }

    # 실패가 많았던 출발지에서 그 뒤 성공(유형 3·10)이 있었나 — 출발지 5곳씩 나눠 XPath 로(식이 길면 이벤트 로그가 거절한다)
    $cand = @($fs.Keys | Where-Object { $fs[$_].n -ge 20 } | Sort-Object { $fs[$_].n } -Descending | Select-Object -First 30)
    $okBy = @{}
    $qFail = 0; $qDenied = $false
    for ($gi = 0; $gi -lt $cand.Count; $gi += 5) {
        $grp = @($cand[$gi..([Math]::Min($gi + 4, $cand.Count - 1))])
        # 4624 에는 IPv4 가 ::ffff: 를 붙여 남기도 한다 — 두 모양을 다 묻는다(가져온 뒤에는 Get-CleanIp 로 맞춘다)
        $ipc = (@($grp | ForEach-Object { "Data[@Name='IpAddress']='" + $_ + "'"; if ($_ -match '^\d{1,3}(\.\d{1,3}){3}$') { "Data[@Name='IpAddress']='::ffff:" + $_ + "'" } })) -join ' or '
        $xp = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[($ipc) and (Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10')]]"
        $r2 = Get-Ev -Log 'Security' -XPath $xp -Max 500 -Label '보안 로그 4624(대입 출발지의 로그인 성공)'
        if ($r2.denied) { $qDenied = $true } elseif (-not $r2.ok) { $qFail++ }
        foreach ($ev in $r2.ev) {
            $ip = Get-CleanIp ([string]$ev.Properties[18].Value)
            if (-not $ip -or -not $fs.ContainsKey($ip)) { continue }
            $user = [string]$ev.Properties[5].Value
            if ([string]$ev.Properties[4].Value -eq 'S-1-5-7' -or $user -eq 'ANONYMOUS LOGON' -or $user -like '*$') { continue }
            if (-not $okBy.ContainsKey($ip)) { $okBy[$ip] = New-Object System.Collections.ArrayList }
            [void]$okBy[$ip].Add(@{ ip = $ip; user = $user; dom = [string]$ev.Properties[6].Value; type = [string]$ev.Properties[8].Value; t = [datetime]$ev.TimeCreated; before = 0 })
        }
    }
    if ($qDenied) { Add-Note '로그인 성공 기록(4624): 권한 부족으로 건너뜀' }
    if ($qFail -gt 0) { Add-Note ('로그인 성공 기록 조회 실패 ' + $qFail + '묶음 — 그 출발지들은 대입 뒤 성공 여부를 못 봄') }
    $flagIp = @{}
    $seenKey = @{}
    foreach ($ip in @($okBy.Keys)) {
        $x = $fs[$ip]
        foreach ($s in @(Find-BruteSuccess $x.t @($okBy[$ip] | Sort-Object { $_.t }))) {
            $key = $ip + '|' + $s.user
            if ($seenKey.ContainsKey($key)) { continue }
            $seenKey[$key] = 1
            $tn = '네트워크'
            if ($s.type -eq '10') { $tn = '원격 데스크톱' }
            $seen = ('출발지 {0} — 로그인 실패 {1}회(시도한 계정 {2}개, 마지막 실패는 성공 전 24시간 안) 뒤 {3} 에 계정 {4}\{5} 로그인 성공(유형 {6} {7})' -f $s.ip, $s.before, $x.u.Count, (Format-Time $s.t), $s.dom, $s.user, $s.type, $tn)
            if (Test-PublicIp $ip) {
                Add-F '위험' '인터넷 출발지에서 비밀번호 대입 뒤 로그인 성공' $seen '같은 곳에서 여러 번 틀린 직후 성공했다면 비밀번호를 맞혀 들어온 것일 수 있습니다.' '이 계정의 비밀번호를 바꾸기 전에, 성공 시각 이후 이 계정이 한 일(프로세스·파일·연결)을 보존하고 전문 조사를 받으세요.'
                $flagIp[$ip] = 1
            } elseif ($x.u.Count -ge 3 -and $s.before -ge 30) {
                Add-F '주의' '내부 출발지에서 여러 계정 대입 뒤 로그인 성공' $seen '내부의 다른 컴퓨터가 감염돼 비밀번호를 대입하고 있을 수 있습니다(오래된 비밀번호를 쓰는 프로그램일 수도 있음).' '출발지 컴퓨터가 무엇인지, 그 시각에 누가 썼는지 확인하세요.'
            }
        }
    }
    foreach ($k in $fs.Keys) {
        $x = $fs[$k]
        [void]$rows.Add([pscustomobject]@{ 출발지 = $k; 공인 = (Test-PublicIp $k); 실패 = $x.n; 시도계정수 = $x.u.Count; 처음 = (Format-Time $x.f); 마지막 = (Format-Time $x.l) })
    }
    $pubFail = @($fs.Keys | Where-Object { $fs[$_].n -ge 100 -and (Test-PublicIp $_) } | Sort-Object { $fs[$_].n } -Descending)
    if ($pubFail.Count -gt 0) {
        $lines = @($pubFail | ForEach-Object { '{0}  실패 {1}회 · 계정 {2}개 · {3} ~ {4}' -f $_, $fs[$_].n, $fs[$_].u.Count, $fs[$_].f.ToString('MM-dd HH:mm'), $fs[$_].l.ToString('MM-dd HH:mm') })
        Add-F '주의' ('인터넷 출발지의 로그인 실패가 많음(' + $pubFail.Count + '곳)') (Join-Lines $lines 5) '원격 데스크톱·파일 공유가 인터넷에 열려 있어 비밀번호 대입을 받고 있습니다. 한 번이라도 맞으면 바로 침입입니다.' '인터넷에서 3389·445 접근을 막거나 VPN 뒤로 옮기고, 계정 잠금 정책을 확인하세요.'
    } elseif ($fs.Count -gt 0) {
        $top = @($fs.Keys | Sort-Object { $fs[$_].n } -Descending | Select-Object -First 5)
        $lines = @($top | ForEach-Object { '{0}  실패 {1}회 · 계정 {2}개' -f $_, $fs[$_].n, $fs[$_].u.Count })
        Add-F '참고' '로그인 실패가 많은 출발지 상위' (Join-Lines $lines 5) '같은 곳에서 실패가 몰리면 비밀번호 대입이거나 오래된 비밀번호를 쓰는 프로그램입니다.' '출발지 컴퓨터를 확인하세요.'
    }

    # 공인 IP 에서 들어온 원격 데스크톱(유형 10)
    $xp10 = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='LogonType']='10']]"
    $r3 = Get-Ev -Log 'Security' -XPath $xp10 -Max 3000 -Label '보안 로그 4624 유형 10(원격 데스크톱)'
    $rdp = @{}
    foreach ($ev in $r3.ev) {
        $ip = Get-CleanIp ([string]$ev.Properties[18].Value)
        if (-not $ip -or $flagIp.ContainsKey($ip) -or -not (Test-PublicIp $ip)) { continue }
        $k = $ip + '  ' + [string]$ev.Properties[6].Value + '\' + [string]$ev.Properties[5].Value
        $tc = [datetime]$ev.TimeCreated
        if (-not $rdp.ContainsKey($k)) { $rdp[$k] = @{ n = 0; f = $tc; l = $tc } }
        $rdp[$k].n++
        if ($tc -lt $rdp[$k].f) { $rdp[$k].f = $tc }
        if ($tc -gt $rdp[$k].l) { $rdp[$k].l = $tc }
    }
    if ($rdp.Count -gt 0) {
        $lines = @($rdp.Keys | Sort-Object { $rdp[$_].l } -Descending | ForEach-Object { '{0}  {1}회 · {2} ~ {3}' -f $_, $rdp[$_].n, (Format-Time $rdp[$_].f), (Format-Time $rdp[$_].l) })
        Add-F '주의' ('인터넷 주소에서 원격 데스크톱 로그인 ' + $rdp.Count + '건(출발지·계정별)') (Join-Lines $lines) '원격 데스크톱이 인터넷에 바로 열려 있으면 침입 경로가 되기 쉽습니다.' '출발지 IP 가 우리 직원·업체의 것인지 확인하세요.'
    }

    # 원격 데스크톱 설정
    $deny = $null; $nla = $null; $port = 3389
    try { $deny = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections } catch { }
    try {
        $pol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction Stop
        if ($null -ne $pol.fDenyTSConnections) { $deny = $pol.fDenyTSConnections }
        if ($null -ne $pol.UserAuthentication) { $nla = $pol.UserAuthentication }
    } catch { }
    try {
        $w = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
        if ($null -eq $nla) { $nla = $w.UserAuthentication }
        if ($w.PortNumber) { $port = [int]$w.PortNumber }
    } catch { }
    if ($deny -eq 0) {
        Add-F '참고' ('원격 데스크톱 켜짐(포트 ' + $port + ')') ('원격 데스크톱 허용, 포트 ' + $port) '원격 데스크톱은 랜섬웨어가 가장 많이 들어오는 길입니다.' '인터넷에 바로 열려 있지 않은지(VPN·방화벽 뒤인지) 확인하세요.'
        if ($nla -eq 0) { Add-F '참고' '원격 데스크톱 NLA(네트워크 수준 인증) 꺼짐' 'UserAuthentication = 0' 'NLA 가 꺼져 있으면 로그인 전에 접속 화면이 열려 공격을 더 받기 쉽습니다.' '시스템 속성 > 원격 에서 NLA 사용을 확인하세요.' }
    }
    Save-Tsv 'logon_fail' $rows
}

# ── 3. 지속성 ──
Invoke-Check 3 '자동 실행(예약 작업·Run·서비스·WMI)' {
    $rows = New-Object System.Collections.ArrayList

    # 예약 작업 — 작업 스케줄러 COM(모든 윈도우 판에서 같게, 숨긴 작업 포함)
    $tasks = New-Object System.Collections.ArrayList
    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $stack = New-Object System.Collections.Stack
        $stack.Push($svc.GetFolder('\'))
        while ($stack.Count -gt 0) {
            $fo = $stack.Pop()
            try { foreach ($t in @($fo.GetTasks(1))) { if ($t) { [void]$tasks.Add($t) } } } catch { }
            try { foreach ($sub in @($fo.GetFolders(0))) { if ($sub) { $stack.Push($sub) } } } catch { }
        }
    } catch { Add-Fail ('예약 작업 목록을 읽지 못함: ' + $_.Exception.Message) }
    foreach ($t in $tasks) {
        $def = $null
        try { $def = $t.Definition } catch { }
        if (-not $def) { continue }
        $regDate = $null
        $d0 = [datetime]::MinValue
        if ([datetime]::TryParse([string]$def.RegistrationInfo.Date, [ref]$d0)) { $regDate = $d0 }
        foreach ($a in @($def.Actions)) {
            if (-not $a -or [int]$a.Type -ne 0) { continue }
            $cmd = ([string]$a.Path + ' ' + [string]$a.Arguments).Trim()
            $lvl = ''; $why = ''
            $risk = Get-CmdRisk $cmd
            if ($risk) { $lvl = $risk.lvl; $why = $risk.why }
            elseif ($regDate -and $regDate -ge $Since) {
                # \Microsoft\ 아래도 본다(공격자가 흔히 숨는 자리). 윈도우·Program Files 실행 파일과 마이크로소프트 서명 실행 파일만 뺀다
                $exe = Get-ExePath $cmd
                if ($exe -notmatch '(?i)^"?[a-z]:\\(program files|program files \(x86\)|windows)\\' -and (Get-SignState $exe) -notlike '유효(Microsoft*') { $lvl = '주의'; $why = '최근 만든 예약 작업(프로그램 폴더 밖 실행 파일)' }
            }
            [void]$rows.Add((New-Row '예약 작업' $lvl ([string]$t.Path) $regDate $cmd $why))
        }
    }

    # Run·RunOnce — HKLM(32·64비트)과 로드된 사용자 하이브
    $runPaths = New-Object System.Collections.ArrayList
    foreach ($b in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion')) {
        foreach ($leaf in @('Run', 'RunOnce', 'Policies\Explorer\Run')) { [void]$runPaths.Add($b + '\' + $leaf) }
    }
    try {
        foreach ($h in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
            foreach ($leaf in @('Run', 'RunOnce', 'Policies\Explorer\Run')) { [void]$runPaths.Add('Registry::HKEY_USERS\' + $h.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\' + $leaf) }
        }
    } catch { }
    foreach ($rp in $runPaths) {
        $k = $null
        try { $k = Get-Item -LiteralPath $rp -ErrorAction Stop } catch { continue }
        foreach ($vn in @($k.GetValueNames())) {
            $v = [string]$k.GetValue($vn)
            if (-not $v) { continue }
            $lvl = ''; $why = ''
            $risk = Get-CmdRisk $v
            if ($risk) { $lvl = $risk.lvl; $why = $risk.why }
            else {
                $rx = Get-ExePath $v
                if ($rx -match '(?i)\\appdata\\(roaming|local)\\' -and $rx -match '(?i)\.(exe|scr|com)$') {
                    $sgn = Get-SignState $rx
                    if ($sgn -like '없음*') { $lvl = '주의'; $why = '사용자 폴더(AppData)의 서명 없는 실행 파일을 로그온 때 실행(' + $sgn + ')' }
                }
            }
            # RunOnce 의 임시 폴더 실행은 설치 프로그램이 재부팅 뒤 이어 하려고 남기기도 한다 — 주의로 낮춘다
            if ($lvl -eq '위험' -and $rp -match 'RunOnce' -and $why -like '임시*') { $lvl = '주의'; $why += ' (RunOnce — 설치 프로그램일 수도 있음)' }
            $shown = $rp.Replace('Registry::', ''); $rsid = ''
            if ($shown -match '^HKEY_USERS\\(S-1-[\d-]+)\\') { $rsid = $matches[1]; $shown = $shown.Replace($rsid, (Get-SidLabel $rsid)) }
            [void]$rows.Add((New-Row '자동 실행(Run)' $lvl ($shown + ' : ' + $vn) $null $v $why $rsid))
        }
    }

    # Winlogon(로그온 때 함께 실행)
    try {
        $wl = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
        $ui = ([string]$wl.Userinit).Trim()
        $parts = @($ui -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        foreach ($pt in $parts) {
            if ($pt -match '(?i)^([a-z]:\\windows\\system32\\)?userinit(\.exe)?$') { continue }
            $lvl = '위험'
            if ($pt -match '(?i)^"?[a-z]:\\program files( \(x86\))?\\') { $lvl = '주의' }
            [void]$rows.Add((New-Row 'Winlogon' $lvl 'Userinit' $null $ui ('로그온 때 userinit 말고 다른 프로그램도 실행: ' + $pt)))
        }
        $sh = ([string]$wl.Shell).Trim()
        if ($sh -and $sh -notmatch '(?i)^explorer(\.exe)?$') {
            if ($sh -match ',') { [void]$rows.Add((New-Row 'Winlogon' '위험' 'Shell' $null $sh '탐색기와 함께 다른 프로그램을 실행')) }
            else { [void]$rows.Add((New-Row 'Winlogon' '주의' 'Shell' $null $sh '기본 셸(explorer.exe)이 바뀜 — 키오스크 등 의도한 설정이 아니라면 확인')) }
        }
    } catch { }

    # 접근성 프로그램 바꿔치기(로그인 화면 뒷문)
    foreach ($n in @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')) {
        try {
            $ifeo = Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $n) -ErrorAction Stop
            if ($ifeo.Debugger) { [void]$rows.Add((New-Row '접근성 프로그램 바꿔치기' '위험' $n $null ([string]$ifeo.Debugger) '접근성 프로그램 대신 다른 프로그램이 실행되게 설정됨(IFEO Debugger)')) }
        } catch { }
        $fp = Join-Path $env:windir ('System32\' + $n)
        if (Test-Path -LiteralPath $fp) {
            $of = ''
            try { $of = [string](Get-Item -LiteralPath $fp).VersionInfo.OriginalFilename } catch { }
            if ($of -match '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|regedit)\.exe') { [void]$rows.Add((New-Row '접근성 프로그램 바꿔치기' '위험' $n $null $fp ('파일 속 원래 이름이 ' + $of + ' — 다른 프로그램으로 바뀌어 있음'))) }
        }
    }

    # 서비스 — 실행 경로가 사용자 폴더이거나 cmd·PowerShell 을 바로 부르는 것
    try {
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $pn = [string]$s.PathName
            if (-not $pn) { continue }
            $lvl = ''; $why = ''
            $risk = Get-CmdRisk $pn
            if ($risk) { $lvl = $risk.lvl; $why = $risk.why }
            elseif ($pn -match '(?i)(^|[\\"\s])cmd(\.exe)?"?\s+/[cqk]\b' -or $pn -match '(?i)%comspec%') { $lvl = '위험'; $why = '서비스가 명령 창(cmd)으로 명령을 실행' }
            elseif ($pn -match '(?i)(^|[\\"\s])(powershell|pwsh)(\.exe)?"?(\s|$)') { $lvl = '주의'; $why = '서비스가 PowerShell 을 실행' }
            else {
                $ex = Get-ExePath $pn
                if ((Get-PathClass $ex) -eq 'weak' -and $ex -match '(?i)\\(appdata|users)\\') { $lvl = '주의'; $why = '서비스 실행 파일이 사용자 폴더에 있음' }
            }
            if ($lvl) { [void]$rows.Add((New-Row '서비스' $lvl ([string]$s.Name + ' (' + [string]$s.DisplayName + ', ' + [string]$s.State + ')') $null $pn $why)) }
        }
    } catch { Add-Fail ('서비스 목록을 읽지 못함: ' + $_.Exception.Message) }

    # 최근 설치된 서비스(시스템 로그 7045) — 지금은 지워진 서비스도 남는다
    $r = Get-Ev -Filter @{ LogName = 'System'; Id = 7045; StartTime = $Since } -Max 300
    foreach ($ev in $r.ev) {
        $nm = [string]$ev.Properties[0].Value
        $img = [string]$ev.Properties[1].Value
        $lvl = ''; $why = ''
        $risk = Get-CmdRisk $img
        if ($risk) {
            $lvl = $risk.lvl; $why = $risk.why
            # 윈도우 Temp 에 잠깐 설치됐다 지워지는 서명된 서비스는 취약점 점검 도구 등이 흔히 남긴다 — 주의로
            $ex7 = Get-ExePath $img
            if ($lvl -eq '위험' -and $ex7 -match '(?i)^[a-z]:\\windows\\temp\\') {
                $sg7 = Get-SignState $ex7
                if ($sg7 -like '유효*') { $lvl = '주의'; $why = '윈도우 Temp 의 서명된 서비스(' + $sg7 + ') — 취약점 점검 도구 등의 임시 서비스일 수 있음' }
                elseif (-not $sg7) { $why += ' (지금은 파일이 없거나 서명을 볼 수 없음)' }
            }
        }
        elseif ($img -match '(?i)(^|[\\"\s])cmd(\.exe)?"?\s+/[cqk]\b' -or $img -match '(?i)%comspec%') { $lvl = '위험'; $why = '명령 창(cmd)으로 명령을 실행하는 서비스가 설치됨(원격 실행 공격 도구가 남기는 모양)' }
        elseif ($img -match '(?i)(^|[\\"\s])(powershell|pwsh)(\.exe)?"?(\s|$)') { $lvl = '주의'; $why = 'PowerShell 을 실행하는 서비스가 설치됨' }
        elseif ($nm -match '(?i)^(psexesvc|paexec|remcom|csexec)') { $lvl = '주의'; $why = '원격 실행 도구 서비스(관리자가 쓴 것이 아니라면 확인)' }
        elseif ($img -match '(?i)\.sys"?\s*$') { $lvl = '' }
        elseif ($img -match '(?i)\\programdata\\microsoft\\windows defender( advanced threat protection)?\\') { $lvl = '' }
        elseif ($img -match '(?i)^"?[a-z]:\\windows\\[^\\]+\.exe"?\s*$') { $lvl = '주의'; $why = '윈도우 폴더 바로 아래 실행 파일로 서비스 설치(원격 실행 도구가 흔히 쓰는 자리)' }
        elseif ($img -notmatch '(?i)^"?(\\\?\?\\)?[a-z]:\\(program files|program files \(x86\)|windows)\\' -and $img -notmatch '(?i)^"?(\\systemroot|system32|%systemroot%|%windir%)') {
            $lvl = '주의'; $why = '최근 설치된 서비스(프로그램 폴더 밖)'
            # 클라우드 에이전트(C:\Packages)·ProgramData 아래이면서 서명이 유효하면 참고로
            $ex = Get-ExePath $img
            if ($ex -match '(?i)^[a-z]:\\(packages|programdata)\\') {
                $sgn = Get-SignState $ex
                if ($sgn -like '유효*') { $lvl = '참고'; $why = '최근 설치된 서비스(서명 ' + $sgn + ')' }
            }
        }
        [void]$rows.Add((New-Row '최근 설치된 서비스(7045)' $lvl $nm $ev.TimeCreated $img $why))
    }

    # WMI 영구 구독(이벤트가 생기면 명령·스크립트 실행)
    try {
        foreach ($c in @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventConsumer' -ErrorAction Stop)) {
            $cls = [string]$c.CimClass.CimClassName
            if ($cls -eq 'CommandLineEventConsumer') {
                $t = [string]$c.CommandLineTemplate
                if (-not $t) { $t = [string]$c.ExecutablePath }
                if ([string]$c.Name -eq 'BVTConsumer' -and $t -match '(?i)kerncap\.vbs') { continue }
                [void]$rows.Add((New-Row 'WMI 영구 구독' '위험' ([string]$c.Name) $null $t '이벤트가 생기면 명령을 실행하는 WMI 구독(CommandLine)'))
            } elseif ($cls -eq 'ActiveScriptEventConsumer') {
                $t = [string]$c.ScriptFileName
                if (-not $t) { $t = [string]$c.ScriptText }
                [void]$rows.Add((New-Row 'WMI 영구 구독' '위험' ([string]$c.Name) $null $t '이벤트가 생기면 스크립트를 실행하는 WMI 구독(ActiveScript)'))
            }
        }
    } catch {
        if (-not $IsAdmin) { Add-Note 'WMI 영구 구독: 권한 부족으로 건너뜀' } else { Add-Fail ('WMI 영구 구독을 읽지 못함: ' + $_.Exception.Message) }
    }

    $kinds = [ordered]@{
        '예약 작업' = @('예약 작업은 침입자가 재부팅 뒤에도 다시 실행되도록 심어 두는 대표 자리입니다.', '작업 스케줄러에서 이 작업의 만든 시각·실행 파일을 확인하세요. 지우기 전에 실행 파일을 보관하세요.')
        '자동 실행(Run)' = @('로그온할 때마다 자동으로 실행되는 자리입니다.', 'regedit 에서 해당 키의 값과 실행 파일을 확인하세요.')
        'Winlogon' = @('로그온할 때 윈도우가 함께 실행하는 자리입니다.', 'regedit 에서 HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon 을 확인하세요.')
        '접근성 프로그램 바꿔치기' = @('로그인 화면에서 Shift 다섯 번 등으로 시스템 권한 명령 창을 여는 뒷문 수법입니다.', '해당 파일과 레지스트리를 지우기 전에 전문 조사를 받으세요.')
        '서비스' = @('서비스는 시스템 권한으로 늘 실행됩니다. 명령 창·PowerShell 을 바로 부르는 서비스는 원격 실행 공격 도구나 침입자가 흔히 만듭니다.', 'services.msc 또는 sc qc <서비스 이름> 으로 실행 경로를 확인하세요.')
        '최근 설치된 서비스(7045)' = @('최근 새로 설치된 서비스입니다. 지금은 지워졌어도 기록이 남습니다.', '설치한 기억이 없다면 시스템 로그 7045 와 실행 파일을 확인하세요.')
        'WMI 영구 구독' = @('이벤트가 생길 때마다 명령을 실행하게 하는, 눈에 잘 띄지 않는 지속 수법입니다.', 'Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer 로 확인하세요.')
    }
    foreach ($k in $kinds.Keys) {
        $hit = @($rows | Where-Object { $_.종류 -eq $k -and $_.등급 -eq '위험' })
        foreach ($h in @($hit | Select-Object -First 8)) {
            $seen = $h.이름 + "`n" + $h.내용
            if ($h.시각) { $seen += "`n" + '시각: ' + $h.시각 }
            Add-F '위험' ($k + ' — ' + $h.이유) $seen $kinds[$k][0] $kinds[$k][1]
        }
        if ($hit.Count -gt 8) { Add-F '위험' ($k + ' — 같은 종류 ' + ($hit.Count - 8) + '개 더') 'details\persistence.tsv 참고' $kinds[$k][0] $kinds[$k][1] }
        $warn = @($rows | Where-Object { $_.종류 -eq $k -and $_.등급 -eq '주의' })
        if ($warn.Count -gt 0) {
            $lines = @($warn | ForEach-Object { $_.이름 + '  ' + $_.시각 + "`n    " + $_.이유 + ' : ' + $_.내용 })
            Add-F '주의' ($k + ' — 확인할 항목 ' + $warn.Count + '개') (Join-Lines $lines 6) $kinds[$k][0] $kinds[$k][1]
        }
        $info = @($rows | Where-Object { $_.종류 -eq $k -and $_.등급 -eq '참고' })
        if ($info.Count -gt 0) {
            $lines = @($info | ForEach-Object { $_.이름 + '  ' + $_.시각 + "`n    " + $_.이유 + ' : ' + $_.내용 })
            Add-F '참고' ($k + ' — 서명된 프로그램 ' + $info.Count + '개') (Join-Lines $lines 6) $kinds[$k][0] $kinds[$k][1]
        }
    }
    Save-Tsv 'persistence' $rows
}

# ── 4. 방어 무력화 ──
Invoke-Check 4 '방어 무력화(백신·로그 지우기·방화벽)' {
    $rows = New-Object System.Collections.ArrayList
    $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    $otherAv = @()
    try { $otherAv = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { [string]$_.displayName -notmatch '(?i)defender' } | ForEach-Object { [string]$_.displayName }) } catch { }
    if ($mp) {
        $mode = [string]$mp.AMRunningMode
        if ($mode -match '(?i)passive' -or $otherAv.Count -gt 0) {
            $seen = '실행 모드: ' + $mode
            if ($otherAv.Count -gt 0) { $seen += "`n" + '다른 백신: ' + ($otherAv -join ', ') }
            Add-F '참고' 'Microsoft Defender 는 다른 백신과 함께 수동 모드로 보임' $seen '다른 백신을 쓰면 Defender 가 꺼지거나 수동 모드가 되는 것은 정상입니다.' '다른 백신이 실제로 켜져 있고 최신인지 확인하세요.'
        } elseif (-not $mp.RealTimeProtectionEnabled -or -not $mp.AntivirusEnabled) {
            $seen = '실시간 보호: ' + $mp.RealTimeProtectionEnabled + ' · 백신: ' + $mp.AntivirusEnabled + ' · 실행 모드: ' + $mode
            if ($IsServer) { $seen += "`n" + '서버 윈도우는 다른 백신 등록 정보(보안 센터)가 없어 다른 백신을 쓰는지 알 수 없습니다 — 다른 백신을 쓰는 경우라면 정상입니다.' }
            Add-F '주의' 'Microsoft Defender 실시간 보호가 꺼져 있음' $seen '침입자는 도구를 쓰기 전에 백신부터 끕니다. 다른 백신을 쓰지 않는데 꺼져 있다면 확인이 필요합니다.' '다른 백신을 쓰는지 확인하고, 아니라면 Windows 보안에서 켜져 있지 않은 까닭(정책·변경 기록 5001)을 확인하세요.'
        }
    } elseif ($otherAv.Count -gt 0) {
        Add-F '참고' ('다른 백신 사용 중: ' + ($otherAv -join ', ')) ($otherAv -join ', ') 'Defender 대신 다른 백신을 쓰고 있습니다.' '그 백신의 탐지 기록도 함께 확인하세요.'
    } else {
        Add-Note 'Defender 상태를 읽지 못함(설치되지 않았거나 다른 백신 사용)'
    }

    # 검사 제외
    $pref = $null
    try { $pref = Get-MpPreference -ErrorAction Stop } catch { }
    if ($pref) {
        $ex = @()
        foreach ($p in @($pref.ExclusionPath)) { if ($p) { $ex += [pscustomobject]@{ K = '경로'; V = [string]$p } } }
        foreach ($p in @($pref.ExclusionProcess)) { if ($p) { $ex += [pscustomobject]@{ K = '프로세스'; V = [string]$p } } }
        foreach ($p in @($pref.ExclusionExtension)) { if ($p) { $ex += [pscustomobject]@{ K = '확장자'; V = [string]$p } } }
        if (@($ex | Where-Object { $_.V -like 'N/A*' }).Count -gt 0) { Add-Note 'Defender 검사 제외 목록: 권한 부족으로 건너뜀'; $ex = @($ex | Where-Object { $_.V -notlike 'N/A*' }) }
        $bad = @(); $other = @()
        foreach ($e in $ex) {
            $q = ([Environment]::ExpandEnvironmentVariables($e.V).ToLower() -replace '\\\*$', '').TrimEnd('\')
            $isBad = $false
            if ($e.K -eq '확장자') { $isBad = (@('exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'hta', 'scr', 'msi', 'com', 'jse', 'wsf') -contains $q.TrimStart('.', '*')) }
            elseif ($e.K -eq '프로세스') { $isBad = ($q -match '(^|\\)(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|certutil|msiexec|explorer|svchost)\.exe$') }
            else { $isBad = Test-BadExclusionPath $q }
            if ($isBad) { $bad += ($e.K + '  ' + $e.V) } else { $other += ($e.K + '  ' + $e.V) }
            [void]$rows.Add([pscustomobject]@{ 구분 = '검사 제외'; 등급 = $(if ($isBad) { '위험' } else { '주의' }); 내용 = ($e.K + ' ' + $e.V); 시각 = '' })
        }
        if ($bad.Count -gt 0) { Add-F '위험' ('Defender 검사 제외가 너무 넓음(' + $bad.Count + '개)') (Join-Lines $bad) '드라이브 전체·임시 폴더·실행 파일 확장자 등을 빼면 악성 파일이 그 자리에서 검사 없이 실행됩니다. 침입자가 백신을 피하려고 흔히 넣습니다.' 'Windows 보안 > 바이러스 및 위협 방지 > 제외 에서 확인하고, 누가 넣었는지 Defender 운영 로그 5007 을 보세요.' }
        if ($other.Count -gt 0) { Add-F '주의' ('Defender 검사 제외 ' + $other.Count + '개') (Join-Lines $other) '제외한 곳은 백신이 보지 않습니다. 업무 프로그램 때문에 넣은 것인지 확인이 필요합니다.' '각 제외를 누가 왜 넣었는지 확인하세요.' }
    }

    # 최근 Defender 탐지
    $r = Get-Ev -Filter @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1116, 1006); StartTime = $Since } -Max 300
    $det = @{}
    foreach ($ev in $r.ev) {
        $d = Get-EvData $ev
        $tn = [string]$d['Threat Name']
        if (-not $tn) { $tn = '(이름 없음)' }
        $tc = [datetime]$ev.TimeCreated
        if (-not $det.ContainsKey($tn)) { $det[$tn] = @{ n = 0; f = $tc; l = $tc; p = (Hide-Secret ([string]$d['Path']) 160) } }
        $det[$tn].n++
        if ($tc -lt $det[$tn].f) { $det[$tn].f = $tc }
        if ($tc -gt $det[$tn].l) { $det[$tn].l = $tc }
    }
    $byLvl = @{ '위험' = @(); '주의' = @(); '참고' = @() }
    foreach ($tn in $det.Keys) {
        $lv = '주의'
        if ($tn -match '(?i)eicar') { $lv = '참고' }
        elseif ($tn -match '(?i)^(pua\w*|adware|softwarebundler|browsermodifier|app|program|misleading)\s*:') { $lv = '참고' }
        elseif ($tn -match '(?i)^(hacktool|trojan\w*|backdoor|exploit|ransom|virtool|behavior|pws|worm|virus|spyware)\s*:') { $lv = '위험'; if ($tn -match '(?i)!ml$') { $lv = '주의' } }
        $x = $det[$tn]
        $byLvl[$lv] += ('{0}  {1}회 · {2} ~ {3}' -f $tn, $x.n, (Format-Time $x.f), (Format-Time $x.l)) + "`n    " + $x.p
        [void]$rows.Add([pscustomobject]@{ 구분 = 'Defender 탐지'; 등급 = $lv; 내용 = ($tn + ' · ' + $x.p); 시각 = (Format-Time $x.l) })
    }
    if ($byLvl['위험'].Count -gt 0) { Add-F '위험' ('최근 Defender 가 악성코드·해킹 도구를 탐지함(' + $byLvl['위험'].Count + '종)') (Join-Lines $byLvl['위험'] 8) '백신이 실제로 악성으로 판단한 파일·행위입니다. 치료됐더라도 어떻게 들어왔는지, 다른 곳에 퍼졌는지는 남습니다.' 'Windows 보안 > 보호 기록 에서 경로·시각을 확인하고, 그 시각 전후의 로그를 보존하세요.' }
    if ($byLvl['주의'].Count -gt 0) { Add-F '주의' ('최근 Defender 탐지(' + $byLvl['주의'].Count + '종)') (Join-Lines $byLvl['주의'] 8) '백신이 의심 파일을 탐지했습니다.' 'Windows 보안 > 보호 기록 에서 파일 경로와 처리 결과를 확인하세요.' }
    if ($byLvl['참고'].Count -gt 0) { Add-F '참고' ('최근 Defender 탐지 — 원치 않는 프로그램·시험 파일(' + $byLvl['참고'].Count + '종)') (Join-Lines $byLvl['참고'] 8) '광고·번들 프로그램 등 원치 않는 프로그램 탐지입니다.' '설치한 적 없는 프로그램이면 지우세요.' }

    # 실시간 보호가 꺼진 기록(5001)·검사 제외 추가(5007)
    $r = Get-Ev -Filter @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(5001, 5007); StartTime = $Since } -Max 500
    $off = @(); $exAdd = @()
    foreach ($ev in $r.ev) {
        if ($ev.Id -eq 5001) { $off += [datetime]$ev.TimeCreated; continue }
        $d = Get-EvData $ev
        $nv = [string]$d['New Value']
        if ($nv -match '(?i)\\exclusions\\(paths|processes|extensions)\\(.+?)\s*=') { $exAdd += ((Format-Time $ev.TimeCreated) + '  ' + $matches[1] + '  ' + $matches[2]) }
    }
    if ($off.Count -gt 0) {
        $last = ($off | Sort-Object -Descending | Select-Object -First 1)
        Add-F '주의' ('최근 실시간 보호가 꺼진 기록 ' + $off.Count + '회') ('마지막: ' + (Format-Time $last)) '침입자는 도구를 쓰기 전에 실시간 보호를 끕니다.' '그 시각에 누가 무엇을 했는지 확인하세요(업데이트·관리 작업일 수도 있음).'
    }
    if ($exAdd.Count -gt 0) { Add-F '주의' ('최근 Defender 검사 제외를 넣은 기록 ' + $exAdd.Count + '건') (Join-Lines $exAdd) '검사 제외를 넣는 것은 백신을 피하는 흔한 방법입니다.' '넣은 시각과 실제 작업이 맞는지 확인하세요.' }

    # 로그 지움(보안 1102·시스템 104)
    $cl = @(); $minor = @(); $img = @()
    $r = Get-Ev -Filter @{ LogName = 'Security'; Id = 1102; StartTime = $Since } -Max 50
    if ($r.denied) { Add-Note '보안 로그(로그 지움 1102): 권한 부족으로 건너뜀' }
    foreach ($ev in $r.ev) {
        $line = (Format-Time $ev.TimeCreated) + '  보안 로그를 지움  (계정 ' + (Get-UserDataTag $ev 'SubjectUserName') + ')'
        if (Test-ImageBuildClear $ev.TimeCreated $script:InstallDate $script:Now) { $img += $line } else { $cl += $line }
    }
    $r = Get-Ev -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104; StartTime = $Since } -Max 100
    foreach ($ev in $r.ev) {
        $ch = Get-UserDataTag $ev 'Channel'
        $line = (Format-Time $ev.TimeCreated) + '  ' + $ch + ' 로그를 지움  (계정 ' + (Get-UserDataTag $ev 'SubjectUserName') + ')'
        if (Test-ImageBuildClear $ev.TimeCreated $script:InstallDate $script:Now) { $img += $line }
        elseif ($ch -match '(?i)^(security|system|windows powershell|microsoft-windows-powershell/operational|microsoft-windows-sysmon/operational|microsoft-windows-windows defender/operational|microsoft-windows-terminalservices.*|microsoft-windows-taskscheduler/operational|microsoft-windows-wmi-activity/operational)$') { $cl += $line } else { $minor += $line }
    }
    if ($cl.Count -gt 0) { Add-F '위험' ('이벤트 로그를 지운 기록 ' + $cl.Count + '건') (Join-Lines $cl) '침입자는 흔적을 감추려고 보안·시스템 로그를 지웁니다. 평소 관리 작업으로 지우는 일은 드뭅니다.' '지운 계정·시각을 확인하고, 남은 로그(다른 서버·장비의 기록)를 보존하세요.' }
    if ($img.Count -gt 0) { Add-F '참고' ('윈도우 설치 직후의 로그 지움 기록 ' + $img.Count + '건') ((Join-Lines $img) + "`n" + '윈도우 설치 시각: ' + (Format-Time $script:InstallDate)) '새로 만든 클라우드 VM 등은 이미지를 만들 때 로그를 지운 기록이 설치 시각 앞뒤로 남습니다.' '설치 시각과 지운 시각이 맞는지 확인하세요.' }
    if ($minor.Count -gt 0) { Add-F '주의' ('기타 이벤트 로그를 지운 기록 ' + $minor.Count + '건') (Join-Lines $minor) '프로그램 설치·관리 도구가 지우기도 하지만 흔적 감추기일 수도 있습니다.' '지운 계정·시각을 확인하세요.' }
    try {
        $old = Get-WinEvent -LogName 'Security' -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($old -and $old.TimeCreated -gt $Now.AddDays(-2)) { Add-F '참고' '보안 로그에 남은 기간이 짧음' ('가장 오래된 기록: ' + (Format-Time $old.TimeCreated)) '로그 크기가 작거나 최근에 지워져 그 전의 흔적을 볼 수 없습니다.' '보안 로그 최대 크기를 넉넉하게(예: 1GB 이상) 잡아 두면 사고 때 큰 도움이 됩니다.' }
    } catch { }

    # 방화벽
    $offP = @()
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) { if ([string]$p.Enabled -eq 'False') { $offP += [string]$p.Name } }
    } catch {
        foreach ($pn in @('DomainProfile', 'StandardProfile', 'PublicProfile')) {
            try { $v = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\' + $pn) -ErrorAction Stop).EnableFirewall; if ($v -eq 0) { $offP += $pn } } catch { }
        }
    }
    if ($offP.Count -gt 0) { Add-F '주의' ('윈도우 방화벽 꺼짐: ' + ($offP -join ', ')) ('꺼진 프로필: ' + ($offP -join ', ')) '방화벽이 꺼져 있으면 열린 포트가 모두 그대로 노출됩니다. 침입자가 끄기도 합니다.' '다른 방화벽을 쓰는지, 언제 누가 껐는지 확인하세요.' }

    # 명령 기록에서 로그 지우기·백신/방화벽 끄기
    Get-Corpus
    $res = Find-Rules $script:Corpus $DefenseRules
    Add-RuleFindings $res '침입자는 들키지 않으려고 로그를 지우고 백신·방화벽을 끕니다.' '명령을 실행한 계정·시각을 확인하고, 그 전후 기록을 보존하세요.' '방어 무력화'
    Save-Tsv 'defense' $rows
}

# ── 5. 복구 방해 ──
Invoke-Check 5 '복구 방해(섀도 복사본·백업 지우기)' {
    Get-Corpus
    $ci = $script:CorpusInfo
    if ($ci.d4688) { Add-Note '보안 로그(프로세스 생성 4688): 권한 부족으로 건너뜀' }
    elseif ($ci.c4688cmd -eq 0 -and $ci.sysmon -eq 0) {
        Add-F '참고' '프로세스 생성 기록(명령줄)이 남지 않는 설정' ('4688 기록 ' + $ci.c4688 + '건(명령줄 포함 0) · Sysmon 기록 ' + $ci.sysmon + '건') '실행된 명령이 기록되지 않아 사고가 나도 무엇을 실행했는지 알기 어렵습니다. 이번 점검도 PowerShell 기록·입력 기록만 봤습니다.' '감사 정책에서 "프로세스 만들기 감사"와 "명령줄 포함"을 켜 두면 사고 때 큰 도움이 됩니다.'
    }
    if ($script:CorpusCapped) { Add-Note '명령 기록 일부가 개수 상한에 닿음 — 실제로 본 기간은 4번 메모·종합 참고' }
    $res = Find-Rules $script:Corpus $RecoveryRules
    Add-RuleFindings $res '랜섬웨어는 파일을 암호화하기 직전에 복구를 막으려고 이 명령을 거의 늘 실행합니다.' '같은 시각 전후의 로그인·프로세스 기록을 보존하고, 백업이 남아 있는지 바로 확인하세요.' '복구 방해'
}

# ── 6. PowerShell 기록 ──
Invoke-Check 6 'PowerShell 기록(스크립트 블록·시작 기록·입력 기록)' {
    Get-Corpus
    $ci = $script:CorpusInfo
    Add-Note ('본 기록: 스크립트 블록(4104) {0}건 · 시작 기록(400) {1}건 · 입력 기록 {2}줄' -f $ci.ps4104, $ci.ps400, $ci.hist)
    if ($script:CorpusCapped) { Add-Note '명령 기록 일부가 개수 상한에 닿음 — 실제로 본 기간은 4번 메모·종합 참고' }
    $sbl = $null
    try { $sbl = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction Stop).EnableScriptBlockLogging } catch { }
    if ($sbl -ne 1) { Add-F '참고' 'PowerShell 스크립트 블록 기록이 켜져 있지 않음' '정책 EnableScriptBlockLogging 없음 — 의심스러운 블록만 자동으로 남습니다' '침입자는 PowerShell 을 많이 씁니다. 기록이 없으면 무엇을 실행했는지 알기 어렵습니다.' '그룹 정책에서 "PowerShell 스크립트 블록 로깅 켜기"를 켜 두면 사고 때 큰 도움이 됩니다.' }

    $res = Find-Rules $script:Corpus $PsRules
    Add-RuleFindings $res '공격 도구·악성코드가 흔히 쓰는 PowerShell 모양입니다. 관리 스크립트가 같은 낱말을 쓸 수도 있어 내용을 함께 봐야 합니다.' '시각·사용자를 확인하고, 해당 기록(이벤트 뷰어 > Microsoft > Windows > PowerShell > Operational)을 보존하세요.' 'PowerShell'

    # 인코딩된 명령 — 풀어서 다시 본다
    $risky = [ordered]@{}; $plain = New-Object System.Collections.ArrayList
    foreach ($e in $script:Corpus) {
        if ([string]$e.Src -like '*4104*') { continue }
        $m = $null
        try { $m = $EncRx.Match([string]$e.Text) } catch { Add-RxTimeout }
        if (-not $m -or -not $m.Success) { continue }
        $b = Get-B64Text $m.Groups[$m.Groups.Count - 1].Value
        $dec = Cut-Text $b.text
        $lab = ''
        if ($dec) { $lab = Test-Rules $dec $PsRisk; if (-not $lab) { $lab = Test-Rules $dec $BadCmd } }
        if ($b.ok -and -not $b.partial) { $shown = '풀어 본 내용: ' + (Hide-Secret $dec 200) }
        elseif ($b.ok) { $shown = '풀어 본 내용(기록이 잘려 앞부분만): ' + (Hide-Secret $dec 200) }
        else { $shown = '(' + $b.why + ' · 앞부분: ' + (Hide-Secret ([string]$e.Text) 80) + ')' }
        $line = (Format-Time $e.Time) + '  ' + [string]$e.Src + "`n    " + $shown
        if ($lab) {
            if (-not $risky.Contains($lab)) { $risky[$lab] = New-Object System.Collections.ArrayList }
            [void]$risky[$lab].Add($line)
        } else { [void]$plain.Add($line) }
    }
    foreach ($k in @($risky.Keys)) {
        Add-F '위험' ('인코딩해 숨긴 PowerShell 명령 — 풀어 보니 ' + $k + '(' + $risky[$k].Count + '건)') (Join-Lines $risky[$k] 5) '명령을 base64 로 숨겨 실행하는 것은 악성코드의 흔한 모양이고, 풀어 본 내용도 공격 모양입니다.' '시각·사용자를 확인하고 그 전후 기록을 보존하세요.'
        foreach ($ln in $risky[$k]) { [void]$script:CmdRows.Add([pscustomobject]@{ 점검 = 'PowerShell(인코딩)'; 등급 = '위험'; 내용 = $k; 건수 = 1; 처음 = ''; 마지막 = ''; 출처 = ''; 예 = ($ln -replace "`n", ' ') }) }
    }
    if ($plain.Count -gt 0) {
        Add-F '주의' ('인코딩된 PowerShell 명령 ' + $plain.Count + '건') (Join-Lines $plain 5) '명령을 base64 로 숨겨 실행하는 모양입니다. 관리 도구(SCCM·Ansible 등)도 쓰므로 내용을 봐야 합니다.' '풀어 본 내용이 우리 관리 작업인지 확인하세요.'
    }
}

# ── 7. 프로세스·도구 ──
Invoke-Check 7 '프로세스·도구(공격 도구·원격 제어 도구)' {
    if ($ProcsErr) { Add-Fail ('프로세스 목록을 읽지 못함: ' + $ProcsErr) }
    $rows = New-Object System.Collections.ArrayList
    $toolHits = New-Object System.Collections.ArrayList
    $remote = [ordered]@{}
    $strongProc = New-Object System.Collections.ArrayList
    $live = New-Object System.Collections.ArrayList
    $remoteRx = @($RemoteTools | ForEach-Object { @{ L = $_.L; RX = (New-Rx $_.R) } })

    foreach ($p in $Procs.Values) {
        $name = [string]$p.Name
        $path = [string]$p.ExecutablePath
        $cmd = [string]$p.CommandLine
        $cls = Get-PathClass $path
        $tool = Test-Rules $name $ToolRules
        if (-not $tool -and $path) { $tool = Test-Rules ([System.IO.Path]::GetFileName($path)) $ToolRules }
        if ($tool) {
            $rule = @($ToolRules | Where-Object { $_.L -eq $tool })[0]
            $lv = $rule.V
            if ($name -match '(?i)^rclone' -and $cls) { $lv = '위험' }
            [void]$toolHits.Add([pscustomobject]@{ V = $lv; L = $tool; S = ('실행 중: ' + $name + ' (PID ' + $p.ProcessId + ') ' + $path) })
        }
        if (($cls -eq 'strong' -or $cls -eq 'temp') -and $name -notmatch '(?i)^(dismhost|mpsigstub)\.exe$') { [void]$strongProc.Add(('{0} (PID {1})  {2}' -f $name, $p.ProcessId, $path) + "`n    " + (Hide-Secret $cmd 200)) }
        $low = ($name + '|' + $path).ToLower()
        foreach ($rt in $remoteRx) { if ((Test-RuleRx $low @($rt.RX))) { if (-not $remote.Contains($rt.L)) { $remote[$rt.L] = @{} }; $remote[$rt.L]['실행 중'] = 1 } }
        if ($cmd) { [void]$live.Add([pscustomobject]@{ Src = '지금 실행 중'; Time = $null; Text = (Cut-Text $cmd); Image = $path; Parent = '' }) }
        [void]$rows.Add([pscustomobject]@{ PID = $p.ProcessId; 부모PID = $p.ParentProcessId; 이름 = $name; 경로 = $path; 분류 = $cls; 명령줄 = (Hide-Secret $cmd 200) })
    }
    if ($Procs.Count -gt 0 -and -not $IsAdmin) { Add-Note '다른 사용자 프로세스의 경로·명령줄: 권한 부족으로 일부 건너뜀' }

    # 서비스·설치 목록에서 원격 제어 도구
    try {
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $low = ([string]$s.Name + '|' + [string]$s.DisplayName + '|' + [string]$s.PathName).ToLower()
            foreach ($rt in $remoteRx) { if ((Test-RuleRx $low @($rt.RX))) { if (-not $remote.Contains($rt.L)) { $remote[$rt.L] = @{} }; $remote[$rt.L]['서비스'] = 1 } }
        }
    } catch { }
    $ukeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    try { foreach ($h in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) { $ukeys += ('Registry::HKEY_USERS\' + $h.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall') } } catch { }
    foreach ($uk in $ukeys) {
        foreach ($sk in @(Get-ChildItem -LiteralPath $uk -ErrorAction SilentlyContinue)) {
            $dn = [string]$sk.GetValue('DisplayName')
            if (-not $dn) { continue }
            $low = $dn.ToLower()
            foreach ($rt in $remoteRx) {
                if ((Test-RuleRx $low @($rt.RX))) {
                    if (-not $remote.Contains($rt.L)) { $remote[$rt.L] = @{} }
                    $idt = [string]$sk.GetValue('InstallDate')
                    $tag = '설치 목록'
                    if ($idt) { $tag = '설치 목록(설치일 ' + $idt + ')' }
                    $remote[$rt.L][$tag] = 1
                }
            }
        }
    }

    # 실행 흔적(Prefetch) — 지금은 없는 도구도 실행된 적이 있으면 남는다
    $pfDir = Join-Path $env:windir 'Prefetch'
    $pfs = @()
    try { $pfs = @(Get-ChildItem -LiteralPath $pfDir -Filter '*.pf' -ErrorAction Stop) } catch { if (-not $IsAdmin) { Add-Note '실행 흔적(Prefetch): 권한 부족으로 건너뜀' } }
    foreach ($pf in $pfs) {
        $exe = $pf.Name -replace '-[0-9A-Fa-f]{8}\.pf$', ''
        $tool = Test-Rules $exe $ToolRules
        if ($tool) {
            $rule = @($ToolRules | Where-Object { $_.L -eq $tool })[0]
            [void]$toolHits.Add([pscustomobject]@{ V = $rule.V; L = $tool; S = ('실행 흔적: ' + $exe + ' · 마지막 실행 ' + (Format-Time $pf.LastWriteTime)) })
        }
        $low = $exe.ToLower()
        foreach ($rt in $remoteRx) { if ((Test-RuleRx $low @($rt.RX))) { if (-not $remote.Contains($rt.L)) { $remote[$rt.L] = @{} }; $remote[$rt.L]['실행 흔적 ' + (Format-Time $pf.LastWriteTime)] = 1 } }
    }

    foreach ($lv in @('위험', '주의')) {
        $hs = @($toolHits | Where-Object { $_.V -eq $lv })
        if ($hs.Count -eq 0) { continue }
        $labels = (@($hs | ForEach-Object { $_.L } | Sort-Object -Unique)) -join ', '
        $why = '침입자가 비밀번호를 빼내거나 내부를 살피고 자료를 빼낼 때 흔히 쓰는 도구입니다.'
        $how = '설치·실행한 사람이 있는지 확인하세요. 지우기 전에 파일과 실행 시각을 보존하세요.'
        if ($lv -eq '주의') { $why = '관리자도 쓰는 도구지만 침입자도 자주 씁니다(내부 정찰·터널·자료 유출).'; $how = '우리가 설치·실행한 것인지 확인하세요.' }
        Add-F $lv ($labels + ' (' + $hs.Count + '건)') (Join-Lines @($hs | ForEach-Object { $_.S })) $why $how
    }
    if ($strongProc.Count -gt 0) { Add-F '주의' ('임시·공용 폴더에서 실행 중인 프로그램 ' + $strongProc.Count + '개') (Join-Lines $strongProc 6) '정상 프로그램은 보통 Program Files·Windows 폴더에서 실행됩니다. 임시·공용 폴더에서 도는 프로그램은 악성코드가 흔히 쓰는 자리입니다(설치 프로그램일 수도 있음).' '파일의 서명·만든 시각을 확인하세요(파일 속성 > 디지털 서명).' }

    # 명령 기록·실행 중 명령줄에서 비밀번호 탈취·자료 유출 모양
    Get-Corpus
    $all = New-Object System.Collections.ArrayList
    foreach ($x in $script:Corpus) { [void]$all.Add($x) }
    foreach ($x in $live) { [void]$all.Add($x) }
    $res = Find-Rules $all $CredRules
    Add-RuleFindings $res '침입자가 관리자 비밀번호를 빼내 다른 컴퓨터·서버로 퍼지거나 자료를 빼낼 때 쓰는 명령입니다.' '실행한 계정·시각을 확인하고, 이 컴퓨터에서 쓰던 관리자 비밀번호는 모두 바뀌어야 할 수 있습니다(바꾸기 전에 전문 조사 권장).' '프로세스·도구'

    foreach ($k in @($remote.Keys)) {
        Add-F '참고' ('원격 제어 도구: ' + $k) ((@($remote[$k].Keys) | Sort-Object) -join ' · ') '원격 제어 도구는 정상 업무에도 쓰지만, 침입자가 다시 들어오려고 몰래 설치하는 경우가 많습니다.' '직접 설치한 적이 없다면 설치 날짜와 도구의 접속 기록을 확인하세요.'
    }
    Save-Tsv 'processes' $rows
}

# ── 8. 네트워크 ──
Invoke-Check 8 '네트워크 연결(바깥 연결·열린 포트)' {
    if ($ProcsErr) { Add-Fail ('프로세스 목록을 읽지 못함: ' + $ProcsErr) }
    $conns = New-Object System.Collections.ArrayList
    try {
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) {
            [void]$conns.Add([pscustomobject]@{ L = [string]$c.LocalAddress; LP = [int]$c.LocalPort; R = [string]$c.RemoteAddress; RP = [int]$c.RemotePort; S = [string]$c.State; P = [int]$c.OwningProcess })
        }
    } catch {
        try {
            foreach ($ln in @(netstat.exe -ano)) {
                if ($ln -notmatch '^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)\s*$') { continue }
                $st = 'Other'
                if ($matches[4] -eq '0') { $st = 'Listen' } elseif ($matches[5] -notmatch '(?i)wait|close|syn|fin') { $st = 'Established' }
                [void]$conns.Add([pscustomobject]@{ L = $matches[1].Trim('[', ']'); LP = [int]$matches[2]; R = $matches[3].Trim('[', ']'); RP = [int]$matches[4]; S = $st; P = [int]$matches[6] })
            }
        } catch { Add-Fail ('연결 목록을 읽지 못함: ' + $_.Exception.Message) }
    }
    $rows = New-Object System.Collections.ArrayList
    $hits = [ordered]@{}
    $sigSeen = @{}
    # 채굴 풀에 흔한 포트(리눅스판과 같은 목록) — 이 컴퓨터가 듣는 포트가 아닌, 바깥으로 나간 연결만
    $poolPorts = @(3333, 4444, 5555, 6666, 7777, 14433, 14444, 45560, 45700)
    $lports = @{}
    foreach ($c in $conns) { if ($c.S -eq 'Listen') { $lports[$c.LP] = 1 } }
    foreach ($c in $conns) {
        if ($c.S -ne 'Established' -or -not (Test-PublicIp $c.R)) { continue }
        $p = $Procs[$c.P]
        $name = ''; $path = ''; $cmd = ''
        if ($p) { $name = [string]$p.Name; $path = [string]$p.ExecutablePath; $cmd = [string]$p.CommandLine }
        $cls = Get-PathClass $path
        $lvl = ''; $why = ''
        if ($cls -eq 'strong') {
            $lvl = '위험'; $why = '임시·공용 폴더에서 도는, 서명 없는 프로그램이 인터넷 주소와 연결됨'
            # 압축을 풀어 임시 폴더에서 바로 실행한 정상 앱·설치 프로그램도 있다 — 서명이 유효하면 주의로 낮춘다
            $sgn = ''
            if ($sigSeen.ContainsKey($path)) { $sgn = $sigSeen[$path] } else { $sgn = Get-SignState $path; $sigSeen[$path] = $sgn }
            if ($sgn -like '유효*') { $lvl = '주의'; $why = '임시·공용 폴더에서 도는 프로그램이 인터넷 주소와 연결됨(서명 ' + $sgn + ')' }
            elseif (-not $sgn) { $why = '임시·공용 폴더에서 도는 프로그램이 인터넷 주소와 연결됨(서명 확인 못 함)' }
        }
        elseif ($cls -eq 'temp') { $lvl = '주의'; $why = '임시 폴더에서 도는 프로그램이 인터넷 주소와 연결됨' }
        elseif ($name -match '(?i)^mshta\.exe$') { $lvl = '위험'; $why = 'mshta 가 인터넷 주소와 연결됨' }
        elseif ($name -match '(?i)^(rundll32|regsvr32)\.exe$') {
            $dl = @(Get-CmdPaths $cmd | Where-Object { (Get-PathClass $_) -ne '' })
            if ($cmd -match '(?i)(rundll32|regsvr32)(\.exe)?"?\s*$' -or $dl.Count -gt 0) { $lvl = '위험'; $why = '인자 없이 또는 사용자 폴더 DLL 로 도는 rundll32·regsvr32 가 인터넷 주소와 연결됨(원격 조종 악성코드가 흔히 숨는 모양)' }
            else { $lvl = '주의'; $why = 'rundll32·regsvr32 가 인터넷 주소와 연결됨' }
        }
        elseif ($name -match '(?i)^(powershell|pwsh|wscript|cscript|cmd|certutil|bitsadmin)\.exe$') { $lvl = '주의'; $why = '스크립트·명령 프로그램이 인터넷 주소와 연결됨' }
        if (-not $lvl -and $poolPorts -contains $c.RP -and -not $lports.ContainsKey($c.LP)) {
            if ($cls) { $lvl = '위험'; $why = '사용자·임시 폴더 프로그램이 채굴 풀에 흔한 포트(' + $c.RP + ')로 바깥과 연결됨' }
            else { $lvl = '주의'; $why = '채굴 풀·원격 조종 도구에 흔한 포트(' + $c.RP + ')로 바깥과 연결됨' }
        }
        [void]$rows.Add([pscustomobject]@{ 상태 = '연결'; 로컬 = ($c.L + ':' + $c.LP); 원격 = ($c.R + ':' + $c.RP); PID = $c.P; 이름 = $name; 경로 = $path; 등급 = $lvl })
        if ($lvl) {
            $k = $lvl + '|' + $c.P
            if (-not $hits.Contains($k)) { $hits[$k] = @{ lvl = $lvl; why = $why; head = ('{0} (PID {1})  {2}' -f $name, $c.P, $path); cmd = (Hide-Secret $cmd 200); r = (New-Object System.Collections.ArrayList) } }
            [void]$hits[$k].r.Add($c.R + ':' + $c.RP)
        }
    }
    foreach ($k in @($hits.Keys)) {
        $h = $hits[$k]
        $seen = $h.head + "`n" + '연결: ' + ((@($h.r | Select-Object -Unique | Select-Object -First 8)) -join ', ')
        if ($h.cmd) { $seen += "`n" + '명령줄: ' + $h.cmd }
        Add-F $h.lvl $h.why $seen '원격 조종 악성코드는 이렇게 바깥 서버와 연결을 유지하며 명령을 받습니다.' '프로그램을 끄거나 지우기 전에 파일과 연결 주소를 기록해 두고 전문 조사를 받으세요(증거 보존).'
    }

    $listen = @($conns | Where-Object { $_.S -eq 'Listen' -and $_.L -notmatch '^(127\.|::1$)' })
    $ports = @($listen | ForEach-Object { $_.LP } | Sort-Object -Unique)
    $susL = New-Object System.Collections.ArrayList
    foreach ($c in $listen) {
        $p = $Procs[$c.P]
        $name = ''; $path = ''
        if ($p) { $name = [string]$p.Name; $path = [string]$p.ExecutablePath }
        [void]$rows.Add([pscustomobject]@{ 상태 = '듣기'; 로컬 = ($c.L + ':' + $c.LP); 원격 = ''; PID = $c.P; 이름 = $name; 경로 = $path; 등급 = '' })
        if (@('strong', 'temp') -contains (Get-PathClass $path)) { [void]$susL.Add(('포트 {0}  {1} (PID {2})  {3}' -f $c.LP, $name, $c.P, $path)) }
    }
    if ($susL.Count -gt 0) { Add-F '주의' ('임시·공용 폴더 프로그램이 접속을 받는 포트를 엶 ' + $susL.Count + '건') (Join-Lines $susL) '바깥에서 접속해 조종하는 뒷문(바인드 셸·프록시)일 수 있습니다.' '어떤 프로그램인지 확인하세요.' }
    if ($ports.Count -gt 0) {
        $t = '접속을 받는 포트 ' + $ports.Count + '개'
        if ($ports -contains 3389) { $t += '(원격 데스크톱 3389 포함)' }
        Add-F '참고' $t ('포트: ' + ((@($ports | Select-Object -First 40)) -join ', ')) '열린 포트가 인터넷에 그대로 보이면 공격 대상이 됩니다.' '방화벽·공유기에서 인터넷에 열 필요가 없는 포트는 막혀 있는지 확인하세요.'
    }
    Save-Tsv 'network' $rows
}

# ── 9. 웹셸 ──
Invoke-Check 9 '웹셸(IIS 등 웹 루트)' {
    $roots = @(Get-WebRoots)
    if ($script:AppHostUnread) { Add-Note 'IIS 설정(applicationHost.config): 권한 부족으로 건너뜀' }
    $uniq = @{}
    $rootList = New-Object System.Collections.ArrayList
    $netRoots = New-Object System.Collections.ArrayList
    foreach ($rt in $roots) {
        if (-not $rt) { continue }
        # 네트워크 공유·네트워크 드라이브의 웹 폴더는 읽지 않는다(다른 서버에 접속하게 되므로)
        if (Test-NetPath $rt) { if (-not $netRoots.Contains($rt)) { [void]$netRoots.Add($rt) }; continue }
        $why = Test-LocalChain $rt.TrimEnd('\')
        if ($why -like '재분석*') { Add-Note ('정션·링크라 읽지 않은 웹 폴더: ' + $rt); continue }
        if ($why) { continue }
        $k = $rt.TrimEnd('\').ToLower()
        if ($uniq.ContainsKey($k)) { continue }
        $uniq[$k] = 1
        [void]$rootList.Add($rt.TrimEnd('\'))
    }
    if ($netRoots.Count -gt 0) { Add-Note ('네트워크 공유라 읽지 않은 웹 폴더 ' + $netRoots.Count + '곳: ' + ((@($netRoots | Select-Object -First 3)) -join ', ')) }

    $rows = New-Object System.Collections.ArrayList
    if ($rootList.Count -eq 0) { $script:Cur.State = '해당 없음(웹 폴더 없음)' }
    else {
        # 웹 폴더만, 깊이 15·파일 5000개·90초 제한으로 훑는다
        $exts = @('.aspx', '.ashx', '.asmx', '.ascx', '.asax', '.svc', '.cshtml', '.vbhtml', '.asp', '.asa', '.cer', '.cdx', '.php', '.php5', '.phtml', '.jsp', '.jspx')
        $files = New-Object System.Collections.ArrayList
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $queue = New-Object System.Collections.Queue
        foreach ($rt in $rootList) { $queue.Enqueue(@($rt, 0)) }
        $cut = $false
        $seenF = @{}
        $reparseF = 0
        while ($queue.Count -gt 0) {
            if ($sw.Elapsed.TotalSeconds -gt 90 -or $files.Count -ge 5000) { $cut = $true; break }
            $it = $queue.Dequeue()
            try {
                $di = New-Object System.IO.DirectoryInfo($it[0])
                # 한 폴더의 파일을 한 번에 다 읽지 않고 하나씩(폴더 하나에서 최대 50000개까지만 본다)
                $seenInDir = 0
                foreach ($fi in $di.EnumerateFiles()) {
                    $seenInDir++
                    if ($seenInDir -gt 50000) { $cut = $true; break }
                    if ($files.Count -ge 5000) { break }
                    $ln = $fi.Name.ToLower()
                    if ($exts -notcontains $fi.Extension.ToLower() -and $ln -ne 'web.config') { continue }
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $reparseF++; continue }
                    $fk = $fi.FullName.ToLower()
                    if ($seenF.ContainsKey($fk)) { continue }
                    $seenF[$fk] = 1
                    [void]$files.Add($fi)
                }
                if ($it[1] -lt 15) {
                    $seenInDir = 0
                    foreach ($sd in $di.EnumerateDirectories()) {
                        $seenInDir++
                        if ($seenInDir -gt 50000) { $cut = $true; break }
                        if (($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $queue.Enqueue(@($sd.FullName, ($it[1] + 1)))
                    }
                }
            } catch { }
        }
        if ($cut) { Add-Note '웹 폴더가 커서 일부만 봄(파일 5000개·90초 제한)' }
        Add-Note ('본 웹 폴더 ' + $rootList.Count + '곳 · 서버 스크립트 파일 ' + $files.Count + '개')
        $names = New-Object System.Collections.ArrayList
        $rw = [System.Diagnostics.Stopwatch]::StartNew()
        $unread = 0
        $tmo = 0
        foreach ($fi in $files) {
            # 내용 읽기도 120초까지만(파일 5000개 × 2MB 가 다 걸리지 않게)
            if ($rw.Elapsed.TotalSeconds -gt 120) { $unread++; continue }
            $recent = ($fi.LastWriteTime -ge $Since)
            $lvl = ''; $why = ''
            $txt = ''
            # 목록을 만든 뒤 읽기까지 시간이 흐르므로, 읽기 직전에 경로를 다시 확인한다. 내용은 앞 2MB 만 본다.
            $why = Test-LocalChain $fi.FullName
            if ($why) { if ($why -like '재분석*') { $reparseF++ }; continue }
            $txt = Read-TextShared $fi.FullName 2097152
            $script:RxTimedOut = $false
            $strong = Test-Rules $txt $WebStrong
            if ($fi.Name -eq 'web.config') {
                # web.config 는 스스로를 스크립트로 실행하게 만든 모양만 본다(정상 설정 파일은 걸리지 않게)
                $strong = ''
                $wc = Test-Rules $txt $WebConfigRules
                if ($wc) { $lvl = (@($WebConfigRules | Where-Object { $_.L -eq $wc }))[0].V; $why = $wc }
            }
            if ($lvl) { }
            elseif ($strong) { $lvl = '위험'; $why = $strong }
            elseif ($fi.FullName -match '(?i)\\aspnet_client\\' -and $fi.Extension -match '(?i)^\.(aspx|ashx|asp|asmx)$') { $lvl = '위험'; $why = 'aspnet_client 폴더의 서버 스크립트(원래 .js 만 있는 곳 — 웹셸을 숨기는 흔한 자리)' }
            elseif ($fi.Extension -match '(?i)^\.(cer|asa|cdx)$' -and $txt -match '<%') { $lvl = '위험'; $why = '인증서 등 다른 확장자로 위장한 서버 스크립트' }
            elseif ($recent -and -not $script:RxTimedOut -and $fi.Name -ne 'web.config') {
                $w = Test-Rules $txt $WebWeak
                if ($w) { $lvl = '주의'; $why = '최근 바뀐 파일에 명령 실행·코드 불러오기 함수(' + $w + ')' }
            }
            if ($script:RxTimedOut -and -not $lvl) { $tmo++; $why = '판정 못 함(시간 초과)'; [void]$rows.Add([pscustomobject]@{ 등급 = ''; 바뀐시각 = (Format-Time $fi.LastWriteTime); 크기 = $fi.Length; 경로 = $fi.FullName; 이유 = $why }); continue }
            if ($lvl -or $recent) { [void]$rows.Add([pscustomobject]@{ 등급 = $lvl; 바뀐시각 = (Format-Time $fi.LastWriteTime); 크기 = $fi.Length; 경로 = $fi.FullName; 이유 = $why }) }
            if ($lvl) { [void]$names.Add($fi.Name) }
        }
        if ($tmo -gt 0) { Add-Note ('판정 못 함(정규식 시간 초과) 웹 파일 ' + $tmo + '개 — details\webfiles.tsv') }
        if ($reparseF -gt 0) { Add-Note ('정션·링크(재분석 지점)라 읽지 않은 웹 파일 ' + $reparseF + '개') }
        if ($unread -gt 0) { Add-Note ('시간 제한(120초)으로 파일 ' + $unread + '개는 내용을 못 봄') }
        $script:WebShellNames = @($names)
        $hr = @($rows | Where-Object { $_.등급 -eq '위험' })
        foreach ($h in @($hr | Select-Object -First 10)) { Add-F '위험' ('웹셸로 보이는 파일 — ' + $h.이유) ($h.경로 + "`n" + '바뀐 시각: ' + $h.바뀐시각 + ' · 크기 ' + $h.크기 + ' 바이트') '웹셸은 웹 서버에 올린 뒷문으로, 바깥에서 서버 명령을 마음대로 실행합니다.' '파일을 지우기 전에 복사해 두고(증거), 그 파일을 부른 웹 로그 출발지를 확인하세요(-WebLogDir).' }
        if ($hr.Count -gt 10) { Add-F '위험' ('웹셸로 보이는 파일 ' + ($hr.Count - 10) + '개 더') 'details\webfiles.tsv 참고' '웹셸은 웹 서버에 올린 뒷문입니다.' '전문 조사를 권합니다.' }
        $wr = @($rows | Where-Object { $_.등급 -eq '주의' })
        if ($wr.Count -gt 0) { Add-F '주의' ('최근 바뀐 웹 스크립트에 명령 실행 함수 ' + $wr.Count + '개') (Join-Lines @($wr | ForEach-Object { $_.바뀐시각 + '  ' + $_.경로 + "`n    " + $_.이유 })) '정상 프로그램도 쓰는 함수지만, 최근에 바뀌었다면 배포한 것인지 확인이 필요합니다.' '배포 기록과 바뀐 시각을 맞춰 보세요.' }
        $rc = @($rows | Where-Object { -not $_.등급 })
        if ($rc.Count -gt 0) { Add-F '참고' ('최근 ' + $DaysN + '일 안에 바뀐 웹 스크립트 ' + $rc.Count + '개') (Join-Lines @($rc | Sort-Object 바뀐시각 -Descending | ForEach-Object { $_.바뀐시각 + '  ' + $_.경로 }) 8) '배포하지 않았는데 바뀐 파일이 있으면 침입 흔적일 수 있습니다.' '배포 기록과 맞춰 보세요.' }
    }
    Save-Tsv 'webfiles' $rows

    # 웹 서버 프로세스가 명령 창·정찰 명령을 띄운 기록(웹셸이 실행된 흔적)
    Get-Corpus
    $webP = '(?i)\\(w3wp|httpd|php-cgi|nginx)\.exe$'
    $reconK = '(?i)\\(whoami|net|net1|nltest|systeminfo|certutil|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript|quser|tasklist|ipconfig|netstat|schtasks|wmic|curl|reg)\.exe$'
    $shellK = '(?i)\\(cmd|powershell|pwsh)\.exe$'
    $wr1 = New-Object System.Collections.ArrayList; $wr2 = New-Object System.Collections.ArrayList; $sq = New-Object System.Collections.ArrayList
    $items = New-Object System.Collections.ArrayList
    foreach ($x in $script:Corpus) { if ($x.Parent) { [void]$items.Add($x) } }
    foreach ($p in $Procs.Values) {
        $pp = $Procs[[int]$p.ParentProcessId]
        if ($pp -and $pp.ExecutablePath) { [void]$items.Add([pscustomobject]@{ Src = '지금 실행 중'; Time = $null; Text = (Cut-Text ([string]$p.CommandLine)); Image = [string]$p.ExecutablePath; Parent = [string]$pp.ExecutablePath }) }
    }
    foreach ($x in $items) {
        $img = [string]$x.Image; $par = [string]$x.Parent
        $line = (Format-Time $x.Time) + '  ' + $par + ' → ' + $img + "`n    " + (Hide-Secret ([string]$x.Text) 200) + '  [' + $x.Src + ']'
        if ($par -match $webP) {
            if ($img -match $reconK) { [void]$wr1.Add($line) }
            elseif ($img -match $shellK) { if ((Test-Rules ([string]$x.Text) $BadCmd) -or [string]$x.Text -match '(?i)\b(whoami|net\s+user|net\s+localgroup|nltest|systeminfo|ipconfig|tasklist|quser)\b') { [void]$wr1.Add($line) } else { [void]$wr2.Add($line) } }
        } elseif ($par -match '(?i)\\sqlservr\.exe$' -and ($img -match $shellK -or $img -match $reconK)) { [void]$sq.Add($line) }
    }
    if ($wr1.Count -gt 0) { Add-F '위험' ('웹 서버 프로세스가 정찰·명령 프로그램을 실행함 ' + $wr1.Count + '건') (Join-Lines $wr1 6) '웹 서버(w3wp 등)가 whoami·net 같은 명령을 띄우는 것은 웹셸로 서버를 조종한 전형적인 흔적입니다.' '그 시각의 웹 로그에서 요청 주소·출발지를 찾고, 웹 폴더의 해당 파일을 보존하세요.' }
    if ($wr2.Count -gt 0) { Add-F '주의' ('웹 서버 프로세스가 명령 창·PowerShell 을 실행함 ' + $wr2.Count + '건') (Join-Lines $wr2 6) '웹 프로그램이 명령 창을 띄우는 일은 드뭅니다. 웹셸일 수도, 프로그램 기능일 수도 있습니다.' '어떤 웹 프로그램 기능인지 개발 담당자에게 확인하세요.' }
    if ($sq.Count -gt 0) { Add-F '주의' ('DB 서버(SQL Server)가 명령을 실행함 ' + $sq.Count + '건') (Join-Lines $sq 6) 'xp_cmdshell 로 명령을 실행한 흔적입니다. SQL 인젝션 침입에서 자주 보입니다.' 'xp_cmdshell 을 쓰는 업무가 있는지 확인하세요.' }
}

# ── 10. IIS 접근 로그(선택) ──
Invoke-Check 10 'IIS 접근 로그(선택: -WebLogDir)' {
    if (-not $WebLogDir) {
        $script:Cur.State = '건너뜀'
        $def = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
        if (Test-Path -LiteralPath $def) { Add-Note ('-WebLogDir 를 주지 않아 건너뜀 — IIS 로그가 있습니다. -WebLogDir "' + $def + '" 로 다시 실행하면 대량 조회를 봅니다') }
        else { Add-Note '-WebLogDir 를 주지 않아 건너뜀' }
        return
    }
    $files = @(Get-ChildItem -LiteralPath $WebLogDir -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime -Descending | Select-Object -First 300)
    if ($files.Count -eq 0) { $script:Cur.State = '로그 없음'; Add-Note ('최근 ' + $DaysN + '일 안의 .log 파일이 없음'); return }
    $sinceDay = $Since.ToUniversalTime().ToString('yyyy-MM-dd')
    $skipK = @{ 'page' = 1; 'size' = 1; 'limit' = 1; 'offset' = 1; 'sort' = 1; 'order' = 1; 'lang' = 1; '_' = 1; 't' = 1; 'ts' = 1; 'v' = 1; 'ver' = 1; 'callback' = 1; 'nocache' = 1; 'rnd' = 1 }
    $IPS = @{}; $EI = @{}
    $SEEN = New-Object 'System.Collections.Generic.HashSet[string]'
    $shellNames = @{}
    foreach ($n in $script:WebShellNames) { $shellNames['/' + ([string]$n).ToLower()] = 1 }
    $shellHits = @{}
    $lines = 0; $capped = $false; $seenCap = $false
    foreach ($lf in $files) {
        if ($capped) { break }
        $idx = $null; $sr = $null
        try {
            $fs = New-Object System.IO.FileStream($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
            $sr = New-Object System.IO.StreamReader($fs)
            while ($true) {
                $line = $sr.ReadLine()
                if ($null -eq $line) { break }
                if ($line.StartsWith('#Fields:')) {
                    $cols = $line.Substring(8).Trim().Split(' ')
                    $idx = @{}
                    for ($i = 0; $i -lt $cols.Count; $i++) { $idx[$cols[$i]] = $i }
                    if (-not ($idx.ContainsKey('c-ip') -and $idx.ContainsKey('cs-uri-stem') -and $idx.ContainsKey('cs-method'))) { $idx = $null }
                    continue
                }
                if ($line.StartsWith('#') -or -not $idx) { continue }
                $lines++
                if ($lines -gt 1000000) { $capped = $true; break }
                $w = $line.Split(' ')
                if ($w.Count -lt $idx.Count) { continue }
                if ($idx.ContainsKey('date') -and $w[$idx['date']] -lt $sinceDay) { continue }
                $ip = $w[$idx['c-ip']]
                $stem = $w[$idx['cs-uri-stem']]
                $meth = $w[$idx['cs-method']]
                $code = '-'
                if ($idx.ContainsKey('sc-status')) { $code = $w[$idx['sc-status']] }
                $q = '-'
                if ($idx.ContainsKey('cs-uri-query')) { $q = $w[$idx['cs-uri-query']] }
                $when = ''
                if ($idx.ContainsKey('date') -and $idx.ContainsKey('time')) { $when = $w[$idx['date']] + ' ' + $w[$idx['time']] }
                $x = $null
                if ($IPS.ContainsKey($ip)) { $x = $IPS[$ip] }
                elseif ($IPS.Count -lt 200000) { $x = @{ n = 0; ok = 0; f = $when; l = $when }; $IPS[$ip] = $x }
                else { $seenCap = $true }
                if ($x) {
                    $x.n++
                    if ($code -like '2*') { $x.ok++ }
                    if ($when -and $when -lt $x.f) { $x.f = $when }
                    if ($when -gt $x.l) { $x.l = $when }
                }
                # 식별값(경로 숫자·쿼리 값)은 원문을 남기지 않고 서로 다른 개수만 센다
                $ids = New-Object System.Collections.Generic.List[string]
                $segs = $stem.Split('/')
                $ep = ''
                for ($i = 1; $i -lt $segs.Count; $i++) {
                    $sg = $segs[$i]
                    if ($sg -match '^\d{3,}$') { $ids.Add('p' + $i + '=' + $sg); $sg = '{n}' }
                    elseif ($sg.Length -ge 16 -and $sg -match '^[0-9A-Fa-f-]+$') { $ids.Add('p' + $i + '=' + $sg); $sg = '{id}' }
                    $ep += '/' + $sg
                }
                if (-not $ep) { $ep = '/' }
                $ep = $meth + ' ' + $ep
                if ($q -and $q -ne '-') {
                    foreach ($kv in $q.Split('&')) {
                        $e = $kv.IndexOf('=')
                        if ($e -lt 1) { continue }
                        $kk = $kv.Substring(0, $e)
                        if ($e -ge $kv.Length - 1 -or $skipK.ContainsKey($kk.ToLower())) { continue }
                        $ids.Add($kv)
                    }
                }
                $k2 = $ep + "`t" + $ip
                # 메모리 상한: (주소·출발지) 묶음 20만 개, 서로 다른 식별값 100만 개까지만 센다
                $y = $null
                if ($EI.ContainsKey($k2)) { $y = $EI[$k2] }
                elseif ($EI.Count -lt 200000) { $y = @{ ids = 0; n = 0; ok = 0; f = $when; l = $when }; $EI[$k2] = $y }
                else { $seenCap = $true }
                if ($y) {
                    $y.n++
                    if ($code -like '2*') { $y.ok++ }
                    if ($when -gt $y.l) { $y.l = $when }
                    if (-not $seenCap) {
                        foreach ($id in $ids) { if ($SEEN.Add($k2 + "`n" + $id)) { $y.ids++ } }
                        if ($SEEN.Count -gt 1000000) { $seenCap = $true }
                    }
                }
                if ($shellNames.Count -gt 0 -and $code -like '2*') {
                    $sl = $stem.ToLower()
                    foreach ($sn in $shellNames.Keys) {
                        if ($sl.EndsWith($sn)) {
                            $hk = $sn + "`t" + $ip
                            if (-not $shellHits.ContainsKey($hk)) { $shellHits[$hk] = @{ n = 0; f = $when; l = $when } }
                            $shellHits[$hk].n++
                            if ($when -gt $shellHits[$hk].l) { $shellHits[$hk].l = $when }
                        }
                    }
                }
            }
        } catch { } finally { if ($sr) { $sr.Dispose() } }
    }
    if ($capped) { Add-Note '로그가 커서 최근 파일부터 100만 줄까지만 봄' }
    if ($seenCap) { Add-Note '주소·식별값이 너무 많아 일부 개수는 덜 셌음(메모리 상한)' }
    Add-Note ('본 로그 ' + $files.Count + '개 · ' + $lines + '줄 (IIS 로그 시각은 보통 UTC)')

    $iprows = @($IPS.Keys | Sort-Object { $IPS[$_].n } -Descending | ForEach-Object { [pscustomobject]@{ 출발지 = $_; 공인 = (Test-PublicIp $_); 요청 = $IPS[$_].n; 성공2xx = $IPS[$_].ok; 처음 = $IPS[$_].f; 마지막 = $IPS[$_].l } })
    Save-Tsv 'weblog_ip' $iprows
    if ($iprows.Count -gt 0) { Add-F '참고' '웹 요청 출발지 상위' (Join-Lines @($iprows | Select-Object -First 10 | ForEach-Object { '{0}  요청 {1} · 2xx {2} · {3} ~ {4}' -f $_.출발지, $_.요청, $_.성공2xx, $_.처음, $_.마지막 }) 10) '요청이 한 곳에 몰려 있으면 자동화된 수집·공격일 수 있습니다.' '상위 출발지가 우리 사용자·검색 로봇인지 확인하세요.' }

    $enum = @($EI.Keys | Where-Object { $EI[$_].ids -ge 200 } | Sort-Object { $EI[$_].ids } -Descending | ForEach-Object {
        $pr = $_.Split("`t")
        [pscustomobject]@{ 서로다른식별값 = $EI[$_].ids; 요청 = $EI[$_].n; 성공2xx = $EI[$_].ok; 출발지 = $pr[1]; 엔드포인트 = $pr[0]; 처음 = $EI[$_].f; 마지막 = $EI[$_].l } })
    Save-Tsv 'weblog_enum' $enum
    if ($enum.Count -gt 0) { Add-F '주의' ('한 출발지가 한 주소에서 서로 다른 식별값을 대량 조회 ' + $enum.Count + '건') (Join-Lines @($enum | ForEach-Object { '{0}  {1}  서로 다른 식별값 {2}개 · 요청 {3} · 2xx {4} · {5} ~ {6}' -f $_.출발지, $_.엔드포인트, $_.서로다른식별값, $_.요청, $_.성공2xx, $_.처음, $_.마지막 }) 8) '고객 번호 등을 바꿔 가며 대량으로 조회하면 권한 우회·개인정보 수집일 수 있습니다(식별값 원문은 남기지 않고 개수만 셌습니다).' '이 주소가 인증·권한 검사를 하는지, 출발지가 정상 사용자인지 확인하세요.' }
    if ($shellHits.Count -gt 0) { Add-F '위험' ('웹셸로 보이는 파일을 부른 요청 ' + $shellHits.Count + '건(파일·출발지별)') (Join-Lines @($shellHits.Keys | ForEach-Object { $pr = $_.Split("`t"); '{0}  ←  {1}  {2}회 · {3} ~ {4}' -f $pr[0], $pr[1], $shellHits[$_].n, $shellHits[$_].f, $shellHits[$_].l })) '9번에서 찾은 파일을 바깥에서 실제로 불렀습니다. 웹셸을 쓴 출발지와 시각입니다.' '이 출발지의 다른 요청과 그 시각의 서버 기록을 보존하세요.' }
}

# ───────────────────────── 종합·보고서 ─────────────────────────
$nR = @($F | Where-Object { $_.Level -eq '위험' }).Count
$nW = @($F | Where-Object { $_.Level -eq '주의' }).Count
$nI = @($F | Where-Object { $_.Level -eq '참고' }).Count
# 서버 윈도우(ProductType 2·3)면 '서버', 워크스테이션(1)이면 '컴퓨터'
$Machine = '컴퓨터'
if ($IsServer) { $Machine = '서버' }
$C_RISK = '침해 흔적으로 보이는 항목이 있습니다. ' + $Machine + '를 끄거나 파일을 지우지 마세요(원인 조사에 필요한 증거가 사라집니다). 전문 조사를 권합니다.'
$C_WARN = '바로 침해라고 단정할 수는 없지만 확인이 필요한 항목이 있습니다.'
$C_NONE = '흔히 보이는 침해 흔적은 찾지 못했습니다.'
$Update = '점검 항목은 계속 보강됩니다. 가끔 최신 판을 받아 다시 점검하세요: https://selap.co.kr/support/self-check/'
$Closing = 'SELQ 침해사고 원인분석은 어디로 들어와 언제 무엇을 했는지 근거 로그와 함께 밝히고, 재발을 막는 조치까지 안내합니다.'
$NotSent = '이 점검 결과는 SELap 으로 전송되지 않았습니다. 결과는 이 컴퓨터의 결과 폴더에만 있습니다.'
$Conclusion = $C_NONE; $VerdictClass = 'ok'; $VerdictColor = 'Green'
if ($nR -gt 0) { $Conclusion = $C_RISK; $VerdictClass = 'risk'; $VerdictColor = 'Red' }
elseif ($nW -gt 0) { $Conclusion = $C_WARN; $VerdictClass = 'warn'; $VerdictColor = 'Yellow' }
$Order = @{ '위험' = 0; '주의' = 1; '참고' = 2 }
$Sorted = @($F | Sort-Object @{ Expression = { $Order[$_.Level] } }, @{ Expression = { $_.No } })
$AdminText = '아니요(일부 건너뜀)'
if ($IsAdmin) { $AdminText = '예' }

Save-Tsv 'commands' $CmdRows
Save-Tsv 'errors' $ErrRows
Save-Tsv 'findings' @($Sorted | ForEach-Object { [pscustomobject]@{ 등급 = $_.Level; 점검 = ('{0}. {1}' -f $_.No, $_.Check); 항목 = $_.Title; 본것 = $_.Seen; 왜중요한가 = $_.Why; 확인방법 = $_.How } })

# 종합 메모: 이벤트 상한에 닿아 일부 기간만 본 것, 결과 폴더 위치를 바꾼 것
$SumNotes = New-Object System.Collections.ArrayList
$FailedChecks = @($Checks | Where-Object { $_.Failed })
if ($FailedChecks.Count -gt 0) { [void]$SumNotes.Add(('완료하지 못한 점검 {0}개({1}) — 이 항목들은 이상 없음으로 볼 수 없습니다. 오류는 details\errors.tsv' -f $FailedChecks.Count, ((@($FailedChecks | ForEach-Object { [string]$_.No + '번' })) -join ', '))) }
if ($ReparseSkips.Count -gt 0) { [void]$SumNotes.Add(('정션·링크(재분석 지점)라 읽지 않은 곳 {0}개: {1}' -f $ReparseSkips.Count, ((@($ReparseSkips | Select-Object -First 3)) -join ' / '))) }
foreach ($n in $CapNotes) { [void]$SumNotes.Add($n) }
if ($OutMoved) { [void]$SumNotes.Add($OutMoved) }
if (-not $OutAclOk) { [void]$SumNotes.Add('결과 폴더 권한을 제한하지 못함(권한을 지원하지 않는 드라이브)') }

# report.txt
$tx = New-Object System.Text.StringBuilder
[void]$tx.AppendLine($Product + ' (윈도우) 판 ' + $Version)
[void]$tx.AppendLine('컴퓨터: ' + $HostName + ' · ' + $OsName)
[void]$tx.AppendLine('점검 시각: ' + $Now.ToString('yyyy-MM-dd HH:mm:ss') + ' · 기간: 최근 ' + $DaysN + '일 · 관리자 권한: ' + $AdminText)
[void]$tx.AppendLine('')
[void]$tx.AppendLine(('종합: 위험 {0} · 주의 {1} · 참고 {2}' -f $nR, $nW, $nI))
[void]$tx.AppendLine('결론: ' + $Conclusion)
foreach ($n in $SumNotes) { [void]$tx.AppendLine('  · ' + $n) }
[void]$tx.AppendLine($Limit)
[void]$tx.AppendLine('')
[void]$tx.AppendLine('── 점검별 ──')
foreach ($c in $Checks) {
    $st = ('위험 {0} · 주의 {1} · 참고 {2}' -f $c.Risk, $c.Warn, $c.Info)
    if ($c.State -and ($c.Risk + $c.Warn + $c.Info) -eq 0) { $st = $c.State }
    if ($c.Failed) { if ($c.Risk + $c.Warn -eq 0) { $st = '점검 실패(오류: ' + $c.Failed + ')' } else { $st += ' · 일부 점검 실패' } }
    [void]$tx.AppendLine(('{0,2}. {1} — {2}' -f $c.No, $c.Name, $st))
    foreach ($n in $c.Notes) { [void]$tx.AppendLine('      · ' + $n) }
}
foreach ($fd in $Sorted) {
    [void]$tx.AppendLine('')
    [void]$tx.AppendLine(('[{0}] {1}. {2} — {3}' -f $fd.Level, $fd.No, $fd.Check, $fd.Title))
    if ($fd.Seen) { [void]$tx.AppendLine('  본 것: ' + ($fd.Seen -replace "`n", "`r`n         ")) }
    [void]$tx.AppendLine('  왜 중요한가: ' + $fd.Why)
    [void]$tx.AppendLine('  어떻게 확인하나: ' + $fd.How)
}
[void]$tx.AppendLine('')
[void]$tx.AppendLine('──')
[void]$tx.AppendLine($Closing)
[void]$tx.AppendLine('문의: ' + $Inquiry)
[void]$tx.AppendLine($Update)
[void]$tx.AppendLine($NotSent)
Save-Text 'report.txt' ($tx.ToString() -replace "(?<!`r)`n", "`r`n")

# report.html — 한 파일, 바깥 자원(글꼴·스크립트·이미지) 없음
$Css = @'
:root{--bg:#1b1e22;--panel:#23272d;--line:#353b43;--text:#d9dee4;--muted:#9aa4ae;--accent:#9ebfe6;--risk:#e5534b;--warn:#d4a72c;--info:#8b949e;--ok:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 "Malgun Gothic","Apple SD Gothic Neo","Noto Sans KR",system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}
header{border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:20px}
.brand{color:var(--accent);font-weight:700;letter-spacing:.08em;font-size:13px}
h1{margin:4px 0 6px;font-size:24px}
h2{font-size:18px;margin:28px 0 10px;color:var(--accent)}
h3{font-size:16px;margin:6px 0 8px}
.meta{color:var(--muted);font-size:13px;margin:0}
.verdict{border:1px solid var(--line);border-left:6px solid var(--ok);background:var(--panel);border-radius:8px;padding:14px 16px}
.verdict.risk{border-left-color:var(--risk)}.verdict.warn{border-left-color:var(--warn)}
.verdict p{margin:8px 0 0;font-size:16px}
.chip{display:inline-block;border-radius:999px;padding:1px 10px;font-size:13px;font-weight:700;margin-right:6px;color:#111}
.c-risk{background:var(--risk)}.c-warn{background:var(--warn)}.c-info{background:var(--info)}.c-ok{background:var(--ok)}.c-skip{background:#5b636c;color:#e6e6e6}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600}
td.note{color:var(--muted);font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--info);border-radius:8px;padding:12px 14px;margin:10px 0;break-inside:avoid}
.card.lv-위험{border-left-color:var(--risk)}.card.lv-주의{border-left-color:var(--warn)}
.card .chk{color:var(--muted);font-size:13px}
dl{margin:0}dt{color:var(--accent);font-size:13px;margin-top:6px}dd{margin:2px 0 0}
pre{white-space:pre-wrap;word-break:break-all;margin:0;font:13px/1.5 Consolas,"D2Coding",monospace;color:var(--text)}
.closing{margin-top:32px;border:1px solid var(--line);border-radius:8px;padding:14px 16px;background:var(--panel)}
a{color:var(--accent)}
.small{color:var(--muted);font-size:13px}
.limit{margin:10px 0 0;padding:8px 12px;border:1px solid var(--line);border-radius:6px;color:var(--accent);font-size:14px}
@media print{body{background:#fff;color:#000}.card,.verdict,.closing{background:#fff;border-color:#999}h2,.brand,dt,a{color:#1f4e79}.chip{border:1px solid #333}th,.meta,.small,.card .chk,td.note{color:#333}pre{color:#000}}
'@
function Enc([string]$s) { return [System.Net.WebUtility]::HtmlEncode([string]$s) }
function Chips([int]$r, [int]$w, [int]$i) {
    $h = ''
    if ($r -gt 0) { $h += '<span class="chip c-risk">위험 ' + $r + '</span>' }
    if ($w -gt 0) { $h += '<span class="chip c-warn">주의 ' + $w + '</span>' }
    if ($r -eq 0 -and $w -eq 0) { $h += '<span class="chip c-ok">이상 없음</span>' }
    if ($i -gt 0) { $h += '<span class="chip c-info">참고 ' + $i + '</span>' }
    return $h
}
$hb = New-Object System.Text.StringBuilder
[void]$hb.Append('<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SELQ 침해 흔적 자가 점검 - ' + (Enc $HostName) + '</title><style>' + $Css + '</style></head><body><main>')
[void]$hb.Append('<header><div class="brand">SELQ · SELap</div><h1>침해 흔적 자가 점검</h1><p class="meta">컴퓨터 ' + (Enc $HostName) + ' · ' + (Enc $OsName) + ' · 점검 ' + $Now.ToString('yyyy-MM-dd HH:mm') + ' · 최근 ' + $DaysN + '일 · 관리자 권한 ' + (Enc $AdminText) + ' · 판 ' + (Enc $Version) + '</p></header>')
[void]$hb.Append('<section class="verdict ' + $VerdictClass + '"><div><span class="chip c-risk">위험 ' + $nR + '</span><span class="chip c-warn">주의 ' + $nW + '</span><span class="chip c-info">참고 ' + $nI + '</span></div><p>' + (Enc $Conclusion) + '</p>' + $(if ($SumNotes.Count -gt 0) { '<p class="small">' + ((@($SumNotes | ForEach-Object { Enc $_ })) -join '<br>') + '</p>' } else { '' }) + '</section>')
[void]$hb.Append('<p class="limit">' + (Enc $Limit) + '</p>')
[void]$hb.Append('<h2>점검별 결과</h2><table><thead><tr><th>#</th><th>점검</th><th>결과</th><th>메모</th></tr></thead><tbody>')
foreach ($c in $Checks) {
    $res = Chips $c.Risk $c.Warn $c.Info
    if ($c.State -and ($c.Risk + $c.Warn + $c.Info) -eq 0) { $res = '<span class="chip c-skip">' + (Enc $c.State) + '</span>' }
    if ($c.Failed) {
        $fc = '<span class="chip c-warn">점검 실패</span>'
        if ($c.Risk + $c.Warn -eq 0) { $res = $fc } else { $res += $fc }
    }
    $notes = (@($c.Notes | ForEach-Object { Enc $_ })) -join '<br>'
    [void]$hb.Append('<tr><td>' + $c.No + '</td><td>' + (Enc $c.Name) + '</td><td>' + $res + '</td><td class="note">' + $notes + '</td></tr>')
}
[void]$hb.Append('</tbody></table>')
foreach ($lv in @('위험', '주의', '참고')) {
    $fs2 = @($Sorted | Where-Object { $_.Level -eq $lv })
    if ($fs2.Count -eq 0) { continue }
    [void]$hb.Append('<h2>' + $lv + ' (' + $fs2.Count + ')</h2>')
    foreach ($fd in $fs2) {
        $cc = 'c-info'
        if ($lv -eq '위험') { $cc = 'c-risk' } elseif ($lv -eq '주의') { $cc = 'c-warn' }
        [void]$hb.Append('<article class="card lv-' + $lv + '"><div><span class="chip ' + $cc + '">' + $lv + '</span><span class="chk">' + $fd.No + '. ' + (Enc $fd.Check) + '</span></div><h3>' + (Enc $fd.Title) + '</h3><dl>')
        if ($fd.Seen) { [void]$hb.Append('<dt>본 것</dt><dd><pre>' + (Enc $fd.Seen) + '</pre></dd>') }
        [void]$hb.Append('<dt>왜 중요한가</dt><dd>' + (Enc $fd.Why) + '</dd><dt>어떻게 확인하나</dt><dd>' + (Enc $fd.How) + '</dd></dl></article>')
    }
}
[void]$hb.Append('<section class="closing"><h2>SELQ 침해사고 원인분석</h2><p>' + (Enc $Closing) + '</p><p>문의: <a href="' + $Inquiry + '">' + $Inquiry + '</a></p><p>' + (Enc $Update) + '</p><p class="small">' + (Enc $NotSent) + '</p></section>')
[void]$hb.Append('<p class="small">원 표: 결과 폴더의 details\*.tsv (엑셀로 열 수 있음). 이 점검은 읽기만 했고 아무것도 바꾸지 않았습니다.</p></main></body></html>')
Save-Text 'report.html' $hb.ToString()

# 화면 종합
Write-Out ''
Write-Out ('  종합: 위험 {0} · 주의 {1} · 참고 {2}' -f $nR, $nW, $nI) $VerdictColor
Write-Out ('  ' + $Conclusion) $VerdictColor
foreach ($n in $SumNotes) { Write-Out ('  · ' + $n) 'DarkGray' }
foreach ($fd in @($Sorted | Where-Object { $_.Level -ne '참고' } | Select-Object -First 12)) {
    $col = 'Yellow'
    if ($fd.Level -eq '위험') { $col = 'Red' }
    Write-Out ('   [{0}] {1}. {2}' -f $fd.Level, $fd.No, $fd.Title) $col
}
Write-Out ''
Write-Out ('  ' + $Limit) 'Cyan'
Write-Out ('  ' + $Closing)
Write-Out ('  문의: ' + $Inquiry) 'Cyan'
Write-Out ('  ' + $Update)
Write-Out ('  ' + $NotSent)
Write-Out ''
Write-Out ('  결과 폴더: ' + $OutDir)
Write-Out '    report.html (보고서) · report.txt · details\*.tsv (원 표)'
exit 0
