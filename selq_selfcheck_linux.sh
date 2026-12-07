#!/bin/sh
# =====================================================================
#  SELQ 침해 흔적 자가 점검 (리눅스)                 판 1.0 (2026-12) · SELap
# =====================================================================
#  이 스크립트가 하는 일
#    - 이 서버에서 흔히 보이는 침해 흔적 10가지를 읽어서 확인하고
#      '위험 / 주의 / 참고' 로 나눠 화면과 결과 폴더에 남깁니다.
#      (계정, SSH 키, 로그인 기록, 자동 실행, 프로세스, 네트워크, 웹셸,
#       흔적 지우기, 시스템 실행 파일, 웹 접근 로그)
#  한계: 흔히 보이는 침해 흔적을 빠르게 찾는 무료 1차 자가 점검이며 완전한 침해사고 진단이 아닙니다.
#        결과와 관계없이 침해가 의심되면 SELap 에 문의하세요(https://selap.co.kr/support/inquiry/).
#  하지 않는 일
#    - 설치, 설정 변경, 서비스 재시작, 프로세스 종료, 파일 삭제를 하지 않습니다. 읽기만 합니다.
#    - 인터넷에 접속하지 않고 아무것도 보내지 않습니다(업데이트 확인, 전송 없음).
#      결과는 이 서버의 결과 폴더에만 남고 SELap 으로 전송되지 않습니다.
#      다만 계정 이름 표시는 시스템 설정(LDAP, SSSD 등)에 따라 사내 디렉터리 서버에 물을 수 있고,
#      홈 폴더가 NFS 에 있으면 그 파일을 읽습니다.
#    - /etc/shadow(비밀번호 해시)는 읽지 않습니다. 명령줄과 설정 줄의 비밀번호, 토큰
#      모양은 *** 로 가려서 남깁니다.
#    - 디스크 전체를 훑지 않습니다(정해진 폴더만, 깊이와 개수 제한, 다른 파일 시스템으로 넘어가지 않음).
#  쓰는 곳: 새로 만드는 결과 폴더 하나(이미 있는 이름은 쓰지 않음, 나만 읽고 쓰게 만듦)와
#           작업 중 임시 폴더(mktemp, 끝나거나 중단되면 지움).
#  쓰는 도구: sh awk sed grep find ls ps stat date head tail sort cut tr wc mktemp readlink id uname
#            (있으면 ss/netstat, rpm/dpkg, journalctl, last, gzip/bzip2/xz)
#  권장: root 로 실행하세요(sudo sh selq_selfcheck_linux.sh). 일반 계정이면 읽을 수 없는
#        곳은 '권한 부족' 으로 적고 계속합니다.
#
#  사용: sh selq_selfcheck_linux.sh [옵션]
#    --days N          최근 며칠 안의 변경과 기록을 볼지 (기본 30)
#    --out 폴더        새로 만들 결과 폴더 (기본: 현재 폴더 아래 selq_selfcheck_<호스트>_<시각>,
#                      현재 폴더를 다른 계정도 쓸 수 있으면 홈 폴더 아래)
#    --no-color        색 없이 출력
#    --root 폴더       떼어 낸 디스크를 마운트한 폴더를 점검 (실행 중 프로세스와 연결은 건너뜀)
#                      디스크는 읽기 전용으로 마운트하세요: mount -o ro,noexec,nodev 장치 폴더
#                      (rpm DB 는 열지 않아 패키지 비교는 건너뜀, dpkg 는 목록 파일만 읽음)
#    --web-log 파일 …  웹 접근 로그(combined/common 형식, .gz 가능)에서 대량 조회 흔적 분석 (선택)
#    -h, --help        이 도움말
#  결과: report.html (한 파일, 외부 자원 없음), report.txt, details/*.tsv
#  종료 코드: 0 점검 완료, 2 인자 오류, 3 결과 폴더를 만들 수 없음
# =====================================================================

set -u
LC_ALL=C; export LC_ALL
umask 077
VER='1.0 (2026-12)'
LIMIT="이 점검은 흔히 보이는 침해 흔적을 빠르게 찾는 무료 1차 자가 점검으로, 완전한 침해사고 진단이 아닙니다. 결과와 관계없이 침해가 의심되면 SELap 에 문의해 주세요: https://selap.co.kr/support/inquiry/"
TAB=$(printf '\t')
NL='
'
# 확인과 읽기 사이에 파일이 FIFO 로 바뀌어도 멈추지 않게 timeout 이 있으면 읽기마다 건다
TMO=""; TMOW=""; command -v timeout >/dev/null 2>&1 && { TMO="timeout 5"; TMOW="timeout 120"; }

bad() { printf 'selq_selfcheck: %s\n도움말: sh %s -h\n' "$1" "$0" >&2; exit 2; }
outfail() { printf 'selq_selfcheck: %s\n' "$1" >&2; exit 3; }          # 결과 폴더를 만들 수 없음
usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }

# ── 인자 ─────────────────────────────────────────────────────────────
DAYS=30; OUT=""; COLOR=1; R=""; WEBLOGS=""; NWEB=0
while [ $# -gt 0 ]; do
    case "$1" in
        --days) [ $# -ge 2 ] || bad "--days 뒤에 숫자를 주세요"; DAYS=$2; shift 2 ;;
        --out) { [ $# -ge 2 ] && [ -n "$2" ]; } || bad "--out 뒤에 폴더를 주세요"; OUT=$2; shift 2 ;;
        --no-color) COLOR=0; shift ;;
        --root) { [ $# -ge 2 ] && [ -n "$2" ]; } || bad "--root 뒤에 폴더를 주세요"; R=$2; shift 2 ;;
        --web-log) shift
            while [ $# -gt 0 ]; do
                case "$1" in -*) break ;; esac
                WEBLOGS="${WEBLOGS}${1}
"; NWEB=$((NWEB + 1)); shift
            done
            [ "$NWEB" -gt 0 ] || bad "--web-log 뒤에 접근 로그 파일을 주세요" ;;
        -h|--help) usage; exit 0 ;;
        *) bad "모르는 인자: $1" ;;
    esac
done
case "$DAYS" in ''|*[!0-9]*) bad "--days 는 1~3650 사이 숫자입니다" ;; esac
{ [ "$DAYS" -ge 1 ] && [ "$DAYS" -le 3650 ]; } || bad "--days 는 1~3650 사이 숫자입니다"
if [ -n "$R" ]; then
    [ -d "$R" ] || bad "--root 폴더가 없습니다: $R"
    R=$(cd "$R" 2>/dev/null && pwd -P) || bad "--root 폴더에 들어갈 수 없습니다"
    [ "$R" = / ] && R=""
fi

# ── 결과 폴더: 새로 만들고, 나만 쓸 수 있는지 확인한다 ────────────────
# 다른 계정이 쓸 수 있는 폴더(/tmp 등)에 미리 만들어 둔 같은 이름 폴더를 쓰지 않으려고
# 이미 있는 이름은 거절하고, 만든 뒤 소유자와 권한을 다시 확인한다.
ME_UID=$(id -u 2>/dev/null); ME_GID=$(id -g 2>/dev/null)
lsd() { ls -ldn "$1" 2>/dev/null; }
dir_problem() {   # 다른 계정이 바꿀 수 있는 폴더면 그 이유를 적는다(안전하면 빈 값)
    l=$(lsd "$1"); [ -n "$l" ] || { echo "폴더를 확인할 수 없음"; return 0; }
    pm=$(printf '%s' "$l" | awk '{ print $1 }'); ow=$(printf '%s' "$l" | awk '{ print $3 }'); gr=$(printf '%s' "$l" | awk '{ print $4 }')
    if [ "$(printf '%s' "$pm" | cut -c9)" = w ]; then echo "다른 계정도 쓸 수 있는 폴더"
    elif [ "$(printf '%s' "$pm" | cut -c6)" = w ] && [ "$gr" != "$ME_GID" ]; then echo "다른 그룹도 쓸 수 있는 폴더"
    elif [ "$ow" != "$ME_UID" ] && [ "$ow" != 0 ]; then echo "폴더 주인이 다른 계정"; fi
}
unsafe_dir() { [ -n "$(dir_problem "$1")" ]; }
sticky_dir() { case "$(lsd "$1" | awk '{ print $1 }' | cut -c10)" in t|T) return 0 ;; esac; return 1; }
# 남도 쓰지만 sticky 이고 주인이 나·root 인 폴더(/tmp 같은 곳): 새로 만든 내 폴더는 남이 못 바꾼다
sticky_ok() { sticky_dir "$1" && { o=$(lsd "$1" | awk '{ print $3 }'); [ "$o" = 0 ] || [ "$o" = "$ME_UID" ]; }; }
okf() { [ -f "$1" ] && { [ -z "$R" ] || [ ! -L "$1" ]; }; }   # 일반 파일(FIFO 아님), --root 에서는 링크 아님

# 임시 폴더 자리: TMPDIR 이 남이 바꿀 수 있는 곳이면 쓰지 않는다
TBASE=""
for c in "${TMPDIR:-}" /tmp /var/tmp; do
    [ -n "$c" ] && [ -d "$c" ] && [ -w "$c" ] || continue
    case "$c" in /*) ;; *) c="$(pwd -P)/$c" ;; esac                # 뒤에 결과 폴더로 cd 하므로 절대 경로로
    if ! unsafe_dir "$c" || sticky_ok "$c"; then TBASE=$c; break; fi
done

if [ -n "$R" ]; then HOST=""; okf "$R/etc/hostname" && HOST=$($TMO head -c 256 "$R/etc/hostname" 2>/dev/null | head -n 1); else HOST=$(uname -n 2>/dev/null); fi
HOST=$(printf '%s' "${HOST:-}" | tr -cd 'A-Za-z0-9._-' | cut -c1-40); [ -n "$HOST" ] || HOST=unknown
STAMP=$(date '+%Y%m%d_%H%M%S')
OUTNOTE=""
pick_base() {   # 현재 폴더를 못 쓸 때: HOME → passwd 의 내 홈 → (root 면) /root → 임시 자리에 새로 만든 폴더
    for c in "${HOME:-}" "$(awk -F: -v u="$ME_UID" '$3 == u { print $6; exit }' /etc/passwd 2>/dev/null)"; do
        [ -n "$c" ] && [ -d "$c" ] && [ -w "$c" ] && ! unsafe_dir "$c" && { printf '%s\n' "$c"; return 0; }
    done
    [ "$ME_UID" = 0 ] && [ -d /root ] && [ -w /root ] && ! unsafe_dir /root && { echo /root; return 0; }
    [ -n "$TBASE" ] && c=$(mktemp -d "$TBASE/selq_selfcheck_result.XXXXXXXX" 2>/dev/null) && [ -d "$c" ] && ! unsafe_dir "$c" && { printf '%s\n' "$c"; return 0; }
    return 1
}
if [ -z "$OUT" ]; then
    why=$(dir_problem .)
    if [ -z "$why" ]; then BASE=.
    else
        BASE=$(pick_base) || outfail "현재 폴더($why)에 결과를 만들 수 없고 홈 폴더도 쓸 수 없습니다. --out 으로 나만 쓰는 곳의 새 폴더 이름을 주세요"
        OUTNOTE="현재 폴더는 $why 라서 결과를 $BASE 아래에 만듭니다"
    fi
    OUT="$BASE/selq_selfcheck_${HOST}_${STAMP}"
fi
while :; do case "$OUT" in ?*/) OUT=${OUT%/} ;; *) break ;; esac; done
# 결과 폴더로 cd 하기 전에 웹 로그 경로를 절대 경로로
if [ "$NWEB" -gt 0 ]; then
    CWD0=$(pwd -P)
    WEBLOGS=$(printf '%s' "$WEBLOGS" | while IFS= read -r lg; do case "$lg" in /*) printf '%s\n' "$lg" ;; ?*) printf '%s/%s\n' "$CWD0" "$lg" ;; esac; done)
    WEBLOGS="$WEBLOGS
"
fi
{ [ -e "$OUT" ] || [ -L "$OUT" ]; } && outfail "이미 있는 이름은 쓰지 않습니다(새 폴더 이름을 주세요): $OUT"
PARENT=$(dirname "$OUT")
[ -d "$PARENT" ] || outfail "결과 폴더를 만들 상위 폴더가 없습니다: $PARENT"
pw=$(dir_problem "$PARENT")
if [ -n "$pw" ] && ! sticky_ok "$PARENT"; then outfail "결과 폴더를 만들 상위 폴더가 안전하지 않습니다($pw): $PARENT"; fi
mkdir -- "$OUT" 2>/dev/null || outfail "결과 폴더를 만들 수 없습니다: $OUT"
{ [ ! -L "$OUT" ] && [ "$(lsd "$OUT" | awk '{ print $3 }')" = "$ME_UID" ] && ! unsafe_dir "$OUT"; } || outfail "결과 폴더의 소유자나 권한이 이상합니다: $OUT"
# 만든 뒤 확인한 결과 폴더로 들어가 이후 쓰기는 모두 상대 경로로(상위 폴더가 바뀌어도 이 폴더에만 쓰게)
cd -- "$OUT" 2>/dev/null || outfail "결과 폴더에 들어갈 수 없습니다: $OUT"
{ [ "$(lsd . | awk '{ print $3 }')" = "$ME_UID" ] && ! unsafe_dir .; } || outfail "결과 폴더의 소유자나 권한이 이상합니다: $OUT"
SHOWOUT=$OUT; OUT=.
mkdir details 2>/dev/null || outfail "결과 폴더에 쓸 수 없습니다: $SHOWOUT"

# 작업 폴더(가리기 전 원문이 잠시 머무는 곳): 안전한 임시 자리에 mktemp -d, 없으면 결과 폴더 안. 끝나거나 중단되면 지운다.
W=""; [ -n "$TBASE" ] && W=$(mktemp -d "$TBASE/selq_sc.XXXXXXXX" 2>/dev/null)
if [ -z "$W" ] || [ ! -d "$W" ] || [ -L "$W" ]; then W="./.work"; mkdir "$W" 2>/dev/null || outfail "결과 폴더에 쓸 수 없습니다: $SHOWOUT"; fi
cleanup() { [ -n "${W:-}" ] && [ -d "$W" ] && rm -rf "$W"; }
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 130' INT TERM HUP
TMPDIR=$W; export TMPDIR                                   # sort·here-doc 의 임시 파일도 작업 폴더에
FND="$W/findings.tsv"; : > "$FND"; : > "$W/status.tsv"
T0=$(date +%s)

ISROOT=0; [ "$ME_UID" = 0 ] && ISROOT=1
if [ "$COLOR" = 1 ] && [ -t 1 ]; then
    E=$(printf '\033'); CR="$E[1;31m"; CY="$E[1;33m"; CG="$E[90m"; CK="$E[32m"; CB="$E[38;5;110m"; CN="$E[0m"
else CR=""; CY=""; CG=""; CK=""; CB=""; CN=""; fi
NOWP=$(date '+%Y %m %d %H %M %S')
TZS=$(date +%z 2>/dev/null | awk '{ s = substr($0, 1, 1); v = substr($0, 2, 2) * 3600 + substr($0, 4, 2) * 60; print (s == "-") ? -v : v }')
case "$TZS" in ''|*[!0-9-]*) TZS=0 ;; esac

# ── 비밀값 가리기(sed -E 규칙을 파일 없이 인자로) ──────────────────────
# 비밀번호·토큰·키 모양(KEY=값, --password 값, -p값, sshpass/docker login -p 값, redis-cli -a 값,
# openssl -k 값, curl -u 사용자:암호, Authorization·Cookie 머리글, 주소 안의 사용자:암호@·토큰@,
# GitHub·GitLab·Slack 토큰, AWS 키). sudoers 의 NOPASSWD: 는 비밀값이 아니라 잠시 바꿨다 되돌린다.
Q="'"
M01='s/NOPASSWD([[:space:]]*):/@@NOPW@@\1:/g'
M02='s/((sshpass|docker[[:space:]]+login|podman[[:space:]]+login)[^|;&]*[[:space:]]-p)[[:space:]]+[^[:space:]]+/\1 ***/g'
M03='s/(redis-cli[^|;&]*[[:space:]]-a)[[:space:]]+[^[:space:]]+/\1 ***/g'
M04='s/(openssl[^|;&]*[[:space:]]-k)[[:space:]]+[^[:space:]]+/\1 ***/g'
M05='s/(--([A-Za-z0-9_.-]*([Pp]ass(word|wd|phrase)?|[Ss]ecret|[Tt]oken|[Kk]ey)|[Rr]equirepass|[Mm]asterauth|[Aa]uth))([[:space:]]+|=)[^[:space:]-][^[:space:]]*/\1\5***/g'
M05b='s#((sqlplus|sqlldr|expdp|impdp|exp|imp|rman|dgmgrl)(64)?[[:space:]]+(-[A-Za-z]+[[:space:]]+)*[^[:space:]/@-][^[:space:]/@]*/)[^[:space:]@]+#\1***#g'
M05c='s/((ldap[a-z]*|ldappasswd)[^|;&]*[[:space:]]-[wy])[[:space:]]+[^[:space:]]+/\1 ***/g;s/(-U[[:space:]]*[^[:space:]%]+%)[^[:space:]]+/\1***/g'
M05d='s/(htpasswd([[:space:]]+-[A-Za-z]+)*[[:space:]]+-[A-Za-z]*b[A-Za-z]*([[:space:]]+-[A-Za-z]+)*[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+)[^[:space:]]+/\1***/g'
M06='s/(^|[[:space:]])(-u|--user)([[:space:]]+|=)?([^[:space:]:]+):[^[:space:]]+/\1\2\3\4:***/g'
M07="s/([Pp][Aa][Ss][Ss]([Ww][Oo]?[Rr]?[Dd]|[Pp][Hh][Rr][Aa][Ss][Ee])?|[Pp][Ww][Dd]|[Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss][_-]?[Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]?)([A-Za-z_]*)([[:space:]]*[=:][[:space:]]*)(\"[^\"]*\"|$Q[^$Q]*$Q|[^[:space:]&;,$Q\"]+)/\1\3\4***/g"
M08="s/(^|[[:space:]])-p(\"[^\"]*\"|$Q[^$Q]*$Q|[^[:space:]*][^[:space:]]*)/\\1-p***/g"
M09="s/([Aa]uthorization|[Cc]ookie|[Xx]-[A-Za-z-]*[Tt]oken)([[:space:]]*:[[:space:]]*)[^\"$Q\\\\]+/\1\2***/g"
M10='s/[Bb]earer[[:space:]]+[A-Za-z0-9._~+\/=-]+/Bearer ***/g'
M11='s#(://)[^/@[:space:]]+@#\1***@#g'
M12='s/AKIA[0-9A-Z]{16}/AKIA***/g;s/(gh[pousr]_)[A-Za-z0-9]{16,}/\1***/g;s/github_pat_[A-Za-z0-9_]{16,}/github_pat_***/g;s/glpat-[A-Za-z0-9_-]{16,}/glpat-***/g;s/xox[abprs]-[A-Za-z0-9-]{10,}/xox-***/g'
M13='s/@@NOPW@@/NOPASSWD/g'
mask() { sed -E -e "$M01" -e "$M02" -e "$M03" -e "$M04" -e "$M05" -e "$M05b" -e "$M05c" -e "$M05d" -e "$M06" -e "$M07" -e "$M08" -e "$M09" -e "$M10" -e "$M11" -e "$M12" -e "$M13"; }
ucut() { awk -v N="$1" "$AWKLIB"'{ print u8cut(sane($0), N) }'; }        # 한글이 잘리지 않게 자르기
clean() { tr '\t\r\n' '   ' | tr -d '\000-\010\013-\037\177' | mask | ucut 700; }
# details/*.tsv 는 쓸 때 바로 가린다(중단돼도 원문이 남지 않게). 칸은 200자, = + - @ 로 시작하면 앞에 작은따옴표(엑셀 수식 방지)
det() {
    printf '\357\273\277' > "$OUT/details/$1"                       # UTF-8 BOM(엑셀에서 한글이 바로 보이게)
    tr -d '\000-\010\013-\037\177' | mask | awk -F'\t' "$AWKLIB"'BEGIN { OFS = "\t" }
        { for (i = 1; i <= NF; i++) { v = u8cut(sane($i), 200); if (v ~ /^[=+@]/ || v ~ /^-./) v = "\047" v; $i = v }; print }' >> "$OUT/details/$1"
}

disp() { printf '%s' "${1#"$R"}"; }                       # --root 일 때 앞의 마운트 경로를 뺀 경로
recent() { [ -n "$(find "$1" -prune -mtime -"${2:-$DAYS}" 2>/dev/null)" ]; }
mtime_of() { date -r "$1" '+%Y-%m-%d %H:%M' 2>/dev/null || echo '-'; }
catlog() { case "$1" in *.gz) gzip -dc "$1" ;; *.bz2) bzip2 -dc "$1" ;; *.xz) xz -dc "$1" ;; *) cat "$1" ;; esac 2>/dev/null; }
npdir() { [ -d "$1" ] && { [ ! -r "$1" ] || [ ! -x "$1" ]; }; }
# 점검 대상 파일은 상한(1MB)까지만 읽는다. 넘으면 '너무 커서 앞부분만 봄' 으로 적는다.
# (계정 사용자가 ~/.profile 을 1TB 희소 파일로 만들거나 /proc/kcore 로 링크해도 멈추거나 메모리를 다 쓰지 않게)
CAP=1048576; : > "$W/big"
GREPD=""; grep -D skip -q x /dev/null 2>/dev/null; [ $? -eq 1 ] && GREPD="-D skip"   # GNU grep: 장치 파일 건너뜀
rdc() {
    c=${2:-$CAP}
    if [ -e "$1" ] && [ -z "$(find "$1" -maxdepth 0 -size -"$((c / 1024))"k 2>/dev/null)" ]; then printf '%s\n' "$(disp "$1")" >> "$W/big"; fi
    $TMO head -c "$c" -- "$1" 2>/dev/null
}
# --root 에서 링크를 마운트 안쪽 기준으로 풀기(분석자 PC 의 파일을 읽지 않게). 실행 중 점검에서는 그대로.
inroot() {
    p=$1; n=0
    while [ -n "$R" ] && [ -L "$p" ] && [ "$n" -lt 8 ]; do
        t=$(readlink "$p" 2>/dev/null) || break
        case "$t" in /*) p="$R$t" ;; *) p="$(dirname "$p")/$t" ;; esac; n=$((n + 1))
    done
    printf '%s\n' "$p"
}

# 공용 awk 함수: 공인 IP 여부, 날짜 계산(초), 날짜 표시, 자르기
AWKLIB='
function pub(ip) {
    sub(/^\[/, "", ip); sub(/\]$/, "", ip); sub(/^::[fF][fF][fF][fF]:/, "", ip); sub(/%.*/, "", ip)
    if (ip !~ /^[0-9A-Fa-f:.]+$/ || ip !~ /[.:]/) return 0
    if (ip ~ /^(10|127|0)\./ || ip ~ /^169\.254\./ || ip ~ /^192\.168\./) return 0
    if (ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 0
    if (ip ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) return 0
    if (ip ~ /^2(2[4-9]|[3-5][0-9])\./) return 0
    if (ip ~ /:/ && (ip ~ /^::1?$/ || ip ~ /^[fF][cCdD]/ || ip ~ /^[fF][eE][89aAbB]/)) return 0
    return 1
}
function dciv(y, m, d) { y += 0; m += 0; d += 0; if (m <= 2) { y--; m += 12 }
    return 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + d - 719469 }
function ep(y, m, d, H, M, S) { return dciv(y, m, d) * 86400 + H * 3600 + M * 60 + S }
function fmt(t,   z, era, doe, yoe, y, doy, mp, d, m, s) {
    z = int(t / 86400) + 719468; era = int(z / 146097); doe = z - era * 146097
    yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
    y = yoe + era * 400; doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
    mp = int((5 * doy + 2) / 153); d = doy - int((153 * mp + 2) / 5) + 1; m = (mp < 10) ? mp + 3 : mp - 9
    if (m <= 2) y++
    s = t - int(t / 86400) * 86400
    return sprintf("%04d-%02d-%02d %02d:%02d", y, m, d, int(s / 3600), int((s % 3600) / 60))
}
function u8cut(s, n) {   # LC_ALL=C 에서 바이트로 자르되 UTF-8 글자 중간에서 끊지 않는다
    if (length(s) <= n) return s
    s = substr(s, 1, n); sub(/[\300-\367]$/, "", s); sub(/[\340-\367][\200-\277]$/, "", s); sub(/[\360-\367][\200-\277][\200-\277]$/, "", s)
    return s "..."
}
function sane(s) {   # UTF-8 C1 제어(U+0080~009F)와 글자 방향 바꿈(U+202A~202E, U+2066~2069) 지우기
    gsub(/\302[\200-\237]/, "", s); gsub(/\342\200[\252-\256]/, "", s); gsub(/\342\201[\246-\251]/, "", s); return s
}
function clip(s, n) { gsub(/[\t\r\n]/, " ", s); return u8cut(s, n) }
'
# 널리 알려진 채굴·봇 프로그램 이름
MINER_RE='[^a-z0-9](xmrig|xmr-stak|kinsing|kdevtmpfsi|kthreaddi|minerd|cpuminer|nbminer|lolminer|ethminer|phoenixminer|srbminer|teamredminer|nanominer|watchbog|kerberods|dbused)[^a-z0-9]'
# (awk 정규식은 mawk 1.3.3 에서도 같게 읽히도록 그룹 안 ^·$, {n}, [:class:] 를 쓰지 않는다.
#  줄 앞뒤 경계는 앞뒤에 빈칸을 붙여 '[^a-z]' 로 잡는다.)

# 자동 실행 줄 판정: 입력 '종류<TAB>파일<TAB>줄', 출력 '등급<TAB>이유<TAB>파일<TAB>줄'
#   종류 cs=시스템 crontab(사용자 칸 있음) cu=사용자 crontab ca=anacrontab un=systemd 단위 sh=셸 스크립트 cmd=명령 하나
# 숨은 경로라도 흔한 개발·실행 도구 자리(가상 환경, 사용자 bin 등)는 빼 둔다
HIDOK_RE='/[.](venv|virtualenvs|conda|pyenv|local/bin|local/share/virtualenvs|cargo/bin|rustup|nvm|rbenv|sdkman|deno/bin|bun/bin|volta/bin|asdf|linuxbrew|npm-global/bin|dotnet|acme[.]sh|rvm|poetry|cache/pypoetry|local/pipx|nix-profile|vscode-server|cursor-server|local/share/(claude|pipx|uv|JetBrains|code-server|pnpm|fnm)|cache/(ms-playwright|puppeteer|JetBrains)|npm/_npx)/'
JUDGE='
BEGIN { FS = "\t"
    WR = "^(nohup|sudo|exec|setsid|nice|ionice|env|command|builtin|then|do|else|time|timeout|[0-9]+[smhd]?|\\.|source|eval|(/usr)?(/bin/)?(ba|da|z|k|a)?sh|(/usr)?/bin/env|-[a-z0-9-]*|[a-z_][a-z0-9_]*=.*)$" }
# 명령 자리의 첫 낱말: 1 = 임시 폴더 실행, 2 = 숨은 경로(점으로 시작하는 폴더·파일) 실행, 0 = 없음
function tmpexec(t,   n, seg, i, m, tok, j, cd, f, lf, hid) {
    gsub("[\"" Q "`]", "", t)
    n = split(t, seg, /;|&&|\|\||\||&|\(|\)|\$\(|\{|\}/)
    cd = 0; hid = 0; HIDF = ""
    for (i = 1; i <= n; i++) {
        m = split(seg[i], tok, /[ \t]+/)
        j = 1
        while (j <= m && (tok[j] == "" || tolower(tok[j]) ~ WR)) j++
        if (j > m) continue
        f = tok[j]; lf = tolower(f)
        if (f ~ /^\/(tmp|dev\/shm|var\/tmp)\/./) return 1
        if (f == "cd" && j < m && (tok[j + 1] "/") ~ /^\/(tmp|dev\/shm|var\/tmp)\//) { cd = 1; continue }
        if (cd && f ~ /^\.\/./) return 1
        if ((f ~ /\/\.[^\/.]/ || f ~ /^~\/\./) && (f ~ /^\// || f ~ /^~/ || lf ~ /^\$\{?home\}?\//) \
            && (f "/") !~ HIDOK \
            && f !~ /\/\.(profile|bashrc|bash_profile|bash_login|zshrc|zprofile|env)$/) { hid = 2; if (HIDF == "") HIDF = f }
    }
    return hid
}
# nc·ncat·netcat 의 인자 중 옵션 자리의 -e·-c(묶음 옵션 포함), --exec·--sh-exec 만 본다(호스트 이름의 하이픈은 아님)
function ncexec(s,   n, seg, i, m, tok, j, k, b) {
    n = split(s, seg, /[|;&]/)
    for (i = 1; i <= n; i++) {
        m = split(seg[i], tok, /[ \t]+/)
        for (j = 1; j <= m; j++) {
            b = tok[j]; sub(/.*\//, "", b)
            if (b !~ /^(nc|ncat|netcat|nc\.traditional|nc\.openbsd)$/) continue
            for (k = j + 1; k <= m; k++) if (tok[k] ~ /^-[A-Za-z0-9]*[ec][A-Za-z0-9]*$/ || tok[k] ~ /^--(sh-)?exec/) return 1
        }
    }
    return 0
}
function judge(s,   t, u, x) {
    t = " " tolower(s) " "; u = t; gsub("[\"" Q "]", "", u)
    if (t ~ /[^a-z](curl|wget|fetch|lwp-download)[ \t][^|;&]*\|[ \t]*(sudo[ \t]+)?(\/usr)?(\/bin\/)?((ba|da|z|k|a)?sh|python[0-9.]*|perl)[ \t;)]/) return "위험\t내려받아 바로 실행(내려받은 내용을 셸로 넘김)"
    if (u ~ /[ \t;&|(\/](sh|bash|dash|zsh|ksh|ash)[ \t]+-[a-z]*c[ \t]+\$\([ \t]*(curl|wget)[ \t]/ \
        || u ~ /[ \t;&|(\/](sh|bash|dash|zsh|ksh|ash|source|\.)[ \t]+<\([ \t]*(curl|wget)[ \t]/ \
        || u ~ /[ \t;&|(]eval[ \t]+\$\([ \t]*(curl|wget)[ \t]/) return "위험\t내려받아 바로 실행(내려받은 내용을 셸로 넘김)"
    if (t ~ /base64[ \t]+(-[a-z]*d|--decode)/) {
        if (t ~ /\|[ \t]*(sudo[ \t]+)?(\/usr)?(\/bin\/)?((ba|da|z|k|a)?sh|python[0-9.]*|perl)[ \t;)]/ || t ~ /(eval|exec)[ \t]/) return "위험\tbase64 로 숨긴 명령을 풀어서 실행"
        return "주의\tbase64 로 숨긴 내용을 풂"
    }
    if (t ~ /\/dev\/(tcp|udp)\/[^\/ \t]+\/[0-9]+/ && t !~ /\/dev\/(tcp|udp)\/(127\.[0-9.]+|localhost|::1)\//) {
        if (t ~ /(ba|z|k|da)?sh[ \t]+-i|0>&1|0<&[0-9]|>&[ \t]*\/dev\/(tcp|udp)|while[ \t]+read/) return "위험\t/dev/tcp 연결에 셸 입출력을 붙임(리버스 셸 모양)"
        return "주의\t/dev/tcp 로 바깥에 연결(포트 확인용일 수도 있음)"
    }
    if (ncexec(s)) return "위험\tnc 에 셸을 붙여 연결(리버스 셸 모양)"
    if (t ~ /socat[^|;&]*(exec|system):/) return "위험\tsocat 으로 연결에 명령 실행을 붙임"
    if (t ~ /mkfifo/ && t ~ /[^a-z](nc|ncat|telnet|openssl[ \t]+s_client)[ \t]/) return "위험\tmkfifo 와 연결 도구로 셸을 넘김"
    if ((t ~ /python[0-9.]*[ \t]+-[a-z]*c/ && t ~ /socket/ && t ~ /subprocess|pty\.spawn|dup2|os\.system|\/bin\/(ba)?sh/) \
        || (t ~ /perl[ \t]+-[a-z]*e/ && t ~ /socket/ && t ~ /exec|open\(stdin|\/bin\/(ba)?sh|system/) \
        || (t ~ /php[0-9.]*[ \t]+-r/ && t ~ /fsockopen|stream_socket_client/) \
        || (t ~ /ruby[ \t]+-rsocket/ || (t ~ /ruby[ \t]+-e/ && t ~ /tcpsocket/))) return "위험\t스크립트 언어로 연결에 셸을 붙임(리버스 셸 모양)"
    if (t ~ /stratum\+(tcp|ssl|tls):\/\// || t ~ MINER) return "위험\t알려진 채굴·봇 프로그램 이름이나 채굴 풀 주소"
    x = tmpexec(s)
    if (x == 1) return "위험\t임시 폴더(/tmp, /dev/shm, /var/tmp)의 프로그램을 실행"
    if (x == 2 && K != "sh") return "주의\t숨은 경로(점으로 시작하는 폴더·파일)의 프로그램을 실행 [실행 파일 " HIDF "]"
    return ""
}
{
    k = $1; K = k; s = $3
    if (k == "un") { if (s !~ /^[ \t]*Exec[A-Za-z]*=/) next; sub(/^[ \t]*Exec[A-Za-z]*=[-@:+!]*/, "", s) }
    else if (k == "cs" || k == "cu" || k == "ca") {
        if (s ~ /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) next
        sub(/^[ \t]+/, "", s)
        if (k == "ca") { if (!sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", s)) next }
        else if (s ~ /^@/) sub(/^@[A-Za-z]+[ \t]+/, "", s)
        else if (!sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", s)) next
        if (k == "cs") sub(/^[^ \t]+[ \t]+/, "", s)
    }
    r = judge(s)
    if (r != "") print r "\t" $2 "\t" $3          # 판정은 원문 전체로, 자르기는 표시할 때만
}'
judge() { awk -v Q="'" -v MINER="$MINER_RE" -v HIDOK="$HIDOK_RE" "$AWKLIB$JUDGE"; }
hidpath() { printf '%s\n' "$1" | grep -E '/\.[^/.]' | grep -vqE "$HIDOK_RE"; }

# ── 결과 기록 ──────────────────────────────────────────────────────────
add() {   # 등급 본것 왜 확인
    printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$CUR" "$(printf '%s' "$2" | clean)" "$3" "$4" >> "$FND"
}
# 항목별 문구(왜 중요한가 · 어떻게 확인하나)
addk() {
    k=$1; s=$2
    case "$k" in
    uid0) add 위험 "$s" "root 와 똑같은 최고 권한 계정이 하나 더 있습니다. 침입자가 숨겨 두는 흔한 뒷문입니다." "/etc/passwd 에서 세 번째 칸이 0 인 줄을 보고, 이 계정을 누가 언제 만들었는지 확인하세요." ;;
    acct_new) add 주의 "$s" "침입자는 다시 들어오려고 새 계정을 만들어 둡니다. 관리자가 만든 계정이면 문제없습니다." "누가 왜 만든 계정인지 확인하고, 모르는 계정이면 이 계정의 로그인 기록(last)과 홈 폴더를 보세요." ;;
    acct_svc) add 참고 "$s" "프로그램을 설치할 때 흔히 생기는 로그인 불가 계정입니다." "설치한 프로그램과 맞는 계정인지 확인하세요." ;;
    acct_gone) add 참고 "$s" "만들었다가 곧 지운 계정은 흔적을 줄이려는 침입자에게서도 보입니다." "로그인 기록에서 이 계정으로 들어온 적이 있는지 확인하세요." ;;
    sudo_new) add 주의 "$s" "비밀번호 없이 모든 명령을 root 로 실행할 수 있게 하는 설정이 최근에 바뀌었습니다. 권한을 쉽게 다시 얻으려는 설정일 수 있습니다." "이 줄을 누가 왜 넣었는지 확인하세요(visudo -c 로 문법 확인)." ;;
    sudo_old) add 참고 "$s" "비밀번호 없이 모든 명령을 root 로 실행할 수 있는 계정입니다. 클라우드 기본 계정에서 흔합니다." "꼭 필요한 계정인지 확인하세요." ;;
    grp_new) add 주의 "$s" "관리자 그룹에 들어가면 sudo 로 root 권한을 얻습니다." "누가 왜 추가했는지 확인하세요." ;;
    key_new) add 주의 "$s" "SSH 허용 키를 몰래 넣어 두면 비밀번호를 바꿔도 다시 들어올 수 있습니다. 관리자가 넣은 키면 문제없습니다." "파일 안의 키마다 주인(끝의 설명)을 확인하고 모르는 키가 있는지 보세요." ;;
    key2) add 주의 "$s" "authorized_keys2 는 오래된 방식이라 관리자가 잘 쓰지 않아 키를 숨겨 두는 자리로 쓰입니다." "파일 안의 키가 누구 것인지 확인하세요." ;;
    key_cmd_bad) add 위험 "$s" "SSH 로 들어올 때마다 수상한 명령이 저절로 실행되게 되어 있습니다." "해당 키 줄의 command= 부분을 확인하세요. 지우기 전에 파일을 복사해 두세요." ;;
    key_link) add 주의 "$s" "SSH 허용 키 파일이 다른 파일로 연결된 링크입니다. 흔하지 않은 설정이라 키를 바깥 파일로 바꿔치기한 것일 수 있습니다." "ls -l 로 링크가 가리키는 파일과 그 안의 키를 확인하세요." ;;
    rc_link) add 참고 "$s" "홈 폴더 설정 파일이 링크라 내용을 읽지 않았습니다(dotfiles 관리로 흔함)." "링크가 가리키는 파일이 알고 있는 것인지 확인하세요." ;;
    key_cmd_warn) add 주의 "$s" "SSH 로 들어올 때 정해진 명령이 실행되는데 그 명령이 수상한 모양입니다(숨은 경로 등). 백업 제한 스크립트일 수도 있습니다." "해당 키 줄의 command= 가 가리키는 파일을 열어 확인하세요." ;;
    key_cmd) add 참고 "$s" "키로 접속하면 정해진 명령만 실행되게 하는 설정입니다(백업·배포용으로 흔함)." "알고 있는 용도인지 확인하세요." ;;
    ssh_rootpw) add 참고 "$s" "root 로 바로 로그인할 수 있으면 비밀번호 대입 공격의 표적이 됩니다." "PermitRootLogin no(또는 prohibit-password)를 검토하세요." ;;
    ssh_pw) add 참고 "$s" "비밀번호 로그인이 열려 있으면 대입 공격을 받습니다." "키 로그인만 쓰도록(PasswordAuthentication no) 검토하세요." ;;
    brute_pub) add 위험 "$s" "같은 곳에서 비밀번호를 여러 번 틀린 뒤 로그인에 성공했습니다. 비밀번호 대입이 성공한 모양입니다." "그 계정 비밀번호를 누가 쓰는지 확인하고, 그 뒤 그 계정이 한 일(명령 기록, 새 파일, 예약 작업)을 보세요." ;;
    brute_priv) add 주의 "$s" "같은 곳에서 비밀번호를 여러 번 틀린 뒤 로그인에 성공했습니다(내부 주소이거나 키로 성공). 내부 장비가 먼저 뚫렸거나 설정 오류일 수 있습니다." "그 주소가 어떤 장비인지와 그 시각에 누가 접속했는지 확인하세요." ;;
    root_pub) add 주의 "$s" "인터넷 주소에서 root 로 바로 들어온 기록입니다. 관리자 본인이 아니면 침입입니다." "그 IP 가 관리자 접속 주소인지 확인하세요." ;;
    fail_top) add 참고 "$s" "인터넷에 열린 SSH 는 흔히 비밀번호 대입 시도를 받습니다. 시도만으로는 침해가 아닙니다." "실패 뒤 성공이 있는지(위험 항목)와 비밀번호 로그인을 막을 수 있는지 보세요." ;;
    last_pub) add 참고 "$s" "인터넷 주소에서 들어온 로그인 기록입니다." "모르는 주소가 있는지 확인하세요." ;;
    pers_recent) add 참고 "$s" "예약 작업과 서비스 파일은 침입자가 다시 실행되게 심는 자리입니다. 관리자 작업으로도 흔히 바뀝니다." "바뀐 파일 내용이 알고 있는 작업인지 확인하세요." ;;
    unit_etc) add 주의 "$s" "최근 생긴 서비스가 홈 폴더·숨은 경로나 패키지에 없는 프로그램을 실행합니다. 침입자가 재부팅 뒤에도 다시 실행되게 만드는 흔한 방법입니다." "서비스 파일과 실행 파일을 누가 언제 만들었는지 확인하세요(systemctl cat 서비스이름)." ;;
    unit_nopkg) add 주의 "$s" "시스템 서비스 폴더에 패키지가 설치하지 않은 서비스 파일이 최근 생겼습니다." "서비스 파일의 ExecStart 가 가리키는 프로그램을 확인하세요." ;;
    preload_bad) add 위험 "$s" "모든 프로그램에 강제로 끼워 넣는 라이브러리입니다. 프로세스와 파일을 숨기는 루트킷이 쓰는 방법입니다." "적힌 라이브러리 파일이 어디서 왔는지 확인하세요. 지우기 전에 복사해 두세요(지우면 증거가 사라집니다)." ;;
    preload_known) add 주의 "$s" "모든 프로그램에 끼워 넣는 라이브러리가 설정되어 있습니다. 패키지에 들었거나 흔한 설치 자리에 있어 모니터링(APM)·보안 도구일 수 있지만, 루트킷도 같은 방법을 씁니다." "어떤 제품이 넣은 설정인지 확인하세요(예: 모니터링 에이전트 설치 기록)." ;;
    p_tmp) add 위험 "$s" "임시 폴더에서 프로그램이 돌고 있습니다. 내려받은 악성 프로그램이 흔히 쓰는 자리입니다." "ls -l /proc/<PID>/exe 와 프로세스의 명령줄을 확인하세요. 프로세스를 죽이기 전에 실행 파일을 복사해 두세요." ;;
    p_tmp_ct) add 주의 "$s" "다른 마운트 공간(컨테이너) 안의 임시 폴더에서 프로그램이 돌고 있습니다. CI·빌드 컨테이너에서는 흔하지만 컨테이너 안 악성 프로그램일 수도 있습니다." "어느 컨테이너인지(docker ps, crictl ps) 확인하고 그 프로그램을 보세요." ;;
    p_hid) add 주의 "$s" "점으로 시작하는 숨은 폴더·파일에서 프로그램이 돌고 있습니다. 악성 프로그램이 숨는 흔한 방법이지만 일부 개발 도구도 이런 자리를 씁니다." "그 실행 파일이 무엇인지, 언제 생겼는지 확인하세요(ls -la, 그 프로세스의 부모)." ;;
    p_mem) add 위험 "$s" "디스크에 파일 없이 메모리에서만 도는 프로그램입니다. 흔적을 남기지 않으려는 방법입니다." "이 프로세스의 부모 프로세스와 연결을 확인하세요." ;;
    p_miner) add 위험 "$s" "널리 알려진 채굴·봇 프로그램의 이름이나 채굴 풀 주소가 보입니다." "이 프로세스의 실행 파일 위치와 시작 시각, 자동 실행 자리를 확인하세요." ;;
    p_fake) add 위험 "$s" "커널 작업처럼 이름을 꾸몄지만 실제 실행 파일이 있는 프로그램입니다. 정상 커널 작업에는 실행 파일이 없습니다." "ls -l /proc/<PID>/exe 로 실제 파일을 확인하세요." ;;
    p_rsh) add 위험 "$s" "셸의 입력과 출력이 네트워크 연결에 묶여 있습니다. 원격에서 이 서버를 조종하는 리버스 셸 모양입니다." "ss -tnp 로 이 프로세스의 상대 주소를 확인하세요." ;;
    p_del_sys) add 주의 "$s" "실행 파일이 지워진 채로 돌고 있습니다. 흔적을 지우려는 악성 프로그램일 수도, 프로그램을 바꾼 뒤 다시 시작하지 않은 경우일 수도 있습니다." "어떤 프로그램인지 확인하세요. 지워진 실행 파일은 cp /proc/<PID>/exe 로 아직 되살릴 수 있습니다(프로세스를 죽이기 전에)." ;;
    p_del_upd) add 참고 "$s" "업데이트로 실행 파일이 바뀐 뒤 아직 다시 시작하지 않은 프로그램입니다(보통 정상)." "점검 시간에 다시 시작하면 새 버전이 적용됩니다." ;;
    p_cpu) add 참고 "$s" "CPU 를 많이 쓰는 프로그램입니다. 채굴 프로그램은 CPU 를 오래 많이 씁니다." "알고 있는 프로그램인지 확인하세요." ;;
    n_listen) add 위험 "$s" "임시 폴더나 수상한 프로그램이 포트를 열고 접속을 기다립니다(백도어 모양)." "ss -ltnp 로 확인하고 방화벽 기록에서 그 포트로 들어온 접속을 보세요." ;;
    n_pool_bad) add 위험 "$s" "수상한 프로그램이 채굴 풀에 흔한 포트로 바깥과 연결되어 있습니다." "상대 IP 와 이 프로세스를 확인하세요." ;;
    n_pool) add 주의 "$s" "채굴 풀이나 원격 조종 도구가 흔히 쓰는 포트로 바깥과 연결되어 있습니다." "어떤 프로그램이 왜 그 주소로 연결했는지 확인하세요." ;;
    n_pub) add 참고 "$s" "인터넷 주소와 맺은 연결 목록입니다." "모르는 프로그램이나 주소가 있는지 보세요(전체: details/connections.tsv)." ;;
    w_hard) add 위험 "$s" "웹 요청으로 받은 값을 바로 명령이나 코드로 실행하는 모양입니다. 웹셸(웹으로 서버를 조종하는 파일)의 전형입니다." "파일을 지우기 전에 복사해 두고, 웹 접근 로그에서 이 파일 주소를 부른 IP 를 찾으세요." ;;
    w_two_j) add 위험 "$s" "웹 요청 값과 명령 실행(또는 클래스 불러오기)이 한 파일에 있습니다. JSP 웹셸에서 흔한 모양입니다." "파일 내용과 이 파일을 부른 접근 로그를 확인하세요." ;;
    w_two_small) add 위험 "$s" "아주 작은 파일에 웹 요청 값과 코드·명령 실행(eval, assert, system, 변수 함수 호출 등)이 함께 있습니다. 한 줄짜리 웹셸의 전형입니다." "파일을 지우기 전에 복사해 두고, 접근 로그에서 이 파일 주소를 부른 IP 를 찾으세요." ;;
    w_two_p) add 주의 "$s" "웹 요청 값과 코드·명령 실행(eval, assert, system, 변수 함수 호출 등)이 한 작은 파일에 함께 있습니다. 관리 도구일 수도 있고 웹셸일 수도 있습니다." "파일 내용을 열어 알고 있는 프로그램인지 확인하세요." ;;
    w_mark) add 주의 "$s" "널리 알려진 웹셸 이름이 파일 안에 있습니다. 보안 플러그인의 검사 목록일 수도 있습니다." "파일 내용을 열어 웹셸인지, 보안 도구의 목록인지 확인하세요." ;;
    w_ctrl) add 주의 "$s" "정상 웹 프로그램에는 이름에 줄바꿈·제어문자가 든 파일이 없습니다. 점검 도구를 속이거나 숨기려는 파일일 수 있습니다." "find 로 그 파일을 찾아 내용을 확인하세요(이름을 그대로 쓰지 말고 -print0 등으로)." ;;
    w_upload) add 주의 "$s" "업로드나 이미지 폴더에 최근 실행 가능한 스크립트가 생겼습니다. 웹셸을 올리는 흔한 자리입니다." "파일 내용을 열어 확인하고 업로드 폴더에서 스크립트가 실행되지 않게 설정하세요." ;;
    w_hidden) add 주의 "$s" "이름이 점(.)으로 시작해 숨겨진 스크립트 파일입니다." "파일 내용을 열어 확인하세요." ;;
    w_recent) add 참고 "$s" "웹 루트에서 최근 바뀐 스크립트 파일 수입니다(배포·업데이트로도 바뀝니다)." "목록(details/webfiles.tsv)에서 배포한 적 없는 파일이 있는지 보세요." ;;
    h_null) add 주의 "$s" "명령 기록 파일을 /dev/null 로 돌려 기록이 남지 않게 했습니다. 침입자가 흔적을 지우는 방법입니다." "언제 누가 바꿨는지 확인하세요(ls -la)." ;;
    h_var) add 주의 "$s" "셸 명령 기록을 남기지 않게 하는 설정입니다." "누가 왜 넣은 설정인지 확인하세요." ;;
    log_missing) add 주의 "$s" "로그인 기록 파일이 없습니다. 침입자가 흔적을 지우려고 로그를 지우는 경우가 있습니다." "로그 설정(rsyslog, logrotate)과 파일이 사라진 시각을 확인하세요." ;;
    log_empty) add 주의 "$s" "로그인 기록 파일이 비어 있고 이전 사본도 없습니다. 기록을 지웠을 수 있습니다." "로그 설정과 파일이 비워진 시각을 확인하세요." ;;
    b_diff) add 위험 "$s" "시스템 명령 파일이 설치 패키지의 원본과 다릅니다. 침입자가 명령을 바꿔치기(루트킷)했을 수 있습니다." "파일을 지우지 말고 복사해 두세요. 깨끗한 서버의 같은 파일과 비교하면 확실합니다." ;;
    b_diff_text) add 주의 "$s" "패키지 원본과 다르지만 실행 파일(ELF)이 아니라 스크립트입니다. pip 업그레이드처럼 다른 도구가 덮어쓴 경우가 흔합니다." "파일 내용을 열어 무엇이 바뀌었는지 확인하세요." ;;
    b_same) add 참고 "$s" "최근 바뀐 시스템 명령 파일이지만 패키지 원본과 같습니다(업데이트로 바뀐 것)." "할 일 없습니다." ;;
    b_nopkg) add 참고 "$s" "시스템 명령 폴더에 최근 생긴, 패키지에 없는 파일입니다. 직접 설치한 프로그램일 수 있습니다." "직접 설치한 프로그램인지 확인하세요." ;;
    b_nocheck) add 참고 "$s" "패키지 검증 도구가 없어 원본과 비교하지 못했습니다." "목록(details/system_binaries.tsv)에서 모르는 파일이 있는지 보세요." ;;
    web_enum) add 주의 "$s" "한 IP 가 한 주소에서 서로 다른 번호를 대량으로 조회했습니다. 인가 우회로 남의 정보를 긁어 가는 모양일 수 있습니다." "그 주소가 로그인한 사용자 본인 것만 보여 주는지 확인하고, 그 IP 의 요청을 살펴보세요." ;;
    web_top) add 참고 "$s" "접근 로그에서 요청이 많은 출발지 IP 입니다." "모르는 IP 가 있는지 보세요(전체: details/weblog_ip.tsv)." ;;
    *) add 참고 "$s" "-" "-" ;;
    esac
}

NITEM=10
begin() { CUR=$1; CURT=$2; NOTE=""; SKIP=""; BIG0=$(wc -l < "$W/big" | tr -d ' '); }
note() { NOTE="${NOTE:+$NOTE / }$(printf '%s' "$1" | tr -d '\000-\010\013-\037\177' | ucut 600)"; }
finish() {
    nb=$(($(wc -l < "$W/big" | tr -d ' ') - BIG0))
    [ "$nb" -gt 0 ] && note "너무 커서 앞부분(1MB)만 본 파일 ${nb}개: $(tail -n "$nb" "$W/big" | head -n 3 | tr '\n' ' ')"
    if [ -n "$SKIP" ]; then res="건너뜀"; c=$CG
    else
        res=$(awk -F'\t' -v n="$CUR" '$2 == n { c[$1]++ } END { s = ""
            if (c["위험"]) s = "위험 " c["위험"]
            if (c["주의"]) s = s (s != "" ? " · " : "") "주의 " c["주의"]
            if (c["참고"]) s = s (s != "" ? " · " : "") "참고 " c["참고"]
            print (s == "" ? "이상 없음" : s) }' "$FND")
        case "$res" in 위험*) c=$CR ;; 주의*) c=$CY ;; 참고*) c=$CG ;; *) c=$CK ;; esac
    fi
    printf '[%2d/%d] %s ... %s%s%s\n' "$CUR" "$NITEM" "$CURT" "$c" "$res" "$CN"
    [ -n "$SKIP" ] && printf '        %s\n' "$SKIP"
    [ -n "$NOTE" ] && printf '        %s\n' "$NOTE"
    msg=$SKIP; [ -n "$NOTE" ] && msg="${msg:+$msg / }$NOTE"
    printf '%s\t%s\t%s\t%s\n' "$CUR" "$CURT" "$res" "${msg:--}" >> "$W/status.tsv"
}

# ── 시작 배너 ─────────────────────────────────────────────────────────
LINE='======================================================================'
printf '%s%s%s\n' "$CB" "$LINE" "$CN"
printf '%s  SELQ 침해 흔적 자가 점검%s  %s\n' "$CB" "$CN" "$VER"
printf '  읽기만 합니다 · 바깥으로 아무것도 보내지 않습니다 · 결과는 이 서버에만 남습니다\n'
printf '%s%s%s\n' "$CB" "$LINE" "$CN"
printf '  %s\n' "$LIMIT"
if [ -n "$R" ]; then MODE="떼어 낸 디스크($R)"; else MODE="실행 중인 서버"; fi
printf '  대상: %s (%s)   기간: 최근 %s일\n' "$HOST" "$MODE" "$DAYS"
printf '  결과 폴더: %s\n' "$SHOWOUT"
[ -n "$OUTNOTE" ] && printf '  (%s)\n' "$OUTNOTE"
if [ "$ISROOT" != 1 ]; then
    printf '  %s안내: root 권한이 아니어서 읽을 수 없는 곳은 "권한 부족" 으로 적고 넘어갑니다.%s\n' "$CY" "$CN"
    printf '        가능하면 sudo sh %s 로 다시 실행하세요.\n' "$0"
fi
printf '\n'

# ── 준비: 계정·홈 폴더·패키지 도구·인증 로그 ───────────────────────────
PW="$R/etc/passwd"; GR="$R/etc/group"
: > "$W/accts"
for n in passwd passwd- group group-; do : > "$W/$n"; okf "$R/etc/$n" && [ -r "$R/etc/$n" ] && rdc "$R/etc/$n" 8388608 > "$W/$n"; done
okf "$PW" && [ -r "$PW" ] && awk -F: 'NF >= 7 { print $1 "\t" $3 "\t" ($6 == "" ? "/" : $6) "\t" ($7 == "" ? "-" : $7) }' "$W/passwd" > "$W/accts"
{
    awk -F'\t' '{ print $3 }' "$W/accts"
    echo /root
    for d in "$R"/home/*; do [ -d "$d" ] && printf '%s\n' "${d#"$R"}"; done
} | sort -u | while IFS= read -r h; do
    [ -n "$h" ] && [ -d "$R$h" ] && printf '%s\n' "$h"
done | head -n 500 > "$W/homes"

# 패키지 도구. --root 에서는 rpm DB 를 열지 않는다(BDB 는 조회만 해도 __db.* 를 만들어 증거 디스크가 바뀔 수 있음).
# 넘기는 값은 '/' 로 시작하는 경로와 검증한 패키지 이름뿐(옵션 주입 방지), 검증 때 패키지 스크립트는 돌리지 않는다.
PKG=""; PKGNOTE=""
if [ -s "$R/var/lib/dpkg/status" ] && command -v dpkg >/dev/null 2>&1; then PKG=dpkg
elif { [ -d "$R/var/lib/rpm" ] || [ -d "$R/usr/lib/sysimage/rpm" ]; } && command -v rpm >/dev/null 2>&1; then
    if [ -n "$R" ]; then PKGNOTE="떼어 낸 디스크에서는 rpm DB 를 열지 않아(DB 파일이 바뀔 수 있음) 패키지와 비교하지 않았습니다"; else PKG=rpm; fi
fi
okpkg() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._+:~][A-Za-z0-9._+:~-]*$'; }
dpkgx() { if [ -n "$R" ]; then dpkg --root="$R" "$@"; else dpkg "$@"; fi; }
pkgowner() {   # 안쪽 경로('/' 로 시작) → 패키지 이름(없거나 이상하면 빈 값)
    case "$1" in /*) ;; *) return 0 ;; esac
    case "$PKG" in
        rpm) o=$(rpm -qf -- "$1" 2>/dev/null | head -n 1) ;;
        dpkg) o=""
              for p in "$1" "/usr$1" "${1#/usr}"; do
                  case "$p" in /*) ;; *) continue ;; esac
                  o=$(dpkgx -S "$p" 2>/dev/null | grep -v '^diversion' | head -n 1 | cut -d: -f1 | cut -d, -f1)
                  [ -n "$o" ] && break
              done ;;
        *) o="" ;;
    esac
    okpkg "$o" && printf '%s\n' "$o"
}
pkgverify() {   # 검증한 패키지 이름들 → 원본과 다른 줄
    case "$PKG" in rpm) rpm -V --noscripts --nodeps -- "$@" 2>/dev/null ;; dpkg) dpkgx -V "$@" 2>/dev/null ;; esac
}

: > "$W/authsrc"; AUTHNP=0; AUTHFROM=""
for f in "$R"/var/log/secure* "$R"/var/log/auth.log*; do
    okf "$f" || continue
    if [ ! -r "$f" ]; then AUTHNP=1; continue; fi
    recent "$f" $((DAYS + 1)) && printf '%s\n' "$f" >> "$W/authsrc"
done
AUTHPAT='sshd|useradd|usermod|gpasswd'; AUTHMAX=2000000
# 인증 로그는 작업 폴더에 원문을 저장하지 않고 흘려 보내며 사건만 뽑는다
SINCE=""
if [ -s "$W/authsrc" ]; then AUTHFROM="secure/auth.log"
elif command -v journalctl >/dev/null 2>&1 && { [ -z "$R" ] || [ -d "$R/var/log/journal" ]; }; then
    AUTHFROM="journald"
    SINCE=$(date -d "-$DAYS days" '+%Y-%m-%d' 2>/dev/null) || SINCE=""
    [ -n "$SINCE" ] || SINCE="-${DAYS}d"
fi
authstream() {
    case "$AUTHFROM" in
        secure/auth.log) while IFS= read -r f; do catlog "$f"; done < "$W/authsrc" ;;
        journald) if [ -n "$R" ]; then
                      journalctl -q --no-pager -o short-iso -D "$R/var/log/journal" ${SINCE:+--since=$SINCE} SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 2>/dev/null
                  else
                      journalctl -q --no-pager -o short-iso ${SINCE:+--since=$SINCE} SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 2>/dev/null
                  fi ;;
    esac
}
# 인증 사건: 종류(F 실패·A 성공·U 계정 생성·G 그룹 추가) 시각(초) IP 계정 방법/그룹 횟수
authstream | grep -E "$AUTHPAT" | head -n "$AUTHMAX" | awk -v NOWS="$NOWP" -v D="$DAYS" -v Q="'" -v AN="$W/authn" "$AWKLIB"'
BEGIN { split(NOWS, n, " "); NY = n[1] + 0; NM = n[2] + 0; NOW = ep(n[1], n[2], n[3], n[4], n[5], n[6]); CUT = NOW - D * 86400
    split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) MON[mn[i]] = i
    GRE = "add " Q "[^" Q "]+" Q " to group " Q "[^" Q "]+" Q }
{
    if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)
        t = ep(substr($1, 1, 4), substr($1, 6, 2), substr($1, 9, 2), substr($1, 12, 2), substr($1, 15, 2), substr($1, 18, 2))
    else if ($1 in MON) { y = NY; if (MON[$1] > NM) y--; split($3, hh, ":"); t = ep(y, MON[$1], $2, hh[1], hh[2], hh[3]) }
    else next
    if (t < CUT || t > NOW + 86400) next
    rep = 1; if (match($0, /message repeated [0-9]+ times/)) rep = substr($0, RSTART + 17, RLENGTH - 23) + 0
    if (match($0, /Failed (password|keyboard-interactive\/pam) for (invalid user )?[^ ]+ from [0-9A-Fa-f:.]+/)) {
        nw = split(substr($0, RSTART, RLENGTH), w, " "); print "F\t" t "\t" w[nw] "\t" clip(w[nw - 2], 40) "\t-\t" rep; next }
    if (match($0, /Accepted [^ ]+ for [^ ]+ from [0-9A-Fa-f:.]+/)) {
        split(substr($0, RSTART, RLENGTH), w, " "); print "A\t" t "\t" w[6] "\t" clip(w[4], 40) "\t" w[2] "\t1"; next }
    if (match($0, /new user: name=[^, ]+/)) { print "U\t" t "\t-\t" clip(substr($0, RSTART + 15, RLENGTH - 15), 40) "\t-\t1"; next }
    if (match($0, GRE)) { split(substr($0, RSTART, RLENGTH), w, Q); print "G\t" t "\t-\t" clip(w[2], 40) "\t" clip(w[4], 40) "\t1"; next }
    if (match($0, /user [^ ]+ added by [^ ]+ to group [^ ]+/)) {
        split(substr($0, RSTART, RLENGTH), w, " "); print "G\t" t "\t-\t" clip(w[2], 40) "\t" clip(w[8], 40) "\t1"; next }
}
END { print NR + 0 > AN }' | sort -t "$TAB" -k2,2n > "$W/events"

# ═════ 1. 계정·권한 ═════════════════════════════════════════════════════
begin 1 "계정·권한"
if [ ! -s "$W/accts" ]; then
    note "계정 목록(/etc/passwd)을 읽지 못했습니다"
else
    awk -F'\t' '{ lg = ($4 !~ /(nologin|false|sync|shutdown|halt)$/ && $4 != "-"); print $0 "\t" (lg ? "예" : "아니오") }' "$W/accts" > "$W/accts2"
    { printf '계정\tUID\t홈\t셸\t로그인가능\n'; cat "$W/accts2"; } | det accounts.tsv
    awk -F'\t' '$2 == "0" && $1 != "root" { print "uid0\troot 가 아닌 UID 0 계정: " $1 " (셸 " $4 ", 홈 " $3 ")" }' "$W/accts2" > "$W/k1"
    # 최근 생긴 계정: passwd 이전 사본(passwd-)에 없던 계정 + 로그의 계정 생성 기록
    : > "$W/newacct"
    if okf "$PW-" && [ -r "$PW-" ] && recent "$PW"; then
        awk -F: 'NR == FNR { o[$1] = 1; next } !($1 in o) { print $1 "\t/etc/passwd 가 최근 바뀌며 생김(이전 사본에 없음)" }' "$W/passwd-" "$W/passwd" >> "$W/newacct"
    fi
    awk -F'\t' "$AWKLIB"'$1 == "U" { print $4 "\t" fmt($2) " 계정 생성 기록(로그)" }' "$W/events" >> "$W/newacct"
    awk -F'\t' 'FILENAME == A { sh[$1] = $4; uid[$1] = $2; lg[$1] = $5; next }
        !($1 in seen) { seen[$1] = 1
            if (!($1 in sh)) print "acct_gone\t만들었다가 지금은 없는 계정: " $1 " (" $2 ")"
            else if (lg[$1] == "예") print "acct_new\t최근 생긴 로그인 가능 계정: " $1 " (UID " uid[$1] ", 셸 " sh[$1] ") - " $2
            else { ns++; if (ns <= 8) sv = sv (sv != "" ? ", " : "") $1 "(UID " uid[$1] ")" } }
        END { if (ns) print "acct_svc\t최근 생긴 서비스 계정(로그인 불가) " ns "개: " sv (ns > 8 ? " 외" : "") }' A="$W/accts2" "$W/accts2" "$W/newacct" >> "$W/k1"
    # sudoers 의 NOPASSWD: ALL
    SNP=0
    npdir "$R/etc/sudoers.d" && SNP=1
    for f in "$R/etc/sudoers" "$R"/etc/sudoers.d/*; do
        okf "$f" || continue
        [ -r "$f" ] || { SNP=1; continue; }
        k=sudo_old; recent "$f" && k=sudo_new
        rdc "$f" | grep -E '^[^#]*NOPASSWD[[:space:]]*:[[:space:]]*ALL[[:space:]]*$' 2>/dev/null | head -n 10 | \
            SQF="$(disp "$f")" awk -v k="$k" -v m="$(mtime_of "$f")" 'BEGIN { f = ENVIRON["SQF"] } { sub(/^[ \t]+/, ""); print k "\t" f " (바뀐 시각 " m "): " $0 }' >> "$W/k1"
    done
    [ "$SNP" = 1 ] && note "sudoers 일부를 권한 부족으로 읽지 못했습니다"
    # 관리자 그룹(wheel·sudo·admin) 최근 추가
    if okf "$GR" && [ -r "$GR" ]; then
        { printf '그룹\t구성원\n'; awk -F: '$1 ~ /^(wheel|sudo|admin)$/ { print $1 "\t" $4 }' "$W/group"; } | det admin_groups.tsv
        : > "$W/grpnew"
        if okf "$GR-" && [ -r "$GR-" ] && recent "$GR"; then
            awk -F: 'NR == FNR { if ($1 ~ /^(wheel|sudo|admin)$/) { n = split($4, a, ","); for (i = 1; i <= n; i++) o[$1 "," a[i]] = 1 }; next }
                $1 ~ /^(wheel|sudo|admin)$/ { n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] != "" && !(($1 "," a[i]) in o)) print $1 "\t" a[i] "\t/etc/group 가 최근 바뀌며 추가됨" }' "$W/group-" "$W/group" >> "$W/grpnew"
        fi
        awk -F'\t' "$AWKLIB"'$1 == "G" && $5 ~ /^(wheel|sudo|admin)$/ { print $5 "\t" $4 "\t" fmt($2) " 그룹 추가 기록(로그)" }' "$W/events" >> "$W/grpnew"
        sort -t "$TAB" -k1,2 -u "$W/grpnew" | awk -F'\t' '{ print "grp_new\t관리자 그룹 " $1 " 에 " $2 " 추가 - " $3 }' >> "$W/k1"
    fi
    while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k1"
fi
finish

# ═════ 2. SSH 접속 키·설정 ═══════════════════════════════════════════════
begin 2 "SSH 접속 키·설정"
KNP=0; : > "$W/keys"; : > "$W/k2"
while IFS= read -r h; do
    hd="$R$h"; [ "$h" = / ] && hd="$R"
    if [ ! -x "$hd/" ]; then KNP=$((KNP + 1)); continue; fi
    d="$hd/.ssh"
    [ -d "$d" ] || continue
    if npdir "$d"; then KNP=$((KNP + 1)); continue; fi
    for kf in "$d/authorized_keys" "$d/authorized_keys2"; do
        if [ -L "$kf" ]; then printf 'key_link\t링크라 내용을 읽지 않은 SSH 허용 키 파일: %s\n' "$(disp "$kf")" >> "$W/k2"; continue; fi
        okf "$kf" || continue
        [ -r "$kf" ] || { KNP=$((KNP + 1)); continue; }
        rdc "$kf" > "$W/kf"
        n=$(grep -cE '(^|[[:space:]])(ssh-[a-z0-9]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)[[:space:]]+AAAA' "$W/kf")
        m=$(mtime_of "$kf"); dk=$(disp "$kf")
        printf '%s\t%s\t%s\n' "$dk" "$n" "$m" >> "$W/keys"
        recent "$kf" && printf 'key_new\t최근 바뀐 SSH 허용 키 파일: %s (키 %s개, 바뀐 시각 %s)\n' "$dk" "$n" "$m" >> "$W/k2"
        case "$kf" in *2) [ "$n" -gt 0 ] && printf 'key2\tauthorized_keys2 사용: %s (키 %s개)\n' "$dk" "$n" >> "$W/k2" ;; esac
        grep -E '^[^#]*command="' "$W/kf" 2>/dev/null | sed -E 's/^.*command="([^"]*)".*$/\1/' | head -n 5 | \
            SQF="$dk" awk 'BEGIN { f = ENVIRON["SQF"] } { print "cmd\t" f "\t" $0 }' > "$W/cmd"
        if [ -s "$W/cmd" ]; then
            judge < "$W/cmd" > "$W/cmdj"
            awk -F'\t' "$AWKLIB"'FILENAME == J { lv[$4] = $1; why[$4] = $2; next }
                { c = clip($3, 200); k = ($3 in lv) ? (lv[$3] == "위험" ? "key_cmd_bad" : "key_cmd_warn") : "key_cmd"
                  print k "\t" $2 " 의 강제 명령(command=): " c (($3 in lv) ? " - " why[$3] : "") }' J="$W/cmdj" "$W/cmdj" "$W/cmd" >> "$W/k2"
        fi
    done
done < "$W/homes"
{ printf '파일\t키개수\t바뀐시각\n'; cat "$W/keys"; } | det ssh_keys.tsv
[ "$KNP" -gt 0 ] && note "홈 폴더나 키 파일 ${KNP}곳을 권한 부족으로 읽지 못했습니다"
SC="$R/etc/ssh/sshd_config"
if okf "$SC" && [ ! -r "$SC" ]; then
    note "sshd_config 를 권한 부족으로 읽지 못했습니다"
elif okf "$SC" && [ -r "$SC" ]; then
    { for f in "$R"/etc/ssh/sshd_config.d/*.conf; do okf "$f" && rdc "$f"; done; rdc "$SC"; } | awk '{ k = tolower($1) }
        k == "match" { exit }
        k == "permitrootlogin" && !a++ { if (tolower($2) == "yes") print "ssh_rootpw\tsshd 설정 PermitRootLogin yes (root 로 비밀번호 로그인 가능)" }
        k == "passwordauthentication" && !b++ { if (tolower($2) == "yes") print "ssh_pw\tsshd 설정 PasswordAuthentication yes (비밀번호 로그인 가능)" }
        END { if (!b) print "ssh_pw\tsshd 설정 PasswordAuthentication 이 없음(기본값 yes, 비밀번호 로그인 가능)" }' >> "$W/k2"
fi
while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k2"
finish

# ═════ 3. 로그인 기록 ═════════════════════════════════════════════════════
begin 3 "로그인 기록"
AUTHN=$(cat "$W/authn" 2>/dev/null); AUTHN=${AUTHN:-0}
[ "$AUTHN" -ge "$AUTHMAX" ] && note "인증 로그가 많아 ${AUTHMAX}줄까지만 보았습니다"
: > "$W/k3"
if [ "$AUTHN" -eq 0 ]; then
    if [ "$AUTHNP" = 1 ]; then note "secure/auth.log 를 권한 부족으로 읽지 못했습니다(journald 에서도 기록을 받지 못함)"
    elif [ -n "$AUTHFROM" ]; then note "최근 ${DAYS}일 로그인 기록이 없습니다($AUTHFROM)"
    else note "로그인 기록(secure/auth.log, journald)을 찾지 못했습니다"; fi
else
    # 같은 IP 가 실패 20번 이상(마지막 실패가 24시간 안) 뒤 성공 → 대입 성공 의심
    awk -F'\t' -v TH=20 -v FT="$W/failip" -v AT="$W/acc" "$AWKLIB"'
    $1 == "F" { ip = $3; if (!(ip in f)) { nf++; ff[ip] = $2 }; f[ip] += $6; tot += $6; lf[ip] = $2; s[ip] += $6
                if (!((ip, $4) in uu)) { uu[ip, $4] = 1; nu[ip]++ } }
    $1 == "A" { ip = $3; print fmt($2) "\t" ip "\t" $4 "\t" $5 > AT
        if (s[ip] >= TH && $2 - lf[ip] <= 86400 && !(ip in done)) { done[ip] = 1
            print ((pub(ip) && $5 ~ /^(password|keyboard-interactive)/) ? "brute_pub" : "brute_priv") "\t" ip " 에서 로그인 실패 " s[ip] "번(시도한 계정 " nu[ip] "개) 뒤 " $4 " 계정으로 로그인 성공(" $5 ", " fmt($2) ")" }
        s[ip] = 0
        if ($4 == "root" && pub(ip)) { rr[ip]++; rl[ip] = $2 } }
    END {
        for (ip in rr) print "root_pub\t인터넷 주소 " ip " 에서 root 로 바로 로그인 " rr[ip] "번(마지막 " fmt(rl[ip]) ")"
        for (ip in f) print f[ip] "\t" ip "\t" nu[ip] "\t" fmt(ff[ip]) "\t" fmt(lf[ip]) > FT
        if (tot > 0) print "TOT\t" tot "\t" nf }' "$W/events" > "$W/l3"
    [ -f "$W/failip" ] || : > "$W/failip"; [ -f "$W/acc" ] || : > "$W/acc"
    grep -E '^brute_' "$W/l3" | head -n 10 >> "$W/k3"
    grep -E '^root_pub' "$W/l3" | head -n 5 >> "$W/k3"
    sort -t "$TAB" -k1,1nr "$W/failip" > "$W/failip.s"
    { printf '실패횟수\tIP\t시도계정수\t처음\t마지막\n'; head -n 500 "$W/failip.s"; } | det login_fail_ip.tsv
    { printf '시각\tIP\t계정\t방법\n'; tail -n 1000 "$W/acc"; } | det login_success.tsv
    TOT=$(awk -F'\t' '$1 == "TOT" { print $2 "\t" $3 }' "$W/l3")
    if [ -n "$TOT" ]; then
        top=$(head -n 5 "$W/failip.s" | awk -F'\t' '{ printf "%s%s(%s번)", (NR > 1 ? ", " : ""), $2, $1 }')
        printf 'fail_top\t최근 %s일 로그인 실패 %s번, 출발지 IP %s개. 상위: %s\n' "$DAYS" "${TOT%%"$TAB"*}" "${TOT#*"$TAB"}" "$top" >> "$W/k3"
    fi
fi
WT="$R/var/log/wtmp"
if okf "$WT" && command -v last >/dev/null 2>&1; then
    if [ ! -r "$WT" ]; then note "wtmp 를 권한 부족으로 읽지 못했습니다"
    else
        { last -i -w -F -f "$WT" 2>/dev/null || last -i -f "$WT" 2>/dev/null; } | awk -v NOWS="$NOWP" -v D="$DAYS" "$AWKLIB"'
            BEGIN { split(NOWS, n, " "); CUT = ep(n[1], n[2], n[3], n[4], n[5], n[6]) - D * 86400
                split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) MON[mn[i]] = i }
            NF < 4 || $1 == "reboot" || $1 == "shutdown" || $1 == "wtmp" || $1 == "btmp" { next }
            { ip = $3; if (!pub(ip)) next
              if ($8 ~ /^[0-9][0-9][0-9][0-9]$/ && ($5 in MON)) { split($7, hh, ":"); if (ep($8, MON[$5], $6, hh[1], hh[2], hh[3]) < CUT) next }
              c[ip]++; u[ip] = $1 }
            END { for (ip in c) print c[ip] "\t" ip "\t" u[ip] }' | sort -t "$TAB" -k1,1nr > "$W/lastpub"
        { printf '로그인횟수\tIP\t계정(마지막)\n'; cat "$W/lastpub"; } | det last_public.tsv
        if [ -s "$W/lastpub" ]; then
            printf 'last_pub\t최근 %s일 인터넷 주소에서 들어온 로그인(wtmp) 상위: %s\n' "$DAYS" \
                "$(head -n 5 "$W/lastpub" | awk -F'\t' '{ printf "%s%s(%s번, %s)", (NR > 1 ? ", " : ""), $2, $1, $3 }')" >> "$W/k3"
        fi
    fi
fi
while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k3"
finish

# ═════ 4. 자동 실행(지속성) ═══════════════════════════════════════════════
begin 4 "자동 실행(예약 작업·서비스·시작 스크립트)"
: > "$W/persist.in"; PNP=0
feed() {   # 종류 파일 [h=사용자 홈 아래]
    case "$2" in /*) ;; *) return 0 ;; esac
    [ "$(printf '%s' "$2" | tr -d '\001-\037\177')" = "$2" ] || return 0     # 이름에 제어문자가 든 파일은 건너뜀
    [ -f "$2" ] || return 0
    if [ -L "$2" ]; then [ -n "${3:-}" ] && printf '%s\n' "$(disp "$2")" >> "$W/rclinks"; [ -n "$R" ] || [ -n "${3:-}" ] && return 0; fi
    if [ ! -r "$2" ]; then PNP=$((PNP + 1)); return 0; fi
    rdc "$2" | SQF="$(disp "$2")" awk -v k="$1" 'BEGIN { f = ENVIRON["SQF"] } NR > 3000 { exit } { sub(/\r$/, ""); gsub(/\t/, " ")
        if ($0 ~ /^[ ]*#/ || $0 ~ /^[ ]*$/) next; print k "\t" f "\t" substr($0, 1, 2000) }' >> "$W/persist.in"
}
feed cs "$R/etc/crontab"
for f in "$R"/etc/cron.d/*; do feed cs "$f"; done
feed ca "$R/etc/anacrontab"
for d in "$R/var/spool/cron" "$R/var/spool/cron/crontabs"; do
    npdir "$d" && PNP=$((PNP + 1))
    for f in "$d"/*; do feed cu "$f"; done
done
for d in hourly daily weekly monthly; do for f in "$R/etc/cron.$d"/*; do feed sh "$f"; done; done
for d in "$R/var/spool/at" "$R/var/spool/cron/atjobs"; do
    npdir "$d" && PNP=$((PNP + 1))
    for f in "$d"/*; do feed sh "$f"; done
done
feed sh "$R/etc/rc.local"; feed sh "$R/etc/rc.d/rc.local"
for f in "$R/etc/profile" "$R"/etc/profile.d/* "$R/etc/bashrc" "$R/etc/bash.bashrc" "$R/etc/zshrc" "$R/etc/zsh/zshrc" "$R"/etc/update-motd.d/* "$R/etc/ssh/sshrc"; do
    feed sh "$f"
done
: > "$W/units"; : > "$W/hunits"; : > "$W/rclinks"
while IFS= read -r h; do
    [ -x "$R$h/" ] || continue
    for f in .bashrc .bash_profile .bash_login .profile .zshrc .zprofile .bash_logout .ssh/rc; do feed sh "$R$h/$f" h; done
    find "$R$h/.config/systemd/user" -xdev -maxdepth 2 -type f -name '*.service' ! -name '*[[:cntrl:]]*' 2>/dev/null | head -n 50 >> "$W/hunits"
done < "$W/homes"
find "$R/etc/systemd/system" "$R/etc/systemd/user" -xdev -maxdepth 3 -type f \( -name '*.service' -o -name '*.conf' \) ! -path '*[[:cntrl:]]*' 2>/dev/null | head -n 1000 >> "$W/units"
: > "$W/units_new"
for d in "$R/usr/lib/systemd/system" "$R/lib/systemd/system" "$R/usr/lib/systemd/user"; do
    case "$d" in "$R/lib/"*) [ -L "$R/lib" ] && continue ;; esac
    find "$d" -xdev -maxdepth 1 -type f -name '*.service' -mtime -"$DAYS" ! -path '*[[:cntrl:]]*' 2>/dev/null | head -n 50
done >> "$W/units_new"
cat "$W/units_new" >> "$W/units"
while IFS= read -r f; do feed un "$f"; done < "$W/units"
while IFS= read -r f; do feed un "$f" h; done < "$W/hunits"
find "$R/etc/init.d" "$R/etc/rc.d/init.d" -xdev -maxdepth 1 -type f -mtime -"$DAYS" ! -path '*[[:cntrl:]]*' 2>/dev/null | head -n 50 > "$W/initd"
while IFS= read -r f; do feed sh "$f"; done < "$W/initd"
[ "$PNP" -gt 0 ] && note "예약 작업 폴더나 파일 ${PNP}곳을 권한 부족으로 읽지 못했습니다"
if [ -s "$W/rclinks" ]; then
    NRL=$(sort -u "$W/rclinks" | wc -l | tr -d ' ')
    addk rc_link "링크라 내용을 읽지 않은 홈 폴더 설정 파일 ${NRL}개: $(sort -u "$W/rclinks" | head -n 5 | tr '\n' ' ')"
fi

judge < "$W/persist.in" | sort -t "$TAB" -k1,1r -s > "$W/persist.out"
{ printf '등급\t이유\t파일\t줄\n'; cat "$W/persist.out"; } | det persistence.tsv
head -n 20 "$W/persist.out" | while IFS="$TAB" read -r lvl why f l; do
    # 숨은 경로 실행은 주의(실행 파일이 최근 바뀌었으면 메모만 붙임 — 배포마다 바뀌므로 그것만으로 위험으로 올리지 않는다)
    case "$why" in 숨은*)
        hp=${why##*\[실행 파일 }; hp=${hp%\]}
        case "$hp" in
            /*) hf=$(inroot "$R$hp")
                [ -n "$(find "$hf" -prune \( -mtime -"$DAYS" -o -ctime -"$DAYS" \) 2>/dev/null)" ] && why="$why, 그 파일이 최근 ${DAYS}일 안에 생기거나 바뀜(배포로도 바뀜)" ;;
        esac ;;
    esac
    add "$lvl" "$f - $why: $(printf '%s' "$l" | ucut 200)" "부팅, 예약 시각, 로그인 때마다 저절로 실행되는 자리에 수상한 명령이 있습니다. 침입자가 다시 실행되게 심어 두는 흔한 방법입니다." "파일의 그 줄을 직접 열어 확인하고 누가 언제 넣었는지 보세요. 지우기 전에 파일을 복사해 두세요."
done
NP4=$(wc -l < "$W/persist.out" | tr -d ' ')
[ "$NP4" -gt 20 ] && add 주의 "수상한 자동 실행 줄이 $((NP4 - 20))개 더 있습니다(전체: details/persistence.tsv)" "위와 같은 모양의 줄이 더 있습니다." "details/persistence.tsv 를 확인하세요."
# ld.so.preload: 없는 파일·임시 폴더·숨김 파일·흔하지 않은 자리면 위험, 패키지 소속이거나
# 흔한 설치 자리(/opt, 시스템 라이브러리 폴더)에 실제로 있으면 주의(APM·보안 도구가 쓰는 방법이기도 함)
LP=$(inroot "$R/etc/ld.so.preload")
if okf "$LP" && [ -s "$LP" ]; then
    rdc "$LP" 65536 | grep -vE '^[[:space:]]*(#|$)' 2>/dev/null | tr -s ' \t:' '\n\n\n' | grep -v '^$' | head -n 10 > "$W/preload"
    pbad=0; pdesc=""
    while IFS= read -r l; do
        found=""; why=""
        case "$l" in
            /*) for c in lib64 lib usr/lib64 usr/lib lib/x86_64-linux-gnu usr/lib/x86_64-linux-gnu lib/aarch64-linux-gnu usr/lib/aarch64-linux-gnu; do
                    cand=$(printf '%s\n' "$l" | awk -v c="$c" '{ gsub(/\$\{?LIB\}?/, c); gsub(/\$\{?PLATFORM\}?/, "x86_64"); gsub(/\/\/+/, "/"); print }')
                    if [ -f "$(inroot "$R$cand")" ]; then found=$cand; break; fi
                    case "$l" in *'$'*) ;; *) break ;; esac
                done ;;
            *) why="절대 경로가 아님" ;;
        esac
        if [ -z "$why" ]; then
            case "$l" in
                /tmp/*|/var/tmp/*|/dev/shm/*|*/.*) why="임시 폴더나 숨김 파일" ;;
                *) if [ -z "$found" ]; then why="파일이 없음"
                   elif [ -n "$PKG" ] && [ -n "$(pkgowner "$found")" ]; then why=""; l="$l(패키지 소속)"
                   else case "$found" in
                        /opt/*|/usr/lib/*|/usr/lib64/*|/lib/*|/lib64/*|/usr/local/lib/*|/usr/local/lib64/*) l="$l(흔한 설치 자리)" ;;
                        *) why="흔하지 않은 자리" ;;
                   esac; fi ;;
            esac
        fi
        [ -n "$why" ] && { pbad=1; l="$l($why)"; }
        pdesc="$pdesc$l "
    done < "$W/preload"
    if [ -n "$pdesc" ]; then
        if [ "$pbad" = 1 ]; then addk preload_bad "/etc/ld.so.preload 에 라이브러리 설정: ${pdesc}(바뀐 시각 $(mtime_of "$LP"))"
        else addk preload_known "/etc/ld.so.preload 에 라이브러리 설정: ${pdesc}(바뀐 시각 $(mtime_of "$LP"))"; fi
    fi
fi
# 시스템 서비스 폴더에 최근 생긴, 패키지에 없는 서비스 파일
if [ -n "$PKG" ] && [ -s "$W/units_new" ]; then
    head -n 20 "$W/units_new" | while IFS= read -r f; do
        i=$(disp "$f"); [ -n "$(pkgowner "$i")" ] || addk unit_nopkg "$i (바뀐 시각 $(mtime_of "$f"))"
    done
fi
# /etc/systemd/system 에 최근 생긴 패키지 밖 서비스: 실행 파일이 홈·숨은 경로이거나 패키지에 없는 시스템 자리면 주의
# (/opt·/usr/local·/srv 처럼 직접 설치한 프로그램 자리는 흔해서 참고 목록에만)
find "$R/etc/systemd/system" -xdev -maxdepth 1 -type f -name '*.service' -mtime -"$DAYS" ! -path '*[[:cntrl:]]*' 2>/dev/null | head -n 30 > "$W/etcunits"
while IFS= read -r f; do
    i=$(disp "$f")
    [ -n "$PKG" ] && [ -n "$(pkgowner "$i")" ] && continue
    ex=$(rdc "$f" | awk '/^[ \t]*ExecStart=/ { sub(/^[ \t]*ExecStart=[-@:+!]*/, ""); n = split($0, a, /[ \t]+/); p = a[1]; b = p; sub(/.*\//, "", b)
            if (b ~ /^(sh|bash|dash|python[0-9.]*|perl|node|php[0-9.]*|ruby)$/ && n > 1 && a[2] !~ /^-/) p = a[2]; print p; exit }')
    why=""
    case "$ex" in
        /tmp/*|/var/tmp/*|/dev/shm/*|"") continue ;;                 # 임시 폴더는 위에서 위험으로 이미 봄
        /home/*|/root/*) why="홈 폴더의 프로그램" ;;
    esac
    [ -z "$why" ] && hidpath "$ex" && why="숨은 경로의 프로그램"
    if [ -z "$why" ]; then
        case "$ex" in /opt/*|/usr/local/*|/srv/*) continue ;; esac
        { [ -n "$PKG" ] && [ -f "$(inroot "$R$ex")" ] && [ -z "$(pkgowner "$ex")" ]; } || continue
        why="패키지에 없는 프로그램"
    fi
    addk unit_etc "$i (실행: $ex - $why, 바뀐 시각 $(mtime_of "$f"))"
done < "$W/etcunits"
# 최근 바뀐 예약 작업·서비스 파일(참고)
{
    for f in "$R/etc/crontab" "$R/etc/anacrontab" "$R/etc/rc.local" "$R/etc/rc.d/rc.local"; do [ -f "$f" ] && recent "$f" && printf '%s\n' "$f"; done
    find "$R/etc/cron.d" "$R/etc/cron.hourly" "$R/etc/cron.daily" "$R/etc/cron.weekly" "$R/etc/cron.monthly" "$R/var/spool/cron" \
         "$R/etc/systemd/system" "$R/etc/systemd/user" -xdev -maxdepth 3 -type f -mtime -"$DAYS" ! -path '*[[:cntrl:]]*' 2>/dev/null
    cat "$W/initd"
} | head -n 300 > "$W/prec"
{ printf '최근 바뀐 파일\t바뀐 시각\n'; while IFS= read -r f; do printf '%s\t%s\n' "$(disp "$f")" "$(mtime_of "$f")"; done < "$W/prec"; } | det persistence_recent.tsv
NREC=$(wc -l < "$W/prec" | tr -d ' ')
if [ "$NREC" -gt 0 ]; then
    addk pers_recent "최근 ${DAYS}일 안에 바뀐 예약 작업·서비스·시작 스크립트 파일 ${NREC}개: $(head -n 5 "$W/prec" | while IFS= read -r f; do printf '%s ' "$(disp "$f")"; done)$( [ "$NREC" -gt 5 ] && printf '외')"
fi
finish

# ═════ 5. 실행 중 프로세스 ═══════════════════════════════════════════════
begin 5 "실행 중 프로세스"
: > "$W/procs"
if [ -n "$R" ]; then
    SKIP="떼어 낸 디스크 점검이라 실행 중 프로세스는 볼 수 없습니다"
else
    # 이 점검 자신(PID·부모·바로 아래 자식 = 지금 도는 파이프라인)만 뺀다. 이름으로 빼지 않는다(흉내 내 숨을 수 있음).
    ps -eo pid=,ppid=,user=,pcpu=,args= 2>/dev/null | awk -v ME="$$" -v PP="$PPID" -v PPF="$W/pp" '{ p = $1; pp = $2; u = $3; c = $4
        if (p == ME || p == PP || pp == ME) next; $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); a = $0; sub(/[ \t].*/, "", a); sub(/.*\//, "", a)
        print p "\t" a "\t" pp > PPF; print p "\t" u "\t" c "\t" $0 }' > "$W/ps"
    if [ ! -s "$W/ps" ]; then
        ps -o pid,ppid,user,args 2>/dev/null | awk -v ME="$$" -v PP="$PPID" -v PPF="$W/pp" 'NR > 1 { p = $1; pp = $2; u = $3
            if (p == ME || p == PP || pp == ME) next; $1 = $2 = $3 = ""; sub(/^ +/, ""); a = $0; sub(/[ \t].*/, "", a); sub(/.*\//, "", a)
            print p "\t" a "\t" pp > PPF; print p "\t" u "\t0\t" $0 }' > "$W/ps"
    fi
    # 실행 파일·입출력·마운트 공간은 PID 하나씩 readlink 로(경로 속 줄바꿈·탭은 ? 로 바꿔 줄이 섞이지 않게)
    rl() { v=$(readlink "$1" 2>/dev/null) || return 1
           case "$v" in *"$NL"*|*"$TAB"*) v=$(printf '%s' "$v" | tr '\n\t' '??') ;; esac; printf '%s' "$v"; }
    ls -ln /proc/[0-9]*/exe > /dev/null 2> "$W/exe.err"             # 권한 부족 개수 세기용
    [ -f "$W/pp" ] || : > "$W/pp"
    : > "$W/exe"; : > "$W/fd"; : > "$W/ns"
    for pp in /proc/[0-9]*; do
        pid=${pp#/proc/}
        e=$(rl "$pp/exe") || continue
        printf '%s\t%s\n' "$pid" "$e" >> "$W/exe"
        eb=${e% (deleted)}; be=${eb##*/}
        case "$be" in sh|bash|dash|zsh|ksh|ash|mksh|busybox|python*|perl|php*|ruby)
            printf '%s\t0\t%s\n%s\t1\t%s\n' "$pid" "$(rl "$pp/fd/0")" "$pid" "$(rl "$pp/fd/1")" >> "$W/fd" ;;
        esac
        case "$eb" in /tmp/*|/var/tmp/*|/dev/shm/*) printf '%s\t%s\n' "$pid" "$(rl "$pp/ns/mnt")" >> "$W/ns" ;; esac
    done
    MYNS=$(rl /proc/$$/ns/mnt)
    awk 'NR > 1 && $10 ~ /^[0-9]+$/ && $10 != "0" { print $10 }' /proc/net/tcp /proc/net/tcp6 2>/dev/null > "$W/tcpino"
    awk -F'\t' -v ME="$$" -v MINER="$MINER_RE" -v EXE="$W/exe" -v FD="$W/fd" -v INO="$W/tcpino" -v P="$W/procs" -v DEL="$W/del" -v NSF="$W/ns" -v MYNS="$MYNS" -v HIDOK="$HIDOK_RE" -v PPF="$W/pp" "$AWKLIB"'
    FILENAME == EXE { if ($2 != "") ex[$1] = $2; next }
    FILENAME == FD { fd[$1, $2] = $3; next }
    FILENAME == INO { tcp[$1] = 1; next }
    FILENAME == NSF { mns[$1] = $2; next }
    FILENAME == PPF { pc[$1] = $2; ppid[$1] = $3; next }
    {
        pid = $1; u = $2; cpu = $3; args = $4
        e = (pid in ex) ? ex[pid] : ""
        a0 = args; sub(/[ \t].*/, "", a0); b0 = a0; sub(/.*\//, "", b0)
        eb = e; sub(/ \(deleted\)$/, "", eb); be = eb; sub(/.*\//, "", be)
        low = tolower(args); flag = "-"
        what = "PID " pid " (" u ") " clip(args, 160)
        if (eb ~ /^\/(tmp|dev\/shm|var\/tmp)\// && eb !~ /^\/tmp\/(go-build|_MEI)/) { if (MYNS != "" && (pid in mns) && mns[pid] != MYNS) { print "p_tmp_ct\t컨테이너 안 임시 폴더에서 실행 중: " eb " - " what; flag = "tmpct" }
          else { print "p_tmp\t임시 폴더에서 실행 중: " eb " - " what; flag = "tmp" } }
        else if (eb ~ /^\/memfd:/ && !(eb ~ /^\/memfd:runc/ && pc[ppid[pid]] ~ /^(containerd-shim|runc|crun|conmon|containerd|dockerd)/)) { print "p_mem\t파일 없이 메모리에서 실행 중(" eb "): " what; flag = "mem" }
        else if (eb ~ /\/\.[^\/.]/ && (eb "/") !~ HIDOK) { print "p_hid\t숨은 경로(점으로 시작하는 폴더·파일)에서 실행 중: " eb " - " what; flag = "hid" }
        else if (e ~ / \(deleted\)$/ && eb !~ /^\/tmp\/go-build/) print pid "\t" eb "\t" what > DEL
        if ((" " low " ") ~ MINER || low ~ /stratum\+(tcp|ssl|tls):\/\// || (" " tolower(be) " ") ~ MINER) { print "p_miner\t채굴·봇 이름: " what (eb != "" ? " [실행 파일 " eb "]" : ""); flag = "miner" }
        if (e != "" && (args ~ /^\[(k[a-z]|migration|rcu|watchdog|cpuhp|jbd2|xfs|ext4|scsi|irq|ata|loop|nvme|events|writeback|oom|netns|mm_)[^ ]*\]$/ || b0 ~ /^(kworker|kswapd[0-9]*|ksoftirqd|kthreadd|kdevtmpfs|migration\/)/)) { print "p_fake\t커널 작업 이름으로 위장: " what " [실행 파일 " eb "]"; flag = "fake" }
        sh = (be != "" ? be : b0)
        split(args, av, " "); t2 = av[2]
        if (sh ~ /^(sh|bash|dash|zsh|ksh|ash|mksh|busybox|python[0-9.]*|perl|php[0-9.-]*|ruby)$/ && (t2 == "" || t2 ~ /^-/)) {
            f0 = fd[pid, "0"]; f1 = fd[pid, "1"]
            if (f0 ~ /^socket:\[/ && f1 ~ /^socket:\[/) { n0 = f0; gsub(/[^0-9]/, "", n0); if (n0 in tcp) { print "p_rsh\t입출력이 네트워크 연결인 셸: " what; flag = "rsh" } }
        }
        print pid "\t" u "\t" cpu "\t" (e == "" ? "-" : e) "\t" flag "\t" clip(args, 200) > P
    }' "$W/exe" "$W/fd" "$W/tcpino" "$W/ns" "$W/pp" "$W/ps" > "$W/k5"
    [ -f "$W/procs" ] || : > "$W/procs"
    # 실행 파일이 지워진 프로세스: 같은 자리에 새 파일이 있으면 업데이트 뒤 재시작 안 한 것(참고)
    if [ -s "$W/del" ]; then
        : > "$W/delupd"
        while IFS="$TAB" read -r pid p what; do
            if [ -e "$p" ]; then printf '%s\n' "$p" >> "$W/delupd"
            else printf 'p_del_sys\t실행 파일이 지워진 채 실행 중: %s - %s\n' "$p" "$what"; fi
        done < "$W/del" >> "$W/k5"
        if [ -s "$W/delupd" ]; then
            printf 'p_del_upd\t업데이트 뒤 다시 시작하지 않은 프로그램 %s개: %s\n' "$(sort -u "$W/delupd" | wc -l | tr -d ' ')" "$(sort -u "$W/delupd" | head -n 5 | tr '\n' ' ')" >> "$W/k5"
        fi
    fi
    sort -t "$TAB" -k3,3nr "$W/procs" | awk -F'\t' "$AWKLIB"'$3 >= 80 && n < 3 { n++; print "p_cpu\tCPU " $3 "%: PID " $1 " (" $2 ") " u8cut($6, 120) }' >> "$W/k5"
    { printf 'PID\t계정\tCPU%%\t실행파일\t표시\t명령줄\n'; sort -t "$TAB" -k3,3nr "$W/procs"; } | det processes.tsv
    while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k5"
    NPD=$(grep -c 'Permission denied' "$W/exe.err" 2>/dev/null)
    [ "${NPD:-0}" -gt 0 ] && note "다른 계정 프로세스 ${NPD}개는 권한 부족으로 실행 파일 위치를 보지 못했습니다(이름 검사는 했습니다)"
fi
finish

# ═════ 6. 네트워크 연결 ═══════════════════════════════════════════════════
begin 6 "네트워크 연결"
if [ -n "$R" ]; then
    SKIP="떼어 낸 디스크 점검이라 연결 상태는 볼 수 없습니다"
else
    : > "$W/net"
    if command -v ss >/dev/null 2>&1; then
        ss -tanp 2>/dev/null | awk 'NR > 1 { pid = "-"; if (match($0, /pid=[0-9]+/)) pid = substr($0, RSTART + 4, RLENGTH - 4); print $1 "\t" $4 "\t" $5 "\t" pid }' > "$W/net"
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tanp 2>/dev/null | awk '$1 ~ /^tcp/ { pid = $7; sub(/\/.*/, "", pid); if (pid !~ /^[0-9]+$/) pid = "-"; st = $6; if (st == "ESTABLISHED") st = "ESTAB"; print st "\t" $4 "\t" $5 "\t" pid }' > "$W/net"
    fi
    if [ ! -s "$W/net" ]; then
        SKIP="ss 나 netstat 가 없어 건너뜁니다"
    else
        awk -F'\t' -v P="$W/procs" -v LST="$W/listen" -v CON="$W/conn" "$AWKLIB"'
        function port(a) { sub(/.*:/, "", a); return a }
        function addr(a) { sub(/:[^:]*$/, "", a); gsub(/[\[\]]/, "", a); sub(/%.*/, "", a); return a }
        FILENAME == P { pf[$1] = $5; pa[$1] = u8cut($6, 80); next }
        FNR == 1 { pass++ }
        pass == 1 { if ($1 == "LISTEN") lport[port($2)] = 1; next }
        {
            st = $1; pid = $4; prog = (pid in pa) ? pa[pid] : "-"; sus = (pf[pid] ~ /^(tmp|mem|miner|fake|rsh)$/)
            if (st == "LISTEN") { print port($2) "\t" addr($2) "\t" pid "\t" prog > LST
                if (sus) print "n_listen\t포트 " port($2) " 을 연 프로그램: PID " pid " " prog }
            else if (st ~ /^ESTAB/) { ra = addr($3); rp = port($3)
                if (!pub(ra)) next
                print ra ":" rp "\t" port($2) "\t" pid "\t" prog > CON; np++; if (!(ra in c)) nr++; c[ra]++; cp[ra] = prog
                if (!(port($2) in lport) && index(",3333,4444,5555,6666,7777,14433,14444,45560,45700,", "," rp ",")) print (sus ? "n_pool_bad" : "n_pool") "\t" ra ":" rp " 로 연결: PID " pid " " prog
            }
        }
        END { if (np) { s = ""; k = 0; for (ip in c) { if (k++ < 5) s = s (s != "" ? ", " : "") ip "(" c[ip] "개, " u8cut(cp[ip], 40) ")" }
                print "n_pub\t인터넷 주소와 맺은 연결 " np "개(상대 IP " nr "개). 예: " s } }' "$W/procs" "$W/net" "$W/net" > "$W/k6"
        [ -f "$W/listen" ] || : > "$W/listen"; [ -f "$W/conn" ] || : > "$W/conn"
        { printf '포트\t주소\tPID\t프로그램\n'; sort -u "$W/listen"; } | det listen.tsv
        { printf '상대\t내 포트\tPID\t프로그램\n'; cat "$W/conn"; } | det connections.tsv
        while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k6"
        [ "$ISROOT" != 1 ] && note "root 가 아니라 다른 계정 프로그램의 연결은 어느 프로그램인지 보지 못했습니다"
    fi
fi
finish

# ═════ 7. 웹셸 ═══════════════════════════════════════════════════════════
begin 7 "웹셸(웹 루트의 수상한 스크립트)"
{
    for d in /var/www /usr/share/nginx/html /srv/www /srv/http /usr/local/apache2/htdocs /usr/local/apache/htdocs /usr/local/nginx/html; do
        printf '%s\n' "$R$d"
    done
    for d in "$R"/var/lib/tomcat*/webapps "$R"/usr/share/tomcat*/webapps "$R"/opt/tomcat*/webapps \
             "$R"/home/*/public_html "$R"/www/wwwroot; do printf '%s\n' "$d"; done         # cPanel, BT(宝塔) 패널
    # nginx 의 include 를 두 단계까지 따라간다(설정에 적힌 경로 패턴만 펼침)
    for f in "$R/etc/nginx/nginx.conf" "$R/usr/local/nginx/conf/nginx.conf" "$R/www/server/nginx/conf/nginx.conf"; do printf '%s\n' "$f"; done > "$W/ngx0"
    for lv in 0 1; do
        while IFS= read -r f; do
            f=$(inroot "$f"); okf "$f" || continue
            case "$f" in "$R"/etc/nginx/*) nb="$R/etc/nginx" ;; *) nb=$(dirname "$f") ;; esac
            rdc "$f" | awk '$1 == "include" { v = $2; gsub(/[;"\047]/, "", v); print v }' | while IFS= read -r inc; do
                case "$inc" in /*) pat="$R$inc" ;; *) pat="$nb/$inc" ;; esac
                for g in $pat; do [ -f "$g" ] && printf '%s\n' "$g"; done
            done
        done < "$W/ngx$lv" | sort -u | head -n 200 > "$W/ngx$((lv + 1))"
    done
    for f in "$R"/etc/nginx/nginx.conf "$R"/etc/nginx/conf.d/*.conf "$R"/etc/nginx/sites-enabled/* $(cat "$W/ngx1" "$W/ngx2") \
             "$R"/etc/httpd/conf/httpd.conf "$R"/etc/httpd/conf.d/*.conf "$R"/etc/apache2/apache2.conf "$R"/etc/apache2/sites-enabled/* \
             "$R"/etc/apache2/conf/httpd.conf "$R"/etc/apache2/conf.d/*.conf "$R"/usr/local/apache/conf/httpd.conf "$R"/usr/local/apache/conf/includes/*.conf \
             "$R"/www/server/panel/vhost/nginx/*.conf "$R"/www/server/panel/vhost/apache/*.conf; do
        f=$(inroot "$f"); okf "$f" || continue
        rdc "$f" | grep -iE '^[[:space:]]*(root|documentroot|alias)[[:space:]]' 2>/dev/null
    done | awk '{ v = (tolower($1) == "alias") ? $3 : $2; gsub(/[;"\047]/, "", v); if (v ~ /^\//) print v }' | while IFS= read -r d; do
        printf '%s\n' "$R$d"
    done
    find "$R/opt" "$R/usr/local" "$R/home" "$R/app" "$R/apps" "$R/data" "$R/u01" "$R/srv" -xdev -maxdepth 4 -type d -name webapps ! -path '*[[:cntrl:]]*' 2>/dev/null | head -n 20
} | while IFS= read -r d; do
    d=$(inroot "$d"); [ -d "$d" ] && printf '%s\n' "$d"          # 웹 루트가 링크(/var/www → /data/www)여도 따라간다
done | sort -u | awk 'p == "" || index($0, p "/") != 1 { print; p = $0 }' > "$W/webroots"
while IFS= read -r d; do
    find "$d/" -xdev -maxdepth 12 -type f \( -name '*.php' -o -name '*.php[0-9]' -o -name '*.phtml' -o -name '*.phar' -o -name '*.jsp' -o -name '*.jspx' \
        -o -name '*.jspf' -o -name '*.asp' -o -name '*.aspx' -o -name '*.ashx' -o -name '*.cgi' -o -name '*.pl' -o -name '*.sh' -o -name '.htaccess' -o -name '.user.ini' \) \
        \( -mtime -"$DAYS" -o -ctime -"$DAYS" \) -size -3000k ! -path '*[[:cntrl:]]*' -exec stat -c '%Y|%s|%n' {} + 2>/dev/null
done < "$W/webroots" | head -n 5000 > "$W/webstat"
# 확실한 웹셸 모양(위험 규칙)은 바뀐 시각과 상관없이 웹 루트 전체에서 본다(개수 3만·크기 3MB 상한)
WALLMAX=30000
while IFS= read -r d; do
    find "$d/" -xdev -maxdepth 12 -type f \( -name '*.php' -o -name '*.php[0-9]' -o -name '*.phtml' -o -name '*.phar' -o -name '*.jsp' -o -name '*.jspx' \
        -o -name '*.jspf' -o -name '*.asp' -o -name '*.aspx' -o -name '*.ashx' -o -name '*.cgi' -o -name '*.pl' -o -name '.htaccess' -o -name '.user.ini' \) \
        -size -3000k ! -path '*[[:cntrl:]]*' -exec stat -c '%Y|%s|%n' {} + 2>/dev/null
done < "$W/webroots" | head -n "$WALLMAX" > "$W/weball"
cut -d'|' -f3- "$W/weball" > "$W/allfiles"
# 이름에 줄바꿈·제어문자가 든 파일·폴더: 목록에서 빼고(이름으로 명령 옵션을 끼워 넣지 못하게) 개수만 센다
NCTL=0
while IFS= read -r d; do
    find "$d/" -xdev -maxdepth 12 -name '*[[:cntrl:]]*' -exec sh -c 'echo "$#"' sh {} + 2>/dev/null
done < "$W/webroots" > "$W/ctl"
NCTL=$(awk '{ s += $1 } END { print s + 0 }' "$W/ctl")
cut -d'|' -f3- "$W/webstat" > "$W/webfiles"
NWF=$(wc -l < "$W/webfiles" | tr -d ' ')
if [ ! -s "$W/webroots" ]; then
    note "웹 루트(nginx, apache, tomcat 의 흔한 자리와 설정)를 찾지 못했습니다"
else
    # 목록의 각 이름은 '/' 로 시작하고 줄바꿈이 없다. 패턴은 -e 로, 이름 앞에는 -- 를 두어 옵션으로 읽히지 않게 한다.
    xg() { [ -s "$2" ] || return 0; grep '^/' "$2" | sed 's#[^A-Za-z0-9._/-]#\\&#g' | xargs $TMOW grep $GREPD -lE -e "$1" -- 2>/dev/null; }
    WS_HARD='(^|[^A-Za-z0-9_>:$])(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)[[:space:]]*\([[:space:]]*@?[[:space:]]*(\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|stripslashes[[:space:]]*\([[:space:]]*\$_|base64_decode[[:space:]]*\([[:space:]]*\$_)|(^|[^A-Za-z0-9_>:$])eval[[:space:]]*\([[:space:]]*@?[[:space:]]*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|rawurldecode|hex2bin)[[:space:]]*\(|\$_(GET|POST|REQUEST|COOKIE)\[[^]]*\][[:space:]]*\(|Runtime\.getRuntime\(\)\.exec\([[:space:]]*request\.getParameter|(eval|Execute|ExecuteGlobal)[[:space:]]*\(?[[:space:]]*Request[.(]|`[[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|(AddType|AddHandler)[^#]*php[^#]*\.(jpe?g|png|gif|txt|ico|bmp)|auto_prepend_file[[:space:]]*=[^;]*\.(jpe?g|png|gif|txt|ico|bmp)'
    xg "$WS_HARD" "$W/allfiles" > "$W/w_hard"
    xg 'c99shell|r57shell|b374k|FilesMan|Behinder|rebeyond|AntSword' "$W/webfiles" > "$W/w_mark"
    grep -E '\.(jsp|jspx|jspf)$' "$W/allfiles" > "$W/wj"
    xg 'Runtime\.getRuntime\(\)\.exec|new[[:space:]]+ProcessBuilder|defineClass' "$W/wj" > "$W/wj1"
    xg 'request\.(getParameter|getHeader|getInputStream|getReader|getQueryString)' "$W/wj1" > "$W/w_two_j"
    awk -F'|' '$2 < 20480 { p = $3; for (i = 4; i <= NF; i++) p = p "|" $i; print p }' "$W/webstat" | grep -E '\.(php[0-9]?|phtml|phar)$' > "$W/wp"
    xg '(^|[^A-Za-z0-9_>:$])(system|shell_exec|passthru|proc_open|popen|pcntl_exec|eval|assert)[[:space:]]*\(|(^|[^A-Za-z0-9_>:])\$[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(' "$W/wp" > "$W/wp1"
    xg '\$_(GET|POST|REQUEST|COOKIE)' "$W/wp1" > "$W/wp2"
    # 아주 작은 파일(2KB 미만)이면 웹셸 한 줄짜리 모양이라 위험, 그 밖은 주의
    awk -F'|' -v DIR="$W" 'BEGIN { while ((getline l < (DIR "/wp2")) > 0) h[l] = 1 }
        { p = $3; for (i = 4; i <= NF; i++) p = p "|" $i; if (p in h) print p > (DIR "/" ($2 < 2048 ? "w_two_small" : "w_two_p")) }' "$W/webstat"
    : >> "$W/w_two_small"; : >> "$W/w_two_p"
    grep -iE '/(upload|uploads|upfile|upfiles|attach|attachment|attachments|images|img)/' "$W/webfiles" | grep -vE '/\.(htaccess|user\.ini)$|/(vendor|node_modules)/' > "$W/wu0"
    xg 'Silence is golden' "$W/wu0" > "$W/wu_ok"
    if [ -s "$W/wu_ok" ]; then grep -vxF -f "$W/wu_ok" "$W/wu0" > "$W/w_upload"; else cp "$W/wu0" "$W/w_upload"; fi
    grep -E '/\.[^/]+$' "$W/webfiles" | grep -vE '/\.(htaccess|user\.ini)$|/(vendor|node_modules)/' > "$W/w_hidden"
    [ "$(wc -l < "$W/allfiles" | tr -d ' ')" -ge "$WALLMAX" ] && note "웹 루트 스크립트가 많아 ${WALLMAX}개까지만 웹셸 모양을 보았습니다"
    # 오래된 파일이라도 위험 모양이면 표에 넣는다
    awk -F'|' -v DIR="$W" 'BEGIN { while ((getline l < (DIR "/w_hard")) > 0) h[l] = 1; while ((getline l < (DIR "/w_two_j")) > 0) h[l] = 1
            while ((getline l < (DIR "/webstat")) > 0) { split(l, a, "|"); q = l; sub(/^[^|]*\|[^|]*\|/, "", q); seen[q] = 1 } }
        { p = $0; sub(/^[^|]*\|[^|]*\|/, "", p); if ((p in h) && !(p in seen)) print }' "$W/weball" >> "$W/webstat"
    # 등급 매기기(한 파일은 가장 높은 것 하나만)
    awk -F'|' -v TZ="$TZS" -v DIR="$W" -v RP="$R" "$AWKLIB"'
    BEGIN { n = split("w_hard w_two_j w_two_small w_two_p w_mark w_upload w_hidden", K, " ")
        for (i = 1; i <= n; i++) { f = DIR "/" K[i]; while ((getline l < f) > 0) if (!(l in g)) g[l] = K[i]; close(f) } }
    { p = $3; for (i = 4; i <= NF; i++) p = p "|" $i
      k = (p in g) ? g[p] : "-"; d = p; if (RP != "" && index(d, RP) == 1) d = substr(d, length(RP) + 1)
      print k "\t" fmt($1 + TZ) "\t" d }' "$W/webstat" > "$W/webgraded"
    { printf '판정\t바뀐시각\t파일\n'; sort -t "$TAB" -k1,1r -k2,2r "$W/webgraded"; } | det webfiles.tsv
    for k in w_hard w_two_j w_two_small w_two_p w_mark w_upload w_hidden; do
        awk -F'\t' -v k="$k" '$1 == k' "$W/webgraded" | sort -t "$TAB" -k2,2r > "$W/wk"
        head -n 10 "$W/wk" | while IFS="$TAB" read -r kk t f; do addk "$k" "$f (바뀐 시각 $t)"; done
        n=$(wc -l < "$W/wk" | tr -d ' ')
        [ "$n" -gt 10 ] && addk "$k" "같은 모양의 파일 $((n - 10))개 더(전체: details/webfiles.tsv)"
    done
    [ "$NCTL" -gt 0 ] && addk w_ctrl "웹 루트에 이름에 줄바꿈·제어문자가 든 파일·폴더 ${NCTL}개(이름은 적지 않음, find 웹루트 -name '*[[:cntrl:]]*' 로 확인)"
    [ "$NWF" -gt 0 ] && addk w_recent "웹 루트 $(wc -l < "$W/webroots" | tr -d ' ')곳에서 최근 ${DAYS}일 안에 바뀐 스크립트 파일 ${NWF}개$( [ "$NWF" -ge 5000 ] && printf '(5000개에서 멈춤)')"
fi
finish

# ═════ 8. 흔적 지우기 ═════════════════════════════════════════════════════
begin 8 "흔적 지우기(명령 기록·로그)"
HNP=0; : > "$W/k8"; : > "$W/rcfiles"
while IFS= read -r h; do
    hd="$R$h"; [ "$h" = / ] && hd="$R"
    [ -x "$hd/" ] || { HNP=$((HNP + 1)); continue; }
    for f in .bash_history .zsh_history .sh_history .ash_history .history; do
        p="$hd/$f"
        [ -L "$p" ] || continue
        tg=$(ls -ln "$p" 2>/dev/null | sed 's/.* -> //')
        [ "$tg" = /dev/null ] && printf 'h_null\t명령 기록 파일이 /dev/null 로 연결됨: %s\n' "$(disp "$p")" >> "$W/k8"
    done
    for f in .bashrc .bash_profile .bash_login .profile .zshrc .zprofile; do printf '%s\n' "$hd/$f" >> "$W/rcfiles"; done
done < "$W/homes"
for f in "$R/etc/profile" "$R"/etc/profile.d/* "$R/etc/bashrc" "$R/etc/bash.bashrc" "$R/etc/zshrc"; do printf '%s\n' "$f"; done >> "$W/rcfiles"
while IFS= read -r f; do
    { [ -f "$f" ] && [ -r "$f" ]; } || continue
    case "$f" in "$R"/etc/*) ;; *) [ -L "$f" ] && continue ;; esac   # 홈 아래 파일은 링크면 읽지 않는다
    rdc "$f" | grep -nE '(^|[^A-Za-z_])(unset[[:space:]]+HISTFILE|HISTFILE=[[:space:]]*(/dev/null|$|;)|HISTSIZE=0([^0-9]|$)|HISTFILESIZE=0([^0-9]|$)|set[[:space:]]+\+o[[:space:]]+history)' 2>/dev/null | head -n 3 | \
        SQF="$(disp "$f")" awk 'BEGIN { f = ENVIRON["SQF"] } { print "h_var\t" f " 줄 " $0 }'
done < "$W/rcfiles" >> "$W/k8"
[ "$HNP" -gt 0 ] && note "다른 계정 홈 폴더 ${HNP}곳을 권한 부족으로 보지 못했습니다"
JOURNAL=0
if [ -d "$R/var/log/journal" ] || { [ -z "$R" ] && [ -d /run/log/journal ]; }; then JOURNAL=1; fi
rotated() { ls -d "$1".[0-9]* "$1"-[0-9]* 2>/dev/null | head -n 1; }
WT="$R/var/log/wtmp"
ISBB=0                                                    # Alpine·busybox 는 wtmp 를 기본으로 남기지 않는다
[ -e "$R/etc/alpine-release" ] && ISBB=1
case "$(ls -ln "$R/bin/sh" 2>/dev/null)" in *'-> /bin/busybox'|*'-> busybox') ISBB=1 ;; esac
if [ ! -e "$WT" ] && [ ! -e "$R/var/lib/wtmpdb/wtmp.db" ] && [ "$ISBB" = 0 ]; then printf 'log_missing\t/var/log/wtmp 가 없습니다(로그인 기록)\n' >> "$W/k8"
elif [ -e "$WT" ] && [ ! -s "$WT" ] && [ -z "$(rotated "$WT")" ]; then printf 'log_empty\t/var/log/wtmp 가 비어 있고 이전 사본도 없습니다(바뀐 시각 %s)\n' "$(mtime_of "$WT")" >> "$W/k8"; fi
AL=""; for f in "$R/var/log/secure" "$R/var/log/auth.log"; do [ -e "$f" ] && AL=$f; done
if [ -z "$AL" ]; then
    [ "$JOURNAL" = 1 ] || [ -s "$R/var/log/messages" ] || printf 'log_missing\t/var/log/secure, /var/log/auth.log 가 모두 없고 journald 저장소와 /var/log/messages 도 없습니다\n' >> "$W/k8"
elif [ ! -s "$AL" ] && [ -z "$(rotated "$AL")" ]; then
    printf 'log_empty\t%s 가 비어 있고 이전 사본도 없습니다(바뀐 시각 %s)\n' "$(disp "$AL")" "$(mtime_of "$AL")" >> "$W/k8"
fi
while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k8"
finish

# ═════ 9. 시스템 실행 파일 바꿔치기 ═══════════════════════════════════════
begin 9 "시스템 실행 파일 바꿔치기"
for d in /usr/bin /usr/sbin /bin /sbin; do
    [ -L "$R$d" ] && continue
    [ -d "$R$d" ] && printf '%s\n' "$R$d"
done > "$W/bindirs"
while IFS= read -r d; do
    find "$d" -xdev -maxdepth 1 -type f -ctime -"$DAYS" ! -path '*[[:cntrl:]]*' -exec stat -c '%Z|%n' {} + 2>/dev/null
done < "$W/bindirs" | sort -t'|' -k1,1nr > "$W/sysbin"
NSB=$(wc -l < "$W/sysbin" | tr -d ' ')
: > "$W/sb"
if [ "$NSB" -gt 0 ]; then
    if [ -z "$PKG" ]; then
        [ -n "$PKGNOTE" ] && note "$PKGNOTE"
        awk -F'|' -v TZ="$TZS" -v RP="$R" "$AWKLIB"'{ p = $2; if (RP != "") p = substr(p, length(RP) + 1); print fmt($1 + TZ) "\t" p "\t-\t검증 못 함" }' "$W/sysbin" > "$W/sb"
        addk b_nocheck "최근 ${DAYS}일 안에 바뀐 시스템 명령 파일 ${NSB}개(패키지 검증 도구 없음): $(head -n 5 "$W/sysbin" | cut -d'|' -f2- | while IFS= read -r f; do printf '%s ' "$(disp "$f")"; done)"
    else
        head -n 30 "$W/sysbin" | while IFS='|' read -r ct f; do
            i=$(disp "$f"); o=$(pkgowner "$i")
            printf '%s\t%s\t%s\n' "$ct" "$i" "${o:--}"
        done > "$W/sbown"
        awk -F'\t' '$3 != "-" { print $3 }' "$W/sbown" | sort -u | grep -E '^[A-Za-z0-9._+:~][A-Za-z0-9._+:~-]*$' > "$W/sbpkgs"
        : > "$W/sbver"
        [ -s "$W/sbpkgs" ] && pkgverify $(cat "$W/sbpkgs") > "$W/sbver"
        awk -v TZ="$TZS" -v VER="$W/sbver" "$AWKLIB"'
        BEGIN { while ((getline l < VER) > 0) { n = split(l, a, " "); if (n >= 2) v[a[n]] = a[1] } }
        { split($0, x, "\t"); p = x[2]; if (p ~ /^\/usr\//) alt = substr(p, 5); else alt = "/usr" p
          fl = (p in v) ? v[p] : ((alt in v) ? v[alt] : "")
          if (x[3] == "-") st = "패키지에 없음"; else if (substr(fl, 3, 1) == "5") st = "다름"; else if (substr(fl, 3, 1) == "?") st = "검증 못 함"; else st = "같음"
          print fmt(x[1] + TZ) "\t" p "\t" x[3] "\t" st }' "$W/sbown" > "$W/sb"
        # 다른 파일 중 실행 파일(ELF)만 위험, 스크립트·텍스트(pip 업그레이드 등이 덮어씀)는 주의
        awk -F'\t' '$4 == "다름" { print $2 "\t" $3 "\t" $1 }' "$W/sb" | while IFS="$TAB" read -r p pk t; do
            f=$(inroot "$R$p")
            if [ "$($TMO head -c 4 "$f" 2>/dev/null | tail -c 3)" = ELF ]; then k=b_diff; ty="실행 파일"
            elif [ "$($TMO head -c 2 "$f" 2>/dev/null)" = '#!' ]; then k=b_diff_text; ty="스크립트"
            else k=b_diff_text; ty="실행 파일 아님"; fi
            printf '%s\t패키지 원본과 다른 시스템 명령(%s): %s (패키지 %s, 바뀐 시각 %s)\n' "$k" "$ty" "$p" "$pk" "$t"
        done > "$W/k9"
        same=$(awk -F'\t' '$4 == "같음"' "$W/sb" | wc -l | tr -d ' ')
        nopkg=$(awk -F'\t' '$4 == "패키지에 없음"' "$W/sb" | wc -l | tr -d ' ')
        unk=$(awk -F'\t' '$4 == "검증 못 함"' "$W/sb" | wc -l | tr -d ' ')
        [ "$same" -gt 0 ] && printf 'b_same\t최근 바뀐 시스템 명령 %s개는 패키지 원본과 같습니다(업데이트로 바뀐 것). 예: %s\n' "$same" "$(awk -F'\t' '$4 == "같음" { printf "%s ", $2 }' "$W/sb" | ucut 200)" >> "$W/k9"
        [ "$nopkg" -gt 0 ] && printf 'b_nopkg\t최근 생긴, 패키지에 없는 시스템 명령 폴더의 파일 %s개: %s\n' "$nopkg" "$(awk -F'\t' '$4 == "패키지에 없음" { printf "%s ", $2 }' "$W/sb" | ucut 300)" >> "$W/k9"
        [ "$unk" -gt 0 ] && note "${unk}개는 읽기 권한이 없어 원본과 비교하지 못했습니다"
        [ "$NSB" -gt 30 ] && note "최근 바뀐 ${NSB}개 중 가장 최근 30개만 패키지와 비교했습니다(전체 목록: details/system_binaries.tsv)"
        while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k9"
        awk -F'|' -v TZ="$TZS" -v RP="$R" "$AWKLIB"'NR > 30 { p = $2; if (RP != "") p = substr(p, length(RP) + 1); print fmt($1 + TZ) "\t" p "\t-\t비교 안 함" }' "$W/sysbin" >> "$W/sb"
    fi
fi
{ printf '바뀐시각(ctime)\t파일\t패키지\t패키지와 비교\n'; cat "$W/sb"; } | det system_binaries.tsv
finish

# ═════ 10. 웹 접근 로그(선택) ═════════════════════════════════════════════
begin 10 "웹 접근 로그 대량 조회(선택)"
if [ "$NWEB" -eq 0 ]; then
    SKIP="--web-log 로 접근 로그 파일을 주면 대량 조회(남의 정보 긁어 가기) 흔적을 분석합니다"
else
    printf '%s' "$WEBLOGS" | while IFS= read -r lg; do
        [ -n "$lg" ] || continue
        if [ -f "$lg" ] && [ -r "$lg" ]; then catlog "$lg"; else printf '%s\n' "$lg" >> "$W/weblog_bad"; fi
    done | awk -v O="$W" -v MIN=200 '
    BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) M[mn[i]] = sprintf("%02d", i)
        ns = split("page size limit offset sort order lang _ t ts v ver callback nocache rnd dir", sk, " "); for (i = 1; i <= ns; i++) skip[sk[i]] = 1 }
    {
        if (!match($0, /\[[0-3][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) { bad++; next }
        ts = substr($0, RSTART + 1, 20); t = substr(ts, 8, 4) "-" M[substr(ts, 4, 3)] "-" substr(ts, 1, 2) " " substr(ts, 13, 5)
        ip = $1
        if (!match($0, /"[A-Z]+ [^ "]+/)) { bad++; next }
        split(substr($0, RSTART + 1, RLENGTH - 1), r, " "); meth = r[1]; url = r[2]
        rest = substr($0, RSTART + RLENGTH); sub(/^[^"]*"[ ]*/, "", rest); split(rest, sc, " "); code = sc[1]
        n++; IPN[ip]++; if (!(ip in IPF)) IPF[ip] = t; IPL[ip] = t
        q = ""; path = url; if ((qi = index(url, "?")) > 0) { path = substr(url, 1, qi - 1); q = substr(url, qi + 1) }
        np = split(path, seg, "/"); ep = ""; nid = 0
        for (i = 2; i <= np; i++) { sg = seg[i]
            if (sg ~ /^[0-9][0-9][0-9]+$/) { nid++; ids[nid] = "p" i "=" sg; sg = "{n}" }
            else if (length(sg) >= 16 && sg ~ /^[0-9A-Fa-f-]+$/) { nid++; ids[nid] = "p" i "=" sg; sg = "{id}" }
            ep = ep "/" sg }
        if (ep == "") ep = "/"
        ep = meth " " ep; pn = ""
        if (q != "") { nq = split(q, kv, "&")
            for (i = 1; i <= nq; i++) { k = kv[i]; v = ""; if ((e = index(k, "=")) > 0) { v = substr(k, e + 1); k = substr(k, 1, e - 1) }
                if (v == "" || (tolower(k) in skip)) continue
                nid++; ids[nid] = k "=" v
                if (index("," pn ",", "," k ",") == 0 && length(pn) < 60) pn = (pn == "" ? k : pn "," k) } }
        k2 = ep "\t" ip; EIN[k2]++; if (code ~ /^2/) EIO[k2]++; if (!(k2 in EIF)) EIF[k2] = t; EIL[k2] = t; if (pn != "") EIP[k2] = pn
        for (i = 1; i <= nid; i++) { kk = k2 SUBSEP ids[i]; if (!(kk in SEEN)) { if (nseen < 3000000) { SEEN[kk] = 1; nseen++; EID[k2]++ } else full = 1 } }
    }
    END {
        for (ip in IPN) print IPN[ip] "\t" ip "\t" IPF[ip] "\t" IPL[ip] > (O "/wip")
        for (k in EID) { split(k, z, "\t"); d = EID[k]
            if (d > m1[z[1]]) { m2[z[1]] = m1[z[1]]; m1[z[1]] = d; top[z[1]] = z[2] } else if (d > m2[z[1]]) m2[z[1]] = d
            print d "\t" EIN[k] "\t" (EIO[k] + 0) "\t" z[2] "\t" z[1] "\t" (k in EIP ? EIP[k] : "-") "\t" EIF[k] "\t" EIL[k] > (O "/wenum") }
        for (e in m1) if (m1[e] >= MIN && m1[e] >= 10 * m2[e]) { k = e "\t" top[e]
            print "web_enum\t" top[e] " 가 " e " 에서 서로 다른 식별값 " m1[e] "개 조회(요청 " EIN[k] "번, 성공 " (EIO[k] + 0) "번, 파라미터 " (k in EIP ? EIP[k] : "경로 번호") ", " EIF[k] " ~ " EIL[k] ", 다른 IP 최대 " (m2[e] + 0) "개)" }
        print "WTOT\t" (n + 0) "\t" (bad + 0) "\t" (full + 0) }' > "$W/k10"
    [ -f "$W/wip" ] || : > "$W/wip"; [ -f "$W/wenum" ] || : > "$W/wenum"
    sort -t "$TAB" -k1,1nr "$W/wip" > "$W/wip.s"
    { printf '요청\tIP\t처음\t마지막\n'; head -n 1000 "$W/wip.s"; } | det weblog_ip.tsv
    { printf '서로다른식별값\t요청\t성공\tIP\t엔드포인트\t파라미터\t처음\t마지막\n'; sort -t "$TAB" -k1,1nr "$W/wenum" | head -n 1000; } | det weblog_enum.tsv
    WT10=$(awk -F'\t' '$1 == "WTOT" { print $2 }' "$W/k10"); WB10=$(awk -F'\t' '$1 == "WTOT" { print $3 }' "$W/k10")
    grep -v '^WTOT' "$W/k10" | head -n 10 > "$W/k10b"
    if [ "${WT10:-0}" -gt 0 ]; then
        printf 'web_top\t접근 로그 %s줄, 출발지 IP %s개. 요청 상위: %s\n' "$WT10" "$(wc -l < "$W/wip.s" | tr -d ' ')" \
            "$(head -n 5 "$W/wip.s" | awk -F'\t' '{ printf "%s%s(%s번)", (NR > 1 ? ", " : ""), $2, $1 }')" >> "$W/k10b"
    fi
    while IFS="$TAB" read -r k s; do addk "$k" "$s"; done < "$W/k10b"
    [ -s "$W/weblog_bad" ] && note "읽지 못한 로그 파일 $(wc -l < "$W/weblog_bad" | tr -d ' ')개"
    [ "$(awk -F'\t' '$1 == "WTOT" { print $4 }' "$W/k10")" = 1 ] && note "서로 다른 식별값이 너무 많아 300만 개에서 세기를 멈췄습니다(개수는 그보다 많을 수 있음)"
    [ "${WB10:-0}" -gt 0 ] && note "형식이 달라 읽지 못한 줄 ${WB10}개(combined/common 형식만 읽습니다)"
fi
finish

# ═════ 결과 정리 ════════════════════════════════════════════════════════
NR_=$(awk -F'\t' '$1 == "위험"' "$FND" | wc -l | tr -d ' ')
NC_=$(awk -F'\t' '$1 == "주의"' "$FND" | wc -l | tr -d ' ')
NI_=$(awk -F'\t' '$1 == "참고"' "$FND" | wc -l | tr -d ' ')
CHASSIS=""
if [ -n "$R" ]; then
    okf "$R/etc/machine-info" && CHASSIS=$(rdc "$R/etc/machine-info" 65536 | awk -F= '$1 == "CHASSIS" { gsub(/"/, "", $2); print $2; exit }')
else
    CHASSIS=$($TMO hostnamectl chassis 2>/dev/null) || CHASSIS=""
    [ -n "$CHASSIS" ] || CHASSIS=$($TMO hostnamectl status 2>/dev/null | awk -F': *' '/Chassis/ { split($2, a, " "); print a[1]; exit }')
fi
case "$CHASSIS" in laptop|desktop|convertible|tablet|handset) MACH="컴퓨터" ;; *) MACH="서버" ;; esac
if [ "$NR_" -gt 0 ]; then
    CONC="침해 흔적으로 보이는 항목이 있습니다. ${MACH}를 끄거나 파일을 지우지 마세요(원인 조사에 필요한 증거가 사라집니다). 전문 조사를 권합니다."; CC=$CR
elif [ "$NC_" -gt 0 ]; then
    CONC="바로 침해라고 단정할 수는 없지만 확인이 필요한 항목이 있습니다."; CC=$CY
else
    CONC="흔히 보이는 침해 흔적은 찾지 못했습니다."; CC=$CK
fi
CLOSE1="SELQ 침해사고 원인분석은 어디로 들어와 언제 무엇을 했는지 근거 로그와 함께 밝히고, 다시 들어오지 못하게 막는 조치까지 안내합니다."
CLOSE2="문의: https://selap.co.kr/support/inquiry/"
CLOSE3="이 점검 결과는 SELap 으로 전송되지 않았습니다. 결과는 이 서버의 결과 폴더에만 있습니다."
CLOSE4="점검 항목은 계속 보강됩니다. 가끔 최신 판을 받아 다시 점검하세요: https://selap.co.kr/support/self-check/"
T1=$(date +%s); ELAPSED=$((T1 - T0))
WHEN=$(date '+%Y-%m-%d %H:%M')
# 등급 순서: 위험 → 주의 → 참고 (같은 등급은 항목 순서)
awk -F'\t' '{ o = ($1 == "위험") ? 1 : ($1 == "주의") ? 2 : 3; print o "\t" sprintf("%02d", $2) "\t" sprintf("%05d", NR) "\t" $0 }' "$FND" | sort | cut -f4- > "$W/sorted"

# 터미널 종합
printf '\n%s%s%s\n' "$CB" "$LINE" "$CN"
printf '  종합: %s위험 %s%s · %s주의 %s%s · 참고 %s   (걸린 시간 %s초)\n' "$CR" "$NR_" "$CN" "$CY" "$NC_" "$CN" "$NI_" "$ELAPSED"
printf '  %s%s%s\n' "$CC" "$CONC" "$CN"
if [ $((NR_ + NC_)) -gt 0 ]; then
    printf '\n'
    awk -F'\t' '$1 != "참고"' "$W/sorted" | head -n 15 | while IFS="$TAB" read -r lv no s why how; do
        case "$lv" in 위험) c=$CR ;; *) c=$CY ;; esac
        printf '  %s[%s]%s (%s) %s\n' "$c" "$lv" "$CN" "$no" "$(printf '%s' "$s" | ucut 220)"
    done
    [ $((NR_ + NC_)) -gt 15 ] && printf '  ... 나머지는 report.html 에서 보세요.\n'
fi
printf '\n  %s\n  %s\n  %s\n  %s\n  %s\n' "$LIMIT" "$CLOSE1" "$CLOSE2" "$CLOSE4" "$CLOSE3"
printf '  결과: %s/report.html (브라우저로 여세요), report.txt, details/\n' "$SHOWOUT"
printf '%s%s%s\n' "$CB" "$LINE" "$CN"

# report.txt
{
    printf 'SELQ 침해 흔적 자가 점검 %s\n' "$VER"
    printf '대상: %s (%s)   점검 시각: %s   기간: 최근 %s일   실행 계정: %s\n\n' "$HOST" "$MODE" "$WHEN" "$DAYS" "$( [ "$ISROOT" = 1 ] && echo root || echo '일반 계정(일부 권한 부족)')"
    printf '종합: 위험 %s · 주의 %s · 참고 %s\n%s\n%s\n\n' "$NR_" "$NC_" "$NI_" "$CONC" "$LIMIT"
    printf '[점검 항목]\n'
    awk -F'\t' '{ printf "%2d. %s - %s%s\n", $1, $2, $3, ($4 != "-" ? " (" $4 ")" : "") }' "$W/status.tsv"
    printf '\n[찾은 것]\n'
    awk -F'\t' '{ printf "\n[%s] (%s) %s\n  왜 중요한가: %s\n  어떻게 확인하나: %s\n", $1, $2, $3, $4, $5 }' "$W/sorted"
    printf '\n%s\n%s\n%s\n%s\n' "$CLOSE1" "$CLOSE2" "$CLOSE4" "$CLOSE3"
} > "$OUT/report.txt"

# report.html (한 파일, 외부 자원 없음)
awk -F'\t' -v ST="$W/status.tsv" -v HOST="$HOST" -v MODE="$MODE" -v WHEN="$WHEN" -v DAYS="$DAYS" -v VER="$VER" \
    -v NR_="$NR_" -v NC_="$NC_" -v NI_="$NI_" -v CONC="$CONC" -v LIM="$LIMIT" -v C1="$CLOSE1" -v C3="$CLOSE3" -v C4="$CLOSE4" -v ROOTOK="$ISROOT" '
function h(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); return s }
function cls(lv) { return (lv == "위험") ? "r" : (lv == "주의") ? "y" : "g" }
BEGIN {
    print "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    print "<title>SELQ 침해 흔적 자가 점검 - " h(HOST) "</title><style>"
    print ":root{--bg:#1c1f23;--panel:#24282e;--line:#363c44;--fg:#e3e6ea;--mut:#9aa3ad;--acc:#9ebfe6;--r:#d64541;--y:#d6a21e;--g:#8b949e;--k:#3fa86b}"
    print "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,\"Segoe UI\",\"Malgun Gothic\",\"Apple SD Gothic Neo\",\"Noto Sans KR\",sans-serif}"
    print ".wrap{max-width:1000px;margin:0 auto;padding:24px 16px 48px}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px;color:var(--acc)}"
    print ".banner{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--acc);border-radius:6px;padding:18px 20px}.sub{color:var(--mut);font-size:13px}"
    print ".tiles{display:flex;gap:12px;margin:18px 0;flex-wrap:wrap}.tile{flex:1;min-width:120px;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px 16px}"
    print ".tile b{display:block;font-size:28px}.tile.r b{color:var(--r)}.tile.y b{color:var(--y)}.tile.g b{color:var(--g)}"
    print ".conc{padding:14px 18px;border-radius:6px;border:1px solid var(--line);background:var(--panel);font-weight:600}.conc.r{border-left:5px solid var(--r)}.conc.y{border-left:5px solid var(--y)}.conc.k{border-left:5px solid var(--k)}"
    print "table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line)}td,th{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:14px}th{color:var(--mut);font-weight:600}"
    print ".lv{display:inline-block;min-width:44px;text-align:center;border-radius:4px;padding:0 6px;font-size:13px;font-weight:700;color:#111}.lv.r{background:var(--r);color:#fff}.lv.y{background:var(--y)}.lv.g{background:var(--g)}.lv.k{background:var(--k);color:#fff}"
    print ".card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px 16px;margin:10px 0}.card.r{border-left:5px solid var(--r)}.card.y{border-left:5px solid var(--y)}.card.g{border-left:5px solid var(--g)}"
    print ".seen{font-family:ui-monospace,Consolas,\"D2Coding\",monospace;font-size:13px;word-break:break-all;margin:6px 0}.k{color:var(--mut);font-size:13px}.close{margin-top:28px;border-left:5px solid var(--acc)}"
    print "a{color:var(--acc)}"
    print "@media print{:root{--bg:#fff;--panel:#fff;--line:#bbb;--fg:#111;--mut:#555;--acc:#2f5f8f}.card,.tile,tr{break-inside:avoid}}"
    print "</style></head><body><div class=\"wrap\">"
    print "<div class=\"banner\"><h1>SELQ 침해 흔적 자가 점검</h1><div class=\"sub\">판 " h(VER) " · 읽기만 했고 바깥으로 아무것도 보내지 않았습니다</div>"
    print "<div style=\"margin-top:8px\">대상 <b>" h(HOST) "</b> (" h(MODE) ") · 점검 시각 " h(WHEN) " · 기간 최근 " h(DAYS) "일 · 실행 계정 " (ROOTOK == 1 ? "root" : "일반 계정(일부 권한 부족)") "</div></div>"
    print "<div class=\"tiles\"><div class=\"tile r\"><span>위험</span><b>" NR_ "</b></div><div class=\"tile y\"><span>주의</span><b>" NC_ "</b></div><div class=\"tile g\"><span>참고</span><b>" NI_ "</b></div></div>"
    cc = (NR_ > 0) ? "r" : (NC_ > 0) ? "y" : "k"
    print "<div class=\"conc " cc "\">" h(CONC) "</div>"
    print "<div class=\"card limit\">" h(LIM) "</div>"
    print "<h2>점검 항목</h2><table><tr><th>번호</th><th>점검</th><th>결과</th><th>메모</th></tr>"
    while ((getline l < ST) > 0) { split(l, a, "\t"); r = a[3]
        c = (r ~ /^위험/) ? "r" : (r ~ /^주의/) ? "y" : (r ~ /^이상/) ? "k" : "g"
        print "<tr><td>" a[1] "</td><td>" h(a[2]) "</td><td><span class=\"lv " c "\">" h(r) "</span></td><td class=\"k\">" (a[4] == "-" ? "" : h(a[4])) "</td></tr>" }
    print "</table><h2>찾은 것</h2>"
}
{ n++; c = cls($1)
  print "<div class=\"card " c "\"><span class=\"lv " c "\">" h($1) "</span> <span class=\"k\">항목 " h($2) "</span>"
  print "<div class=\"seen\">" h($3) "</div><div><span class=\"k\">왜 중요한가</span> " h($4) "</div><div><span class=\"k\">어떻게 확인하나</span> " h($5) "</div></div>" }
END {
    if (!n) print "<div class=\"card\">찾은 항목이 없습니다.</div>"
    print "<div class=\"card close\"><b>SELQ 침해사고 원인분석</b><div>" h(C1) "</div>"
    print "<div>문의: <a href=\"https://selap.co.kr/support/inquiry/\">https://selap.co.kr/support/inquiry/</a></div><div>" h(C4) "</div><div class=\"k\">" h(C3) "</div></div>"
    print "<p class=\"k\">원 표는 같은 폴더의 details/*.tsv 에 있습니다.</p></div></body></html>"
}' "$W/sorted" > "$OUT/report.html"

cleanup
exit 0
