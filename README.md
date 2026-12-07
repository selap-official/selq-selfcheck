# SELQ 침해 흔적 자가 점검

서버에서 흔히 보이는 침해 흔적을 스크립트 하나로 직접 확인하는 무료 1차 점검입니다.

- 읽기만 합니다. 설치, 설정 변경, 서비스 재시작, 프로세스 종료, 파일 삭제를 하지 않습니다.
- 인터넷에 접속하지 않고 아무것도 보내지 않습니다. 결과는 그 서버의 결과 폴더에만 남습니다.
- 스크립트는 글자 파일이라 실행 전에 열어서 내용을 확인할 수 있습니다.

상세 안내와 최신 판: https://selap.co.kr/support/self-check/

| 실행 화면 | 결과 보고서 (report.html) |
|---|---|
| ![실행 화면](docs/img/selfcheck-terminal.png) | ![결과 보고서](docs/img/selfcheck-report.png) |

위 화면은 시험용으로 만든 가짜 서버 자료를 점검한 예시입니다(실제 서버가 아닙니다).

## 파일

| 파일 | 대상 |
|---|---|
| `selq_selfcheck_linux.sh` | 리눅스 서버 (RHEL, CentOS, Rocky, Ubuntu, Debian 등) |
| `selq_selfcheck_windows.ps1` | Windows Server 2016 이상, Windows 10 이상 (Windows PowerShell 5.1) |
| `selq_selfcheck_guide.txt` | 사용법 전문 |

파일은 내려받은 그대로 쓰세요. 메모장 등에 복사해 붙여 넣어 새로 저장하면 글자 인코딩이 바뀌어 실행되지 않을 수 있습니다.

## 실행

리눅스 (파일이 있는 폴더에서, root 권한 권장)

```sh
sudo sh selq_selfcheck_linux.sh
```

윈도우 (관리자 권한으로 연 Windows PowerShell 에서)

```powershell
powershell -ExecutionPolicy Bypass -File .\selq_selfcheck_windows.ps1
```

`-ExecutionPolicy Bypass` 는 이번 실행에만 적용되며 컴퓨터 설정을 바꾸지 않습니다.
옵션과 결과 보는 법은 `selq_selfcheck_guide.txt` 에 있습니다.

## 보는 것

계정, SSH 키, 로그인 기록, 자동 실행, 프로세스, 네트워크, 웹셸, 흔적 지우기, 시스템 실행 파일, 웹 접근 로그를 확인해
`위험 / 주의 / 참고` 로 나눠 화면과 결과 폴더(`report.html`, `report.txt`, `details/`)에 남깁니다.

## 받은 파일 확인 (판 1.0, 2026-12)

```
2afad07fcde3e19baa7f7eb420f985cae068556fd8ac370301c349556180ddd0  selq_selfcheck_linux.sh
465617d0b06cf648034ce923676da5b5ae0fe64e993763e291fc7bffa32cf1db  selq_selfcheck_windows.ps1
9dd79cac23350f3529d0da091937032e5640f2332983b1b25f12b38293142625  selq_selfcheck_guide.txt
```

```sh
sha256sum selq_selfcheck_linux.sh
```

```powershell
Get-FileHash .\selq_selfcheck_windows.ps1 -Algorithm SHA256
```

## 한계

- 흔한 흔적을 빠르게 보는 1차 자가 점검이며 완전한 침해사고 진단이 아닙니다. `이상 없음` 이 침해가 없다는 보증은 아닙니다.
- 점검은 각자의 판단과 책임으로 실행해 주세요.
- 결과 폴더에는 그 서버의 계정 이름, IP, 경로가 들어 있습니다. 외부에 공유하지 말고 안전하게 보관하세요.

## `위험` 이 나왔다면

1. 서버를 끄거나 다시 시작하지 마세요. 메모리에만 있던 흔적이 사라집니다.
2. 의심 파일, 계정, 예약 작업을 바로 지우지 마세요. 원인 조사에 필요한 증거가 사라집니다.
3. 결과 폴더를 그대로 보관하세요.
4. 전문 조사를 받으세요. 문의: https://selap.co.kr/support/inquiry/

## 함께 보기

- 한 번의 점검을 넘어 계속 지켜보려면: [SelS](https://github.com/selap-official/sels) (무료 로컬 AI 보안관제 도구, Apache 2.0)
- 상세 안내와 최신 판: https://selap.co.kr/support/self-check/

## 라이선스

Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). "SELap", "SELQ" 이름과 로고는 라이선스 대상이 아닙니다.
원본인지는 위의 SHA-256 값이나 홈페이지에 적힌 값으로 확인하세요.

---

SELap · https://selap.co.kr
