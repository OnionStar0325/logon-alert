# logon-alert

macOS / Windows / Linux 에서 로그인 성공·실패를 감지해 텔레그램으로 알림을 보내는 프로그램.

- **설정 UI**: 봇 토큰, 채팅 ID, 알림 종류를 설정하고 테스트 메시지를 보낸다. 서비스 설치·시작·중지·제거도 여기서 한다.
- **데몬**: OS 서비스로 상주하며 로그인을 감지하고 알림을 보낸다. 설정 파일이 바뀌면 재시작 없이 다시 읽는다.

실행 파일 하나가 UI, CLI, 데몬을 모두 맡는다.

알림 예시:

```
🚨 로그인 실패
호스트: server1
사용자: admin
방식: SSH
출처: 203.0.113.9
사유: 존재하지 않는 사용자
시각: 2026-12-11 14:53:05
```

원격 로그인이면 `출처` 에 접속 IP (Windows 는 IP 와 접속한 PC 이름) 가 나온다.

---

## 1. 텔레그램 봇 준비

1. 텔레그램에서 `@BotFather` 에게 `/newbot` 을 보내 봇을 만들고 **봇 토큰** 을 받는다 (예: `123456789:ABC-DEF...`).
2. 만든 봇과 대화를 열고 아무 메시지나 하나 보낸다. 그래야 봇이 알림을 보낼 수 있고 채팅 ID 를 찾을 수 있다.
3. 그룹으로 받으려면 봇을 그룹에 초대한 뒤 그룹에 메시지를 하나 보낸다.

## 2. 받기 또는 빌드

### 릴리스 받기

GitHub **Releases** 에서 OS 에 맞는 압축 파일을 받는다. 각 압축에는 실행 파일, README, LICENSE 가 들어 있다.

| 파일 | 대상 |
|---|---|
| `logon-alert-<버전>-windows-x86_64.zip` | Windows 10/11 (UI 포함) |
| `logon-alert-<버전>-macos-aarch64.tar.gz` | Apple Silicon Mac (UI 포함) |
| `logon-alert-<버전>-macos-x86_64.tar.gz` | Intel Mac (UI 포함) |
| `logon-alert-<버전>-linux-x86_64.tar.gz` | Linux 데스크톱 x86_64, glibc 2.35+ (Ubuntu 22.04+) |
| `logon-alert-<버전>-linux-aarch64.tar.gz` | Linux 데스크톱 ARM64, glibc 2.35+ |
| `logon-alert-<버전>-linux-x86_64-headless.tar.gz` | Linux 서버 x86_64, UI 없음, 정적 링크 (모든 배포판) |
| `logon-alert-<버전>-linux-aarch64-headless.tar.gz` | Linux 서버 ARM64, UI 없음, 정적 링크 (모든 배포판) |

`SHA256SUMS.txt` 로 무결성을 확인한다:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

macOS 에서는 압축을 **다운로드·문서·데스크톱 폴더 밖** (예: `~/Applications`) 에 풀어 실행한다. macOS 는 관리자 권한으로도 이 폴더들 접근을 막는다. 설정 UI 는 서비스를 설치할 때 실행 파일을 임시 폴더로 복사해 이를 피하지만, 터미널에서 `sudo logon-alert service install` 을 실행하면 `Operation not permitted` 로 실패할 수 있다.

```sh
mkdir -p ~/Applications
tar -xzf ~/Downloads/logon-alert-<버전>-macos-aarch64.tar.gz -C ~/Applications
cd ~/Applications/logon-alert-<버전>-macos-aarch64
```

macOS 바이너리는 서명되지 않았다. Gatekeeper 가 막으면 격리 속성을 지운다:

```sh
xattr -d com.apple.quarantine ./logon-alert
```

### 직접 빌드

Rust 1.80 이상이 필요하다.

```sh
# 데스크톱 (설정 UI 포함)
cargo build --release

# 헤드리스 서버 (UI 제외, CLI·데몬만)
cargo build --release --no-default-features
```

결과물은 `target/release/logon-alert` (Windows: `logon-alert.exe`).

- 각 OS 용 바이너리는 그 OS 에서 빌드한다.
- Linux 에서 UI 포함 빌드에는 X11/Wayland 개발 패키지가 필요할 수 있다 (예: Debian/Ubuntu `libxkbcommon-dev libgl1-mesa-dev`).

## 3. 설치와 설정 — 데스크톱 (UI)

1. `logon-alert` 를 인자 없이 실행해 설정 창을 연다.
2. **봇 토큰** 을 입력하고 **채팅 ID 찾기** 를 누른다.
3. **테스트 메시지 보내기** 로 텔레그램에 메시지가 오는지 확인한다.
4. 알림 옵션을 고르고 **설정 저장** 을 누른다.
5. **설치 및 시작** 을 눌러 데몬을 서비스로 등록한다.

관리자 권한이 필요한 작업(설정 저장·불러오기, 서비스 제어)은 권한 요청 창이 뜬다.

| OS | 권한 요청 방식 |
|---|---|
| Windows | UAC |
| macOS | 관리자 암호 창 |
| Linux | `pkexec` (polkit 에이전트가 없으면 터미널에서 `sudo` 로 CLI 사용) |

설정 파일은 관리자만 읽을 수 있다. 일반 사용자로 UI 를 열었다면 먼저 **관리자 권한으로 불러오기** 를 눌러 기존 설정을 읽은 뒤 수정한다.

### 설정 항목

| 항목 | 설명 | 기본값 |
|---|---|---|
| 봇 토큰 | `@BotFather` 가 준 토큰 | (없음) |
| 채팅 ID | 알림을 받을 채팅. 그룹은 음수 | (없음) |
| 로그인 성공 알림 | 성공 시 알림 | 켬 |
| 로그인 실패 알림 | 실패 시 알림 | 켬 |
| 데몬 시작 알림 | 데몬이 시작될 때 알림 | 켬 |
| 호스트 표시 이름 | 알림에 표시할 이름. 비우면 시스템 호스트 이름 | (비어 있음) |
| 실패 알림 묶기 (초) | 같은 출처 IP 의 실패는 이 시간 동안 한 번만 알림. 0 이면 매번 | 60 |
| 제외할 사용자 | 쉼표로 구분. 알림에서 뺄 계정 | (없음) |

실패 알림 묶기는 원격 출처가 있으면 **출처 IP 기준** 으로 묶는다. 사용자 이름을 바꿔 가며 시도하는 무차별 대입도 한 번만 알린다. 생략된 건수는 다음 알림에 붙는다.

## 4. 설치와 설정 — 헤드리스 서버 (CLI)

```sh
# 1) 빌드 후 서비스 설치 (실행 파일이 /usr/local/bin/logon-alert 로 복사됨)
cargo build --release --no-default-features
sudo ./target/release/logon-alert service install

# 2) 설정 파일 작성 후 가져오기
cat > /tmp/logon-alert.json <<'EOF'
{
  "bot_token": "123456789:ABC-DEF...",
  "chat_id": "123456789",
  "host_label": "",
  "notify_success": true,
  "notify_failure": true,
  "notify_daemon_start": true,
  "failure_cooldown_secs": 60,
  "ignore_users": []
}
EOF
sudo logon-alert config import /tmp/logon-alert.json
rm /tmp/logon-alert.json

# 3) 테스트 메시지
sudo logon-alert test
```

빠진 항목은 기본값이 쓰인다. 실행 중인 데몬은 저장된 설정을 자동으로 다시 읽는다.

채팅 ID 를 모르면 봇에게 메시지를 보낸 뒤 다음 주소의 `"chat":{"id":...}` 값을 확인한다:

```sh
curl -s "https://api.telegram.org/bot<봇토큰>/getUpdates"
```

## 5. CLI 명령

```
logon-alert                    설정 UI 열기 (UI 포함 빌드)
logon-alert daemon             데몬을 포그라운드로 실행 (디버깅용)
logon-alert service install    서비스 설치 및 시작. 이미 있으면 새 실행 파일로 업데이트
logon-alert service uninstall  서비스 중지 및 제거 (설정 파일은 남김)
logon-alert service start      서비스 시작
logon-alert service stop       서비스 중지
logon-alert service status     서비스 상태 출력
logon-alert config path        설정 파일 경로 출력
logon-alert config export <파일>  현재 설정을 파일로 내보내기
logon-alert config import <파일>  파일의 설정을 시스템 설정으로 저장
logon-alert test               저장된 설정으로 테스트 메시지 전송
```

`service status`, `config path` 를 뺀 명령은 관리자 권한 (Windows: 관리자 터미널, Linux/macOS: `sudo`) 이 필요하다.

## 6. 업데이트와 제거

- **업데이트**: 새로 빌드한 실행 파일로 `service install` 을 다시 실행한다 (UI 에서는 **재설치 (업데이트)**). 서비스를 멈추고 실행 파일을 바꾼 뒤 다시 시작한다. 설정은 유지된다.
- **제거**: `service uninstall`. 설정 파일과 설치된 실행 파일은 남는다. 완전히 지우려면 아래 경로를 직접 삭제한다.

## 7. OS 별 동작과 파일 위치

| | Windows | Linux | macOS |
|---|---|---|---|
| 감지 소스 | 보안 이벤트 로그 4624(성공), 4625(실패) | journald (auth/authpriv). 없으면 `/var/log/auth.log` 또는 `/var/log/secure` | 통합 로그 `log stream` |
| 서비스 | `LogonAlert` (LocalSystem, 자동 시작, 실패 시 재시작) | systemd `logon-alert.service` | launchd `com.logonalert.daemon` |
| 실행 파일 | `C:\Program Files\LogonAlert\logon-alert.exe` | `/usr/local/bin/logon-alert` | `/usr/local/bin/logon-alert` |
| 설정 파일 | `C:\ProgramData\LogonAlert\config.json` | `/etc/logon-alert/config.json` | `/Library/Application Support/LogonAlert/config.json` |
| 로그 | `C:\ProgramData\LogonAlert\logon-alert.log` | `/var/log/logon-alert.log` | `/Library/Logs/logon-alert.log` |

### Windows
- 성공 알림 대상: 콘솔(2), 잠금 해제(7), 원격 데스크톱(10), 캐시된 자격 증명(11). 네트워크·서비스 로그온은 너무 잦아 뺀다.
- 실패는 모든 유형을 알린다. NLA 를 쓰는 RDP 의 실패는 네트워크 로그온(3)으로 기록된다.
- 실패 사유를 상태 코드로 풀어 보여 준다 (잘못된 비밀번호, 존재하지 않는 사용자, 계정 잠김 등).
- 서비스 설치 때 `auditpol` 로 "로그온" 감사(성공/실패)를 켠다.

### Linux
- SSH: `Accepted ...`(성공), `Failed ...`, `Invalid user ...`(실패). 공개키 전용 서버도 감지한다. OpenSSH 9.8+ 의 `sshd-session` 도 지원한다.
- 콘솔·그래픽·xrdp 로그인: PAM `session opened`(성공), `authentication failure`(실패).
- cron, sudo/su 세션처럼 로그인이 아닌 세션은 무시한다. sudo/su 인증 실패는 알린다.
- 그래픽/xrdp 로그인 성공은 PAM 로그에 IP 가 없어 출처가 표시되지 않는다.

### macOS
- SSH 로그인, `Failed to authenticate user`, 화면 잠금 해제(`screenIsUnlocked`) 메시지를 쓴다.
- macOS 버전에 따라 메시지가 다르거나 사용자 이름이 `<private>` 로 가려질 수 있다. 감지가 안 되면 실제 메시지를 확인하고 `src/detect/unixlog.rs` 의 패턴을 맞춘다:
  ```sh
  sudo log stream --style ndjson --predicate 'process == "loginwindow" OR process == "authd" OR process == "opendirectoryd"'
  ```

## 8. 문제 해결

| 증상 | 확인할 것 |
|---|---|
| 알림이 오지 않음 | 로그 파일에 `감지:` 줄이 있는지 본다. 있으면 전송 문제, 없으면 감지 문제 |
| `텔레그램 설정이 없어 알림을 보내지 않았습니다` | 설정을 저장하지 않았다. UI 나 `config import` 로 저장 |
| `텔레그램 API 오류 401` | 봇 토큰이 틀렸다 |
| `텔레그램 API 오류 400: chat not found` | 채팅 ID 가 틀렸거나 봇에게 먼저 메시지를 보내지 않았다 |
| macOS 서비스 설치 중 `Operation not permitted` | 실행 파일이 다운로드·문서·데스크톱 폴더에 있다. 다른 폴더 (예: `~/Applications`) 로 옮긴 뒤 다시 설치 |
| Windows 에서 실패가 감지되지 않음 | `auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}"` 이 "Success and Failure" 인지 확인 |
| 인터넷에 열린 서버에서 실패 알림이 너무 많음 | 실패 알림 묶기 시간을 늘리거나 실패 알림을 끈다 |

## 9. 보안

- 설정 파일에 봇 토큰이 들어 있어 관리자만 읽을 수 있게 권한을 제한한다 (Linux/macOS: `0600 root`, Windows: SYSTEM·Administrators 만).
- UI 와 관리자 프로세스가 설정을 주고받는 임시 파일은 작업 후 바로 지운다.
- 네트워크 오류 메시지에서는 토큰을 가린다.
- 토큰이 노출되면 `@BotFather` 에서 `/revoke` 로 재발급한다.

## 10. 개발

```sh
cargo test
# Windows, 관리자 권한: 실제 보안 로그 읽기 확인
cargo test reads_recent -- --ignored --nocapture
```

### CI 와 릴리스 (GitHub Actions)

| 워크플로 | 실행 시점 | 하는 일 |
|---|---|---|
| `.github/workflows/ci.yml` | `main` 푸시, PR | Linux·Windows·macOS 에서 `cargo fmt --check`, `clippy` (UI/헤드리스), `cargo test` |
| `.github/workflows/release.yml` | `v*` 태그 푸시 | 7개 대상 빌드 → 압축 → `SHA256SUMS.txt` → GitHub 릴리스 생성 |

릴리스 절차:

```sh
# 1) Cargo.toml 의 version 을 올린다 (예: 0.2.0). 태그와 다르면 빌드가 실패한다.
# 2) 커밋 후 태그를 푸시한다.
git commit -am "release: v0.2.0"
git tag v0.2.0
git push origin main v0.2.0
```

Actions 탭에서 **Release** 를 수동 실행하면 릴리스 없이 빌드 결과만 아티팩트로 받을 수 있다.

## 라이선스

[MIT](LICENSE)
