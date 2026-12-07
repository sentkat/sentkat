<p align="center">
  <img src="docs/logo.svg" width="96" height="96" alt="Sentkat">
</p>

<h1 align="center">Sentkat</h1>

<p align="center">
  <b>무료 라이브러리 취약점 알림 툴</b><br>
  보초 서는 미어캣처럼, 쓰는 라이브러리를 지켜보다 위험하면 알림을 보냅니다.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111111" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/PostgreSQL-16%2B-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 16+">
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white" alt="Docker">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>한국어</b>
</p>

CI가 올린 라이브러리 목록(생태계·이름·버전)을 15분마다 OSV·CISA KEV와 대조하고, 고쳐야 할 것만 참여 인원에게 메일로 알립니다.
소스 코드와 저장소 주소는 보내지도 받지도 않습니다.

이 저장소는 **직접 설치해 쓰는 판**입니다. 내 서버나 내 컴퓨터에 띄우고, 계정은 아이디·비밀번호로 만듭니다.

## 특징

- 🔔 **고쳐야 할 것만.** 처음 올린 목록은 알려진 취약점 전부와 대조하고, 그다음부터는 새로 나온 것만 알립니다.
- 🚨 **실제 공격 중인 것부터.** CISA KEV 목록에 있는 취약점은 따로 표시하고, 패키지마다 고친 버전을 보여 줍니다.
- 🔒 **소스 코드는 CI 밖으로 나가지 않습니다.** 생태계·이름·버전만 보냅니다.
- 📦 **npm, PyPI, Go, Maven.** 작은 업로드 도구 하나로 어느 CI에서나(GitHub Actions, GitLab CI 등) 씁니다.
- 🪶 **가볍게 돌아갑니다.** Go 실행 파일 하나와 PostgreSQL. 화면에 프레임워크·빌드 단계·npm이 없습니다.

## 화면

<p align="center">
  <img src="docs/ko-project.png" width="720" alt="프로젝트 화면: 취약점이 있는 패키지를 위험도 순으로, 고친 버전과 함께 보여 줌">
</p>
<p align="center"><sub>프로젝트 화면: 위험도 순으로 본 패키지와 고친 버전</sub></p>

<p align="center">
  <img src="docs/ko-mail.png" width="560" alt="알림 메일: 위험도별 개수와 가장 급한 패키지">
</p>
<p align="center"><sub>첫 대조 뒤 받는 알림 메일</sub></p>

## 기술 스택

| 부분 | 쓰는 것 |
|---|---|
| 서버 | **Go 1.27** · gin(HTTP) · pgx(PostgreSQL 드라이버) · goose(마이그레이션) · bcrypt(비밀번호) |
| 화면(프론트) | 서버가 그리는 HTML(Go `html/template`) + 손으로 쓴 CSS. 프레임워크·빌드 단계·npm 없음 |
| DB | PostgreSQL 16 이상 |
| 업로드 도구 | Go 실행 파일 `sentkat upload` + [Syft](https://github.com/anchore/syft)(목록 만들기) |
| 메일 | SMTP 또는 Resend (없으면 서버 로그) |
| 실행 | Docker · Docker Compose |

## 내 컴퓨터에서 한 번에 띄워 보기

Docker 만 있으면 됩니다. DB, 서버, 메일 확인 도구(Mailpit)가 함께 뜹니다. 메일은 밖으로 나가지 않고 Mailpit 에만 쌓입니다.

```
docker compose -f compose.local.yaml up --build
```

1. http://localhost:8080 을 엽니다(127.0.0.1 이 아니라 localhost 로 여세요. 요청 출처를 이 주소로 확인합니다).
2. **처음 설정** 화면에서 관리자 계정(아이디·비밀번호)을 만듭니다. 이메일을 넣으면 그 주소로 알림을 받습니다.
3. 프로젝트를 만들어 업로드 토큰을 받습니다.
4. 목록을 올려 봅니다.

   ```
   SENTKAT_TOKEN=skat_... SCAN_DIR=/올릴/프로젝트/경로 docker compose -f compose.local.yaml run --rm uploader
   ```

5. 받은 알림 메일은 http://localhost:8025 에서 봅니다.

- 처음 켜면 OSV 전체(PyPI·npm·Go·Maven, 약 28만 건, DB 약 180MB)를 받는 데 1분쯤 걸립니다. 그다음부터는 15분마다 바뀐 항목만 받습니다.
- 끄기: `docker compose -f compose.local.yaml down` (데이터까지 지우려면 `-v`)

## 계정

- 처음 접속한 사람이 **관리자** 계정을 만듭니다. 계정이 하나라도 있으면 처음 설정 화면은 닫힙니다.
- 다른 사람의 계정은 관리자가 **설정 › 사용자**에서 임시 비밀번호로 만듭니다. 그 사람은 처음 로그인할 때 새 비밀번호로 바꿉니다.
- 비밀번호를 잊으면 관리자가 임시 비밀번호를 다시 정해 줍니다(그 사람의 로그인은 모두 끊김).
- 비밀번호는 10자 이상이며 bcrypt 해시로만 저장합니다. 10번 연달아 틀리면 15분 동안 잠깁니다.
- 계정마다 자기 프로젝트를 따로 가집니다. 다른 사람에게 알림을 보내려면 프로젝트의 **참여 인원**에 메일 주소를 추가합니다(그 사람이 확인 메일의 버튼을 눌러야 알림이 갑니다).

## CI 에 붙이기

프로젝트를 만들면 나오는 화면에 CI 단계 예시가 있습니다. 업로드 도구는 공개 이미지 `ghcr.io/sentkat/uploader:0.1.0`(amd64·arm64)을 쓰거나,
`uploader.Dockerfile` 로 직접 이미지를 만들거나, `go build ./cmd/uploader` 로 실행 파일을 만들어 CI 에서 실행할 수 있습니다.

```
sentkat upload --server https://내-서버-주소 --token "$SENTKAT_TOKEN"
```

업로드가 실패해도 파이프라인은 멈추지 않게 두세요(알림 도구가 배포를 막지 않도록).

## 서버에 띄우기

`go run ./cmd/sentkat` 또는 `Dockerfile` 로 만든 이미지를 PostgreSQL(16 이상)과 함께 띄웁니다. 시작할 때 아직 적용되지 않은 DB 마이그레이션을 적용합니다.
HTTPS 는 앞단(Caddy, nginx 등)에서 붙이고, 그 프록시 주소를 `SENTKAT_TRUSTED_PROXIES` 에 넣으세요.

| 환경 변수 | 기본값 | 뜻 |
|---|---|---|
| `SENTKAT_DATABASE_URL` | (필수) | PostgreSQL 접속 주소 |
| `SENTKAT_SECRET` | (필수) | 메일 속 링크(참여 확인, 알림 상세, 수신 거부) 서명용 비밀 값, 32자 이상(`openssl rand -hex 32`) |
| `SENTKAT_ADDR` | `:8080` | 서버가 듣는 주소 |
| `SENTKAT_BASE_URL` | `http://localhost:8080` | 메일 링크에 쓰는 바깥 주소 |
| `SENTKAT_OSV_URL` | OSV 공개 저장소 | OSV 데이터 받는 곳 |
| `SENTKAT_OSV_SYNC` | `on` | `off` 면 OSV·KEV 를 받지 않음(네트워크 없이 개발할 때) |
| `SENTKAT_MAIL` | `log` | `log`(보내지 않고 로그로), `resend`, `smtp` |
| `SENTKAT_MAIL_FROM` | `Sentkat <alerts@localhost>` | 보내는 사람 |
| `SENTKAT_RESEND_KEY` | | Resend API 키 |
| `SENTKAT_SMTP_URL` | | `smtp://사용자:비밀번호@호스트:587` 또는 `smtps://…:465` |
| `SENTKAT_MAIL_DAILY_LIMIT` | resend 면 100, 아니면 0 | 하루(UTC) 보낼 메일 수 상한, 0 은 제한 없음 |
| `SENTKAT_TRUSTED_PROXIES` | | 앞단 프록시 주소(쉼표 구분, 예: `10.0.0.0/8`). 이 주소에서 온 요청만 `X-Forwarded-For` 를 사용자 IP 로 믿음 |

메일 발송을 설정하지 않으면(`log`) 알림은 서버 로그에만 남고, 로그인한 모든 사람의 화면 위에 경고가 뜹니다. 최근 24시간 안에 보내지 못한 알림 메일이 있어도 같은 경고가 뜹니다.
설정한 뒤에는 관리자 계정으로 **설정 › 메일**에서 시험 메일을 보내 확인하세요. 최근 발송 오류도 그 화면에서 봅니다.

## 구조

```
cmd/sentkat/       서버 (웹 화면, 업로드 API, 주기 작업)
cmd/uploader/      CI 에서 돌리는 업로드 도구
internal/config/   환경 변수 설정
internal/db/       PostgreSQL 연결과 마이그레이션
internal/osv/      OSV 항목 해석, 심각도(CVSS v3), 패키지 버전 대조
internal/vulndb/   OSV 처음 적재와 15분마다 변경분 수신
internal/kev/      CISA KEV 받기(실제 공격 중 표시)
internal/scan/     프로젝트 대조(새로 걸림·해결·다시 열림 기록)
internal/alert/    알림 만들기와 메일 묶어 보내기
internal/mail/     메일 발송(로그, Resend, SMTP)
internal/web/      화면(로그인, 사용자 관리, 프로젝트, 토큰, 참여 인원, 메일 속 상세·수신 거부 링크)
internal/token/    토큰 발급과 해시
internal/upload/   업로드 API (토큰 검증, 한도, 목록 저장)
internal/history/  프로젝트 기록(목록 변경, 취약점 발견·해결, 알림, 보류)
internal/cleanup/  끝난 기록 지우기(확인 안 한 참여 인원 7일, 끝난 세션, 1년 지난 프로젝트 기록)
migrations/        DB 스키마 (goose)
```

## 테스트

실제 PostgreSQL 이 필요합니다. 테스트가 테이블을 비우므로 테스트 전용 DB 를 쓰세요.

```
SENTKAT_TEST_DATABASE_URL="postgres://localhost:5432/sentkat_test?sslmode=disable" go test -p 1 ./...
```

## 라이선스

[MIT](LICENSE)
