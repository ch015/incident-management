# incident-management

> **상태: v0.3.0.** 보안 사고 대응팀이 **자기 컴퓨터에서 자기 데이터로** 쓰는 로컬 사건 관리 도구와, 그 엔진으로 돌리는 연구 실험(v0.1~v0.2)이 한 저장소에 있다. 실제로 되는 것과 안 되는 것은 [v0.3에서 되는 것과 안 되는 것](#v03에서-되는-것과-안-되는-것)에, 공개 데이터로 끝까지 돌려 본 기록은 [docs/real-use/](docs/real-use/README.md)에 있다. 설계는 [DESIGN.md](DESIGN.md)(§8.6이 v0.3), 변경 내역은 [CHANGELOG.md](CHANGELOG.md), 취약점 보고는 [SECURITY.md](SECURITY.md).

`incman`은 사건마다 append-only 해시 체인 로그(RFC 8785 JSON + SHA-256, 외부 앵커와 HMAC)를 남기면서 다음을 한다.

- 경보 파일(Chainsaw·Hayabusa의 Sigma 탐지 결과, 일반 JSON·NDJSON·CSV)을 가져와 사건을 연다.
- 플레이북(묶음 8종 포함)으로 단계를 진행한다. 단계 담당자, 게이트(none/soft/hard), 건너뜀 요청과 다른 사람의 승인, 실시간 경과 시계.
- 증거 파일을 해시로 등록하고 보관 이력(custody)을 남긴다. 메모와 자동 타임라인.
- 보고서(Markdown, 단일 HTML, JSON)와, 표준 라이브러리만으로 검증되는 사건 번들을 내보낸다.
- 같은 일을 CLI와 로컬 웹 UI(127.0.0.1 전용, 토큰 로그인, CSRF 방지) 양쪽에서 할 수 있다.

## 내 데이터로 5분 안에 써 보기

필요한 것: [uv](https://docs.astral.sh/uv/)(0.12 이상에서 확인). Python 3.12~3.14는 uv가 맞춰 준다. 외부 서비스·계정·네트워크 접속은 필요 없다.

**1. 설치** (CLI 하나, 의존성은 `pyyaml`, `rfc8785` 둘)

```sh
uv tool install git+https://github.com/ch015/incident-management
incman --version                      # incman 0.3.0
```

clone해 두었다면 `uv tool install ./incident-management`도 된다. 확인한 것은 uv tool 설치(로컬 clone 경로)다. `pipx install git+…`도 같은 패키지를 설치하지만 이번에 확인하지 않았다.

**2. 작업 공간 만들기** (사용자·역할·키·플레이북)

```sh
incman init ~/ir --user alice --name "Alice"      # alice = lead. 웹 토큰이 한 번 출력된다(보관)
export INCMAN_WORKSPACE=~/ir INCMAN_USER=alice
incman user add bob --role responder              # bob의 토큰 출력. 역할: viewer / responder / lead
```

**3. 경보로 사건 열기** (가진 형식 그대로)

```sh
# Chainsaw: chainsaw hunt EVTX_DIR -s sigma/rules -m mappings/sigma-event-logs-all.yml --jsonl -o hits.jsonl
incman alert import hits.jsonl --playbook suspicious-host-activity --group-by host --min-level high
# Hayabusa: hayabusa dfir-timeline -d EVTX_DIR -w -t jsonl -O -o hayabusa.jsonl   (-w: 대화형 마법사 끔. 기본 CSV, -t json도 됨)
incman alert import hayabusa.jsonl --case IR-2026-0001          # 기존 사건에 추가
# 일반 JSON/NDJSON/CSV: 흔한 필드 이름(title, rule.name, @timestamp, host.name, severity …)은 자동,
# 아니면 위치를 지정
incman alert import siem-export.json --map title=detector --map time=when --map host=box --dry-run
# 경보 없이 직접
incman case open --title "Leaked access key in a public repo" --playbook cloud-access-key-exposure --severity high
```

같은 파일을 다시 가져오면 이미 가져온 경보는 건너뛴다. 입력 파일 자체가 증거로 등록되고, 경보마다 파일의 줄 번호와 원시 레코드 SHA-256이 남는다.

**4. 사건 진행**

```sh
incman case list
incman step list IR-2026-0001
incman step done IR-2026-0001 review-detections --note "true positive"
incman phase IR-2026-0001 next                         # soft 게이트: 열린 치명 단계가 있으면 거부(종료 코드 3)
incman step skip IR-2026-0001 reset-used-accounts --reason "no live accounts" --as bob
incman step approve IR-2026-0001 reset-used-accounts   # 요청자가 아닌 lead만
# lead가 직접 요청한 건너뜀은 다른 lead가 승인해야 한다(lead 2명 필요). 혼자면 요청을 철회하고 단계를 수행한다:
#   incman step withdraw IR-2026-0001 reset-used-accounts
incman evidence add IR-2026-0001 ./memory.raw --description "memory image"   # E003 (E001·E002는 가져온 경보 파일)
incman evidence transfer IR-2026-0001 E003 --to bob --reason "analysis"
incman note IR-2026-0001 "user reported slowness" --at 2026-12-01T09:30:00Z
incman fact IR-2026-0001 severity critical
```

**5. 웹 UI** (같은 작업을 브라우저에서)

```sh
incman serve                     # http://127.0.0.1:8765  사용자 id + 토큰으로 로그인
```

**6. 보고서, 번들, 검증, 백업**

```sh
incman report IR-2026-0001 --format html --out IR-2026-0001.html     # md / html / json
incman export IR-2026-0001 --out bundle-IR-2026-0001                 # 다른 사람에게 넘길 묶음
python3 bundle-IR-2026-0001/verify_bundle.py bundle-IR-2026-0001     # incman 없이 검증(표준 라이브러리만)
incman ws verify                                                      # 모든 사건: 체인·앵커·HMAC·증거·플레이북 규칙
incman backup --out ir-backup.tar.gz                                  # 서버 실행 중에도 일관된 사본(키 제외)
```

모든 명령에 `--help`가 있고, 데이터를 내는 명령은 `--json`을 받는다.

**종료 코드(CI용)**

| 코드 | 뜻 |
|---|---|
| 0 | 성공 |
| 1 | 검사 FAILED: 검증 발견 사항(`ws verify`, `verify-bundle`, `report --fail-on-unverified`), 경보 레코드 일부 거부 |
| 2 | 오류: 잘못된 입력, 파일·사건 없음 |
| 3 | 거부: 게이트(soft 확인 필요, hard 차단), 역할 부족, 엔진 규칙(이미 끝난 단계 등). 게이트 정지 자체는 사건 로그에 남는다 |

**입력 형식과 확인 수준**

| 형식 | 받는 것 | 확인 |
|---|---|---|
| Chainsaw | `hunt --jsonl` / `--json`(aggregate 포함) | **실사용 검증됨**: Chainsaw 2.18.1 + SigmaHQ r2026-07-01을 공개 EVTX 샘플 278개에 돌린 출력 493건 전부 가져옴([docs/real-use](docs/real-use/README.md)) |
| Hayabusa | `dfir-timeline -t jsonl`, `-t json`(들여쓴 객체를 이어 붙인 출력), 기본 CSV(현지 시각 `+09:00` 형식 포함) | **실사용 검증됨**: Hayabusa 4.5.1의 세 출력 모두 1,585건 전부 파싱, 거부 0 |
| 일반 JSON / NDJSON / CSV | 배열, 줄 단위, 단일 객체, `alerts`·`hits`·`detections`·`results`·`matches` 아래 목록, 헤더 있는 CSV. `--map FIELD=PATH` | 합성 fixture로만 확인(ECS 비슷한 필드 포함) |

NDJSON·CSV는 줄 단위로 읽는다(CSV 필드는 64 MiB까지). 통째 JSON은 256 MiB를 넘으면 거부하고 NDJSON 변환을 안내한다(`jq -c '.[]'`). 잘못된 레코드(깨진 JSON, UTF-8이 아닌 바이트, 1970~2100년 밖이나 무한대 시각, 예상과 다른 구조)는 줄 번호와 함께 보고하고 건너뛴다(`--strict`면 멈춤). 가져오기는 한 트랜잭션이라 오류(종료 코드 2)면 사건·경보·앵커가 하나도 남지 않는다.

등급은 단어(`critical`, `high`, `med`, `info` …)면 그대로 쓴다. 숫자 등급은 도구마다 뜻이 달라 `--level-scale`(`1-5`, `0-10`, `0-15`, `0-100`)을 주지 않으면 `unknown`으로 두고, `--min-level`에서도 걸러 내지 않고 따로 센다.

**실측 처리량** (MacBook, Apple Silicon 12코어, macOS 26.5, Python 3.12; 수치 원본은 [docs/real-use/](docs/real-use/README.md))

| 작업 | 측정값 |
|---|---|
| 실제 Chainsaw 출력 493건(1.4 MB) HTTP 업로드·가져오기 | 0.1초 안팎, 사건 15건 생성 |
| 경보 10만 건(300 MB NDJSON) 가져오기 | 9.5~37초(부하에 따라), 최대 메모리 약 660 MB |
| 사건 1,000건·이벤트 99,800개 전체 검증 | 6.69초(14,916 이벤트/초) |
| 웹 UI 2명 동시 60초 | 175.8 req/s, 오류 0, p95: 목록 14.4 ms, 사건 화면 11.65 ms, 메모 쓰기 21.86 ms |
| 웹 업로드·증거 내려받기 | 디스크로 스트리밍. 24 MiB 업로드 때 서버 메모리 증가 6 MiB 미만(테스트로 확인) |

같은 기계에서도 다른 작업 부하에 따라 두 배 넘게 달랐다(여러 실행에서 HTTP 100~203 req/s).

**보안 요약.** 웹 UI는 loopback에만 바인딩하고(다른 주소는 거부) `Host` 헤더를 검사한다. 토큰 로그인(해시만 저장), `HttpOnly; SameSite=Strict` 세션, 모든 POST에 CSRF 토큰과 같은 출처 검사, 틀린 토큰 제한(올바른 토큰은 항상 통과), 업로드 크기 제한(업로드·내려받기는 디스크로 스트리밍해 메모리에 올리지 않음), 플레이북은 id로만 선택(서버 파일 경로 불가), 인라인 스크립트 없는 CSP. TLS는 없다. 원격에서 쓰려면 SSH 터널을 쓴다. CLI의 `--as`는 신뢰되므로(파일 쓰기 권한이 곧 경계) 역할 검사는 실수 방지용이다. 앵커 파일(`anchors/anchors.jsonl`)을 정기적으로 다른 곳에 복사해 두어야 작업 공간 전체를 고칠 수 있는 사람의 변조까지 잡힌다. 자세히는 [SECURITY.md](SECURITY.md).

**개인정보.** 작업 공간에는 사건 데이터(경보에 든 호스트·계정 이름, 증거 파일)가 그대로 저장된다. 암호화된 디스크에 두고, 작업 공간 디렉터리는 `incman init`이 0700으로 만든다. 저장소 자체에는 실제 사고 데이터가 없다.

## v0.3에서 되는 것과 안 되는 것

**되는 것 (실사용 경로)**

| 기능 | 위치 | 확인 |
|---|---|---|
| 작업 공간: 사용자·역할(viewer/responder/lead)·토큰 해시, HMAC 키, 앵커, 증거 저장소, 플레이북 사본 | `workspace/` | 테스트 + 실사용 검증 |
| 경보 가져오기: Chainsaw, Hayabusa, 일반 JSON/NDJSON/CSV, 묶기(호스트·규칙), 중복 건너뜀, 입력 파일 증거 등록 | `alerts/`, `workspace/service.py` | Chainsaw(JSONL)·Hayabusa(JSONL·JSON·CSV)는 실사용 검증, 일반 형식은 fixture |
| 단계 담당, 건너뜀 요청 → 다른 lead 승인/거절, soft/hard 게이트, 단계 이동(뒤로 가기 포함), 종결 | `case/`, `workspace/` | 테스트 + HTTP 실사용 검증 |
| 증거 등록(스트리밍 해시, 읽기 전용 저장)·보관 이력·내려받기, 메모(과거 시각), 관찰값, 사실 | 같음 | 같음 |
| 보고서 Markdown/HTML/JSON, 사건 번들 + 독립 검증기, 백업·복원 | `report/`, `bundle_verify.py`, `workspace/portable.py` | 같음. 변조한 번들이 FAILED 되는 것까지 확인 |
| 로컬 웹 UI(위 기능 전부, 실시간 경과 시계, 다른 사용자가 바꾸면 알림) | `web/` | 실제 서버에 HTTP로 2명 동시 사용 |
| 플레이북 묶음 8종 | `src/incman/playbooks/` | 각 플레이북을 hard 게이트에서 끝까지 진행·종결하는 테스트. **현업 대응팀의 검토는 받지 않았다** |

**안 되는 것 (이유)**

- **원격 시스템 연동 없음.** SIEM·EDR·클라우드 API에서 경보를 끌어오지 않고 파일만 받는다. 알림(메일·채팅), SSO, TLS, 다중 서버도 없다. 실제 계정·원격 환경을 건드리는 기능이 없으므로 그런 환경에서 검증한 것도 없다.
- **사람 사용성 검증 없음.** 웹 UI와 플레이북은 실제 대응팀이 써 보지 않았다. HTTP 검증은 스크립트가 했다(브라우저 없음).
- **일반 JSON/NDJSON/CSV 형식은 합성 fixture로만 확인.** 실제 SIEM 내보내기 파일로는 돌려 보지 않았다. Chainsaw `--json`(배열)도 fixture로만 확인했다.
- **pipx 설치, Linux·Windows에서의 실행은 확인하지 않았다.** 확인한 환경은 macOS(Apple Silicon). CI(ubuntu)는 수동 job으로만 실사용 검사를 돌릴 수 있게 해 두었고 이번에 돌리지 않았다(원격 저장소에 push하지 않음).
- **컨테이너 이미지 없음.** 표준 라이브러리 HTTP 서버와 두 개의 순수 Python 의존성뿐이라 이번에는 만들지 않았다.
- **SARIF 출력 없음.** 사건 관리 결과는 코드 위치를 가리키는 정적 분석 결과가 아니라서 맞지 않는다. 기계용 출력은 JSON이다.
- **예외(위험 수용) 레지스트리는 사용자 경로에 없다.** 엔진과 RQ4 시뮬레이션에만 있고 CLI·웹 명령은 아직 없다.
- **사건 삭제·수정 없음.** 로그가 append-only이므로 잘못 쓴 것은 메모로 정정한다.
- 연구 경로의 제약(아래 "연구·벤치마크")도 그대로다. 실제 LLM 결과와 사람 실험 결과는 없다.

---

# 연구·벤치마크 (v0.1~v0.2)

보안 사고 대응 수명주기(탐지 → 분류 → 격리 → 근절 → 복구 → 사후검토)를 다루는 **연구용 사고 관리 엔진**으로서 다음 질문에 답하는 것이 목표다.

- **플레이북을 구조화**(단계 그래프, 선후 제약, 경고형 게이트)하면 필수 단계 누락이 줄어드는가? 그 대가로 대응 시간이 늘어나는가?
- 엔진이 **자동으로 만든 타임라인**은 수동 기록보다 완전하고 정확한가?
- 해시 체인 기반 **증거 연계(chain of custody)** 로그는 공격자 능력과 앵커 방식에 따라 어떤 변조를 탐지하고, 무엇을 탐지하지 못하는가?
- 위험 수용/예외의 **만료 감사와 자동 재검토**는 수동 추적보다 방치 기간을 줄이는가?

연구 평가는 **합성 시나리오**로 한다. 대응자는 규칙 기반 시뮬레이션 모형, LLM 에이전트, 동의한 사람 참가자이며, 계층마다 주장할 수 있는 범위를 제한한다([DESIGN.md §7.1](DESIGN.md#71-평가-계층)).

## 연구 경로 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) (0.12 이상에서 확인). Python은 3.12, 3.13, 3.14를 지원하며, 로컬에 없으면 uv가 `.python-version`(3.12)에 맞춰 내려받는다. 의존성은 `uv.lock`으로 고정되어 있다.

```sh
git clone https://github.com/ch015/incident-management.git
cd incident-management
uv sync --locked                 # 개발 설치 (lock 파일 그대로)
uv run pytest                    # 전체 테스트 (로컬 fixture만, 네트워크 없음; v0.3 경로 포함)
uv run incman demo --out out/demo
uv run incman verify out/demo/case.sqlite --case case-demo-7 \
    --anchors out/demo/anchors.jsonl --mac-key-file out/demo/verifier.key \
    --playbook src/incman/samples/phishing-mailbox.yaml
uv run incman timeline out/demo/case.sqlite --case case-demo-7 --summary
```

v0.2 실험(모두 오프라인, 결과는 `results/`에 쓰며 git 제외):

```sh
uv run incman experiment run experiments/t2-main.yaml --out results/t2-main        # T2 대응자, 900회, 수 초
uv run incman experiment run experiments/rq3-custody.yaml --out results/rq3        # 변조 탐지 행렬 117칸
uv run incman experiment run experiments/rq4-exceptions.yaml --out results/rq4 --sample 3   # 표본(약 4초). 전체는 --sample 없이 약 70초
uv run incman experiment run experiments/t3a-pilot.yaml --out results/t3a         # LLM 경로 fixture 재생(모델 아님)
uv run incman render specs/playbooks/s08-lost-laptop/playbook.yaml --format checklist
```

각 실행은 `summary.json`, `report.md`, `manifest.json`(버전, git 커밋, 소요 시간)을 쓴다. T2와 T3a는 실행별 점수 `runs.jsonl`도 쓴다. 같은 설정이면 `runs.jsonl`, `summary.json`, `report.md`가 바이트 단위로 같다(CI가 비교). `--sample N`은 표본만 돌리고 전체 시간 추정치를 출력한다. 표본의 뜻은 종류마다 다르다: T2·T3a는 앞의 N개 실행, rq3는 앞의 N개 하위 칸, rq4는 격자점마다 N회 반복(최소 2)이다. `--max-minutes`(기본 30)는 실행·하위 칸·격자점마다 시작 전에 확인한다. 넘으면 거기서 멈추고, 그때까지의 결과를 중단 사유(`stopped`)와 함께 쓴 뒤 종료 코드 1로 끝난다. 종료 코드 1은 rq3 행렬 불일치·오탐, T3a 예산 중단에도 쓴다. 출력의 `wrote …` 줄은 실제로 쓴 파일을 적는다(rq3는 `custody-matrix.json`, `custody-matrix.md`). 매개변수 스윕(`experiments/t2-sweep.yaml`, 11,520회)은 약 80초 걸린다.

`incman demo`는 합성 샘플 사건(피싱 → 메일함 장악)을 스크립트 대응자로 끝까지 진행하고 `out/demo/`에 SQLite 이벤트 저장소, H 앵커 파일, 정규화 로그(`events.jsonl`), 전체 타임라인(`timeline.json`, `timeline.md`), 요약 타임라인(`timeline-summary.md`), 요약(`summary.json`)을 쓴다. HMAC 키는 `--mac-key-file`, 없으면 환경 변수 `INCMAN_MAC_KEY`를 쓰고, 둘 다 없으면 무작위 키를 `out/demo/verifier.key`(권한 600, git 제외)에 만든다(`verify`와 같은 순서). 출력 예:

```
case case-demo-7  gate=soft  seed=7
events: 27  head: 680f15eda4680a5f...
gate warnings: 1  gate blocks: 0  regressions: 0
open applicable steps at close: none
verify: OK (4 anchors, HMAC checked; key from new random key in OUT/verifier.key)
replay: OK
```

스크립트 대응자는 격리 단계에서 치명 단계 하나(`revoke-sessions`)를 일부러 빠뜨린다. `--gate none`이면 그대로 넘어가 열린 단계가 남고, `soft`면 경고, `hard`면 차단이 기록된다. 같은 시드와 키면 `events.jsonl`, `timeline.json`, `timeline.md`, `timeline-summary.md`, `anchors.jsonl`, `summary.json`이 바이트 단위로 같다(Python 3.12~3.14에서 확인, CI가 비교). 결정론의 기준은 JCS 로그(`events.jsonl`)다. `case.sqlite` 파일 자체는 Python에 번들된 SQLite 버전에 따라 바이트가 다를 수 있어 비교 대상이 아니다.

`verify`는 해시 체인, `--anchors`(H), HMAC 키(M), `--playbook`(엄격 재생: 엔진 규칙을 어긴 기록 탐지)를 검사한다. 저장소 파일은 읽기 전용으로 열며 고치지 않는다. 종료 코드는 0 OK, 1 FAILED(발견 사항 있음), 2 오류(파일 없음, 잘못된 입력 등)다. `--anchors`를 줬는데 그 사건의 앵커가 하나도 없으면 OK가 아니라 FAILED(`anchor_none`)다.

변조 탐지를 직접 보려면 복사본을 변조한 뒤 검증한다(원본은 바꾸지 않는다).

```sh
uv run incman tamper out/demo/case.sqlite --out out/tampered.sqlite \
    --case case-demo-7 --seq 20 --mode edit --recompute      # A1: 체인을 다시 계산
uv run incman verify out/tampered.sqlite --case case-demo-7  # 앵커 없음: OK (탐지 불가)
uv run incman verify out/tampered.sqlite --case case-demo-7 --anchors out/demo/anchors.jsonl  # FAILED
```

앵커로만 잡힌 경우 출력은 변조 위치를 한 레코드로 짚지 않고 범위로 준다(`anchors place the change in seq 16..23`: 마지막으로 일치한 앵커 다음부터 처음 어긋난 앵커까지). 레코드 단위 증거(해시·체인·MAC 불일치)가 있으면 `first bad seq`로 보고한다. 변조 모드: K1 = `edit`, K2 = `delete`, K3 = `reorder`, K4 = `insert`, K5 = `evidence`(`--evidence-dir` 필요), K7(전체 재작성) = `edit --seq 0 --attacker A1`, K8 = `timeshift`(작성자 위조로 모형화, `--shift-ms`), K9 = `truncate`. 공격자는 `--attacker A0`(재계산 없음, 기본), `A1`(체인 재계산, v0.1의 `--recompute`), `A2`(A1 + 앵커 파일 재작성, `--anchors-in`/`--anchors-out`). 행렬 전체는 `incman custody-matrix`가 돌린다.

선택 단계(네트워크 필요, 테스트와 분리): RFC 8785 참조 구현의 테스트 데이터와 RFC 8785 원문(부록 B 숫자 예제용)을 내려받아 SHA-256을 확인한 뒤 참조 벡터 테스트를 돌린다. 내려받지 않으면 이 13개 테스트는 skip된다. 내려받은 뒤에도 프로젝트 정규화 경로 비교 중 5개는 입력이 프로젝트 규칙 밖이라 skip된다(아래 알려진 제약).

```sh
uv run python scripts/fetch_jcs_vectors.py
uv run pytest tests/test_jcs_reference.py
```

비밀값: HMAC 앵커(M) 키와, 쓰지 않으면 필요 없는 LLM API 키뿐이다. `.env_template`에 동작하지 않는 자리표시값이 있다. HMAC 키는 `--mac-key-file` 또는 환경 변수 `INCMAN_MAC_KEY`(64자 이상 hex)로 준다. `.env`와 `*.key`는 `.gitignore`에 들어 있다.

실제 LLM 호출(선택, 유료): 기본값은 꺼져 있고, 테스트와 샘플은 기록된 fixture만 재생한다. 켜려면 선택 의존성(`uv sync --locked --extra llm`, `anthropic` 2.14.0), `INCMAN_LLM_ENABLE=1`, `ANTHROPIC_API_KEY`, 실험 설정의 `provider: anthropic`과 양수 단가·비용 상한, 그리고 `--allow-real-llm` 플래그가 모두 있어야 한다. 예산 래퍼는 호출 수·입력 토큰·출력 토큰·비용 상한 중 하나라도 넘을 수 있는 호출을 보내기 전에 거부한다. **이 경로는 v0.2 작업 중 한 번도 실행하지 않았다.**

## v0.2에서 되는 것과 안 되는 것

**되는 것: v0.1 엔진 (구현과 테스트 있음)**

| 기능 | 위치 | 확인 방법 |
|---|---|---|
| append-only 이벤트 저장소(SQLite, UPDATE/DELETE 트리거 거부), RFC 8785 JCS 정규화와 프로젝트 제한, 해시 체인 `SHA-256(JCS(body))` | `src/incman/core/` | `tests/test_store_chain.py`, `tests/test_canon.py` |
| 앵커 H(외부 머리 해시 파일, v0.2부터 앵커 서비스 자체 시각 `anchored_at` 포함)와 M(레코드별 HMAC-SHA-256), 읽기 전용 검증기 | `core/anchor.py`, `core/verify.py` | `tests/test_verify_*.py` |
| 6단계 상태 기계, 플레이북 YAML v0, 게이트 none/soft/hard, 엄격 재생, 자동 타임라인 | `case/`, `playbook/model.py`, `timeline/` | `tests/test_engine.py`, `tests/test_replay_strict.py`, 속성 테스트 |

**되는 것: v0.2 실험 경로 (실제로 끝까지 돌려 결과를 얻음)**

| 기능 | 위치 | 실제 실행 |
|---|---|---|
| 시나리오 명세와 정답: 공개 10계열 × 변형 8(dev 5, test 3), 신호 지연·누락·decoy, 사실에 따른 필수 단계 변화, canary. 플레이북을 먼저 LOCK하고 정답을 나중에 커밋(git 이력으로 순서 검사) | `specs/scenarios/`, `specs/playbooks/`, `sim/scenario.py`, `sim/lock.py` | `incman scenario generate`, 분할 목록 `specs/splits/` |
| 렌더러: B0 서술형, B1 체크리스트, C 구조화(같은 YAML에서) | `playbook/render.py` | `incman render` |
| T2 규칙 기반 대응자: 조건 6개(B0, B1, C1-soft, C1-hard, C2, C3-soft), 형식 독립 매개변수, 조건 간 공통 난수 | `sim/t2.py` | `experiments/t2-main.yaml`(900회), `t2-sweep.yaml`(11,520회) |
| 결정론적 채점기: 누락·건너뜀·순서, TTA·TTC_decl·TTC_full·TTR·Clean Containment·SLA, 타임라인 Recall/Precision@Δ(시간 창 안 최소 비용 최대 매칭), Kendall τ_b, 시간 의미 오류, Custody Completeness. 자유 입력 조건은 키워드 매처 | `scoring/` | 골든 로그 테스트 `tests/test_t2_scoring.py` |
| 통계: 계열 단위 정확 부호 뒤집기 검정(2^10), 검정 역전 CI, Holm, Kaplan–Meier 중앙값, 부트스트랩 CI | `scoring/stats.py` | 결과표에 포함 |
| RQ3 변조 탐지 행렬 전체: K1~K9 × A0~A2 × N/H/M, 증거 내용 주소 저장소와 custody 이벤트, 마지막 앵커 이전/이후 두 경우 | `evidence/`, `core/tamper.py`, `sim/custody.py`, `specs/custody/matrix.yaml` | `incman custody-matrix` 또는 `experiments/rq3-custody.yaml` |
| RQ4 예외 레지스트리(해시 체인 로그)와 E0/E1/E2 365일 시뮬레이션, 승인 지연 × 수동 점검 주기 격자 | `exceptions/` | `experiments/rq4-exceptions.yaml`(격자 12점 × 50회 × 3조건) |
| T3a LLM 대응자 루프: 도구 호출로만 엔진 조작, 공급자 인터페이스, fixture 재생, 내용 주소 캐시, 호출·토큰·비용 상한 | `llm/` | `experiments/t3a-pilot.yaml`(fixture 재생 12회). **fixture는 스크립트 대역의 출력이며 모델 출력이 아니다** |
| T3b 수집 도구: 대화형 테이블탑 세션(동의 기록과 가명 코드 필수), 절차·동의서·판정 안내 초안 | `human/tabletop.py`, `docs/human-study/` | 스크립트 입력으로만 시험(`tests/test_human_quality.py`) |
| 정답·매처 품질 도구: Jaccard, 가중 κ, Cohen κ, 판정표, 매처 precision/recall | `scoring/quality.py`, `incman quality` | 도구만 시험. 사람 판정 데이터 없음 |

**안 되는 것 (이유)**

- **실제 LLM 결과 없음.** 실제 공급자 경로(Anthropic SDK)는 opt-in으로만 있고 이번 작업에서 유료 API를 호출하지 않았다(지시). `t3a-pilot`의 수치는 고정 정책을 가진 스크립트 대역의 결과라 연구 결과가 아니다.
- **사람 실험 결과 없음.** T3b는 절차·동의서·수집 도구만 있다. 참가자 모집, 윤리 심의 판단, 파일럿을 하지 않았다. 실시간 배속 가상 시계도 아직 없다.
- **정답 품질 미측정.** 정답 이중 작성(일치도)과 조건별 매처 정확도에는 두 번째 작성자와 판정자가 필요한데 없다. 매처는 플레이북 단계 이름으로만 맞춰 두었다. 그래서 v0.2 DoD의 정답 품질 항목은 미충족이며, 이후 T3a 결과는 "잠정"으로 표시해야 한다.
- **보류 계열(H-A, H-B)과 비밀 시드 commitment 없음.** 저장소 밖 보관 방식을 정하지 않았다.
- **사전 등록 문서 초안 없음.** 예산과 표본 크기는 T3a 파일럿 실측이 있어야 정할 수 있다.
- **TTC_full의 경쟁위험 분석(Aalen–Johansen) 미구현.** 값은 계산하지만 누적발생함수는 내지 않는다.
- CACAO 2.0 / STIX 2.1 / VERIS 내보내기(RQ5), Dockerfile, CITATION.cff. (웹 UI는 v0.3에서 추가)

**알려진 제약**

- **T2 결과는 기계적이다.** 대응자는 모든 조건에서 같은 확률로 단계를 잊는다. 게이트 조건의 누락 감소는 그 가정 위에서 게이트가 하는 일을 보여 줄 뿐 행동 효과의 증거가 아니다. 그래서 결과표에서 H1, H2는 `T2_analogue`로 표시한다. B0와 B1은 T2에서 구분되지 않는다(형식에 따라 바뀌는 매개변수가 없기 때문).
- **T2의 자유 입력 기록은 단계 이름을 그대로 쓴다.** 그래서 T2에서는 매처 오류가 생기지 않으며, 매처 정확도는 사람·LLM 로그로만 잴 수 있다.
- H2는 선형 계열이 2개(S1, S8)뿐이라 정확 검정의 가장 작은 p가 0.25이고 CI를 낼 수 없다(NA로 표시).
- 신뢰구간은 부호 뒤집기 검정의 역전으로 정확히 구한다(격자 없음). 차이가 정확히 0인 계열이 많으면 0이 구간의 끝점이 된다(예: `hard_gate_cost_ttc` [0, 1.63], p 0.5).
- **hard 게이트 건너뜀은 기본적으로 항상 승인된다.** T2는 `p_skip_approved`(기본 1.0)로 거부를 시험할 수 있고, 거부되면 그 단계를 수행한다. T3a는 항상 승인한다. hard 게이트 비용(TTC_decl, Skip Rate)은 이 가정에 달려 있다.
- LLM 예산의 입력 토큰 사전 추정은 "요청 JSON 바이트 / 3 × 1.5 + 1,000"이다. 실제 토크나이저로 보정하지 않았으므로 상한이라고 보장할 수 없다. 첫 실제 파일럿 전에 보정해야 한다. 사후 누적은 공급자가 돌려준 실제 사용량을 쓴다.
- 실제 공급자로 모은 응답은 `cache_dir`에 쌓이고, `provider: cache`로 공급자·키·네트워크 없이 재채점할 수 있다(캐시에 없으면 오류).
- 행위자와 승인자는 등록부 없이 문자열로 기록한다. "다른 승인자" 규칙은 대소문자와 앞뒤 공백만 무시하고 비교한다.
- HMAC 키는 설계상 검증자만 가져야 하지만, 쓰는 프로세스가 같은 키로 서명한다(키 분리는 배치 방식의 문제).
- SQLite 트리거는 사고나 단순 오용만 막는다. 무결성은 해시 체인과 앵커에 의존한다.
- A0 삭제(K2)와 삽입(K4)은 끊긴 지점 다음 레코드를 첫 손상 위치로 보고한다(위치 오차 1).
- 참조 벡터 중 프로젝트 정규화 경로로도 비교하는 것은 `french.json` 하나다(나머지는 프로젝트 규칙상 거부되거나 바뀌어 skip).

## v0.2 결과 (합성 시나리오)

모든 수치는 합성 시나리오와 가정한 매개변수에서 나온 것이며 `releases/v0.2/`에 그대로 있다(재현: 위 `experiment run` 명령). 사람이나 실제 모델은 참여하지 않았다.

| 연구 질문 | 실행 | 결과 | 해석의 한계 |
|---|---|---|---|
| RQ1 누락(T2 유사 지표) | `t2-main`: test 30변형 × 6조건 × k=5 | 치명 단계 누락 실행 비율 B1 39.3% → C1-soft 15.3%(계열 평균 차 −0.24, 95% CI [−0.317, −0.167]). 스윕에서 차이는 p_forget·p_heed에 따라 −0.11 ~ −0.51. 게이트가 있어도 플레이북에 없는 정답 단계, 신호 누락으로 조건을 알 수 없는 단계는 남는다(스윕 최저 12.2%) | 망각률을 가정한 기계적 결과. H1 근거 아님 |
| RQ1 시간(T2) | 같음 | TTC_decl KM 중앙값 B1 149분, C1-soft 132분, C1-hard 133분. 작업자 1명이면 C1-soft가 같거나 더 느리다(스윕) | 병렬 실행 가정(team_size)이 차이를 만든다 |
| RQ2 타임라인(H3, T2) | 같음 + 스윕 | Recall@Δ 중앙값 수동 0.714, 자동 1.0. C2 − B1 계열 평균 차 +0.29(CI [0.245, 0.333], Holm p 0.0029). 스윕에서 수동 기록 누락 0~0.4, 지연 5~60분에 따라 +0.02 ~ +0.52 | 수동 기록 매개변수의 가정 범위 안에서만 |
| RQ3 변조 탐지(H4) | `rq3-custody`: 117개 하위 칸 | 기대 행렬과 117/117 일치, 변조 없는 로그 오탐 0. 레코드 단위 위치 34건 정확, 6건은 앵커 범위로, 8건은 위치 오차 1 | 합성 로그 1종(30레코드, 앵커 간격 8). K8은 모든 공격자 열에서 작성자 위조로 실행했으므로 열 사이 차이는 `anchored_at` 재작성 여부(A2)뿐이다. K8 행은 시각 상·하한 기제를 시험하며 A0/A1 정의를 시험하지 않는다 |
| RQ4 예외(H5, T2) | `rq4-exceptions`: 격자 12점 × 50회 | E1의 Overdue Exposure 중앙값은 E0보다 15~97% 작다(추정량 1 − median(E1)/median(E0), 반복 단위 쌍 부트스트랩 CI). **H5(모든 격자점에서 50% 이상 감소)는 성립하지 않았다**: 수동 점검이 주 1회이거나 승인자 응답이 느리면(14일) 감소가 15~45%에 그친다. E2의 통제되지 않은 노출은 0 | 매개변수 스윕 범위 안의 기계적 결과 |
| T3a | `t3a-pilot`: fixture 재생 12회 | 파이프라인 동작 확인(호출 244회, 비용 $0) | **실제 모델 결과 없음** |

## 주요 구성 (전체 설계)

| 구성 요소 | 설명 |
|---|---|
| 사건 엔진 | append-only 이벤트 로그(JCS 정규화 + 해시 체인), 6단계 상태 기계, 가상 시계 |
| 플레이북-as-code | YAML 작성 → 내부 그래프 → [OASIS CACAO Security Playbooks v2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html) JSON 내보내기. soft/hard 게이트 |
| 자동 타임라인 | 엔진 이벤트와 주입 신호를 병합. 사건 시각과 기록 시각 분리 |
| 증거 연계 | 내용 주소 저장(SHA-256), custody 이벤트, 앵커(외부 머리 해시 / HMAC), 무결성 검증기 |
| 예외 관리 | 요청 → 승인 → 만료 → 재검토. 강제 방식 E0(수동) / E1(감사 + 재검토 요청) / E2(+ 자동 정지) |
| 시뮬레이터·채점기 | 시나리오 생성기(시드 고정, 보류 계열은 비밀 시드 commitment), 대응자 어댑터, 결정론적 채점 |
| 내보내기 | CACAO 2.0, STIX 2.1, VERIS 1.4 |

## 핵심 지표 (요약)

- 누락: **Critical-Omission Run Rate**(주 지표), Omission/Weighted/Critical Omission Rate, Skip Rate, Order Violation Rate
- 대응 시간: **median TTC_decl**(주 지표)와 p90, Clean Containment Rate, TTA, TTR
- 타임라인: **Timeline Recall@Δ**(주 지표), Precision@Δ, Timestamp Error, Kendall τ, PIR Completeness(타임라인 제외)
- 증거: 기대 탐지 행렬(변조 K1~K9 × 공격자 A0~A2 × 앵커) 일치율, Localization Accuracy
- 예외: **Overdue Exposure**(주 지표), Time-to-Revalidation

선행 연구와의 차이는 [docs/related-work.md](docs/related-work.md) §10에 정리했다. LLM 사고 대응 벤치마크는 대부분 모델을 비교하고, 지침 유무의 효과도 이미 보고되었다(SecRespond). 이 프로젝트는 같은 내용을 다른 형식으로 주는 비교와 게이트·자동 타임라인 조건을 결정론적으로 채점한다.

가설별 판정 기준(SESOI, 검정)은 [DESIGN.md §2.1](DESIGN.md#21-가설과-판정-기준-사전-등록-대상), 지표의 정의와 수식은 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의)을 참고한다.

## 하지 않는 것


- 실제 시스템에 명령을 실행하는 SOAR 커넥터. v0.3 사용자 경로도 파일 입력과 로컬 기록만 하며, 조치는 사람이 하고 결과를 기록한다
- 탐지 엔진, SIEM, 위협 인텔리전스 플랫폼
- LLM 모델 간 순위 비교
- 법정 증거능력 보장
- 저장소에 실제 사고 데이터나 개인정보를 넣는 것(도구는 사용자의 데이터를 사용자 컴퓨터에서만 처리한다)

## 참고 표준과 지침

- NIST SP 800-61 Rev. 3 (2025), NIST SP 800-61 Rev. 2 (2012, 2025 철회 — 6단계 구분의 역사적 근거), NIST CSF 2.0 (단계 ↔ 하위 범주 대응은 [DESIGN.md §5.2](DESIGN.md#52-단계-레이블과-표준-대응))
- CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks (2021)
- OASIS CACAO Security Playbooks v2.0 (Committee Specification 01. OASIS Standard는 아니며, JSON 스키마는 비규범 보조 자료)
- OASIS STIX 2.1 (OASIS Standard, 2021. Errata 01은 초안 단계라 구현 기준에서 제외)
- VERIS (Vocabulary for Event Recording and Incident Sharing)
- RFC 3227, NIST SP 800-86, ISO/IEC 27035, ISO/IEC 27037 (용어·원칙 참고, ISO 본문 인용 없음)

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.1 | **구현됨**: 엔진 핵심, 해시 체인·앵커, 플레이북 형식, 자동 타임라인, 결정론 속성 테스트. 관련 연구 조사는 [docs/related-work.md](docs/related-work.md)(웹 검색 기반, 체계 검색은 미완) |
| v0.2 | **구현됨(일부)**: 공개 10계열 시나리오·정답·생성기, 렌더러, 채점기·통계, T2 대응자, RQ3 행렬 전체, RQ4 E0/E1/E2, T3a 파이프라인(fixture), T3b 수집 도구. **미완**: 보류 2계열, 정답 일치도·매처 정확도(사람 필요), 사전 등록 초안 |
| v0.3 | **구현됨**: 실사용 경로(작업 공간, CLI, 웹 UI, 경보 가져오기, 보고서·번들·백업, 플레이북 묶음). [DESIGN.md §8.6](DESIGN.md#86-v03-실사용-경로-작업-공간-cli-웹-ui-보고서와-번들) |
| v0.4 | LLM 대응자 실험(파일럿 → 예산·표본 확정 → 본 실행, 원래 v0.3). 파일럿 전 비용 추정치는 [DESIGN.md §7.3](DESIGN.md#73-t3a-llm-대응자-설정). 검증 비용 측정 |
| v0.5 | CACAO/STIX/VERIS 상호운용성(RQ5). 예외 E0/E1/E2는 v0.2에서 구현 |
| v0.6~v0.9 | 사람 대상 테이블탑 실험(H1, AB/BA 교차), 지표 동결 |
| v1.0 | 사양 동결, 보류 결과와 외부 재작성 정답 재채점 결과 공개 |

## 기여

[CONTRIBUTING.md](CONTRIBUTING.md)를 따른다. 핵심 원칙은 **클린룸**이다. 공개 표준, 공개 도구 문서, 공개 데이터셋, 일반 지식만 사용하고, 특정 조직의 내부 플레이북이나 사건 기록은 가져오지 않는다. 시나리오의 IP·도메인은 문서용 예약 공간(RFC 5737, RFC 3849, RFC 2606)만 쓴다.

## 라이선스

[MIT](LICENSE). 서드파티 출처는 [NOTICE](NOTICE), 의존성 라이선스는 [third_party/DEPENDENCIES.md](third_party/DEPENDENCIES.md)에 있다. 외부 표준, 스키마, 데이터는 각자의 라이선스를 따른다(예: VERIS 스키마는 CC BY-SA 4.0이므로 그 어휘를 이 저장소의 MIT 코드에 넣지 않는다. MITRE ATT&CK은 MITRE 라이선스). 자세한 내용은 [DESIGN.md §4](DESIGN.md#4-표준-데이터셋과-라이선스)를 참고한다.
