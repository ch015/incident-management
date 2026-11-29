# incident-management

> **상태: v0.1 (엔진 핵심 구현).** 설계 문서는 [DESIGN.md](DESIGN.md)에 있다. v0.1에서 실제로 되는 것과 아직 안 되는 것은 아래 [v0.1에서 되는 것과 안 되는 것](#v01에서-되는-것과-안-되는-것)에 구분해 두었다. 독립 설계 검토를 반영했다(검토 기록은 저장소 밖에 별도 보관).

보안 사고 대응 수명주기(탐지 → 분류 → 격리 → 근절 → 복구 → 사후검토)를 다루는 **연구용 오픈소스 사고 관리 엔진**이다. 다음 질문에 답하는 것이 목표다.

- **플레이북을 구조화**(단계 그래프, 선후 제약, 경고형 게이트)하면 필수 단계 누락이 줄어드는가? 그 대가로 대응 시간이 늘어나는가?
- 엔진이 **자동으로 만든 타임라인**은 수동 기록보다 완전하고 정확한가?
- 해시 체인 기반 **증거 연계(chain of custody)** 로그는 공격자 능력과 앵커 방식에 따라 어떤 변조를 탐지하고, 무엇을 탐지하지 못하는가?
- 위험 수용/예외의 **만료 감사와 자동 재검토**는 수동 추적보다 방치 기간을 줄이는가?

모든 평가는 **합성 시나리오**로 한다. 실제 사고 데이터는 쓰지 않는다. 대응자는 규칙 기반 시뮬레이션 모형, LLM 에이전트, 동의한 사람 참가자이며, 계층마다 주장할 수 있는 범위를 제한한다([DESIGN.md §7.1](DESIGN.md#71-평가-계층)).

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) (0.12 이상에서 확인). Python은 3.12, 3.13, 3.14를 지원하며, 로컬에 없으면 uv가 `.python-version`(3.12)에 맞춰 내려받는다. 의존성은 `uv.lock`으로 고정되어 있다.

```sh
git clone https://github.com/ch015/incident-management.git
cd incident-management
uv sync --locked                 # 설치 (lock 파일 그대로)
uv run pytest                    # 전체 테스트 (로컬 fixture만, 네트워크 없음)
uv run incman demo --out out/demo
uv run incman verify out/demo/case.sqlite --case case-demo-7 \
    --anchors out/demo/anchors.jsonl --mac-key-file out/demo/verifier.key \
    --playbook src/incman/samples/phishing-mailbox.yaml
uv run incman timeline out/demo/case.sqlite --case case-demo-7 --summary
```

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

앵커로만 잡힌 경우 출력은 변조 위치를 한 레코드로 짚지 않고 범위로 준다(`anchors place the change in seq 16..23`: 마지막으로 일치한 앵커 다음부터 처음 어긋난 앵커까지). 레코드 단위 증거(해시·체인·MAC 불일치)가 있으면 `first bad seq`로 보고한다. 변조 모드: K1 = `--mode edit`, K2 = `--mode delete`, K9 = `--mode truncate`, K7(전체 재작성) = `--mode edit --seq 0 --recompute`. `--recompute`가 없으면 공격자 A0, 있으면 A1이다.

선택 단계(네트워크 필요, 테스트와 분리): RFC 8785 참조 구현의 테스트 데이터와 RFC 8785 원문(부록 B 숫자 예제용)을 내려받아 SHA-256을 확인한 뒤 참조 벡터 테스트를 돌린다. 내려받지 않으면 이 13개 테스트는 skip된다. 내려받은 뒤에도 프로젝트 정규화 경로 비교 중 5개는 입력이 프로젝트 규칙 밖이라 skip된다(아래 알려진 제약).

```sh
uv run python scripts/fetch_jcs_vectors.py
uv run pytest tests/test_jcs_reference.py
```

비밀값: HMAC 앵커(M) 키만 있다. `.env_template`에 동작하지 않는 자리표시값이 있고, 실제 키는 `--mac-key-file` 또는 환경 변수 `INCMAN_MAC_KEY`(64자 이상 hex)로 준다. `.env`와 `*.key`는 `.gitignore`에 들어 있다.

## v0.1에서 되는 것과 안 되는 것

**되는 것 (구현과 테스트 있음)**

| 기능 | 위치 | 확인 방법 |
|---|---|---|
| append-only 이벤트 저장소(SQLite, UPDATE/DELETE 트리거 거부) | `src/incman/core/store.py` | `tests/test_store_chain.py` |
| RFC 8785 JCS 정규화 + 프로젝트 제한(부동소수점 금지, NFC, null 필드 제거, 안전 정수 범위) | `core/canon.py` | 자체 벡터 + 참조 벡터(내려받은 경우) |
| 해시 체인 `hash = SHA-256(JCS(body))`, 사건 ID 기반 genesis | `core/event.py` | 해시 정의 테스트 |
| 앵커 H(외부 머리 해시 파일, m 이벤트마다 + 종료 시점)와 M(레코드별 HMAC-SHA-256) | `core/anchor.py` | `tests/test_tamper_matrix.py` |
| 무결성 검증기(본문 타입 검사 포함, 읽기 전용), 위치 보고(레코드 단위는 first bad seq, 앵커만으로는 범위), 앵커 대응 수와 마지막 앵커 이후 레코드 수 | `core/verify.py`, `incman verify` | `tests/test_verify_*.py`, `tests/test_cli_readonly.py` |
| 변조 도구: K1 수정, K2 삭제, K7 전체 재작성(`edit --seq 0 --recompute`), K9 꼬리 절단 × A0/A1 | `core/tamper.py`, `incman tamper` | 기대 탐지 행렬의 해당 칸과 일치 |
| 가상 시계, 시드 계층 | `core/clock.py`, `core/seeds.py` | `tests/test_clock_seeds.py` |
| 6단계 상태 기계(한 단계씩 전진, 후퇴 허용·횟수 기록) | `case/phases.py` | `tests/test_engine.py` |
| 플레이북 YAML 형식 v0(단계, 선후 관계, 조건 `when`), 검증, 안정적 위상 정렬 | `playbook/model.py`, `incman playbook` | `tests/test_playbook.py` |
| 게이트 none/soft/hard, 건너뜀(사유 + 행위자와 다른 승인자). 조건부 치명 단계는 한 번 적용되면 계속 게이트 대상(사실을 되돌려도 빠지지 않음). 플레이북으로 연 사건은 같은 플레이북 없이 다시 열 수 없음 | `case/engine.py` | 엔진·게이트 우회·속성 테스트 |
| 상태 = 로그 투영. 엄격 재생으로 엔진을 우회한 기록 탐지(중복 `case_opened`, 없는 단계, 승인 없는 건너뜀, 게이트 우회 등), `incman verify --playbook` | `case/state.py` | `tests/test_replay_strict.py` |
| 자동 타임라인(event_time/record_time 분리, 요약 타임라인, JSON/Markdown) | `timeline/projection.py`, `incman timeline` | 속성 테스트 |
| T1 속성 테스트: hard 게이트 우회 불가(재열기·사실 뒤집기 포함), 거부된 호출은 로그에 흔적 없음, 투영 완전성, 바이트 결정론 | `tests/test_properties.py`, `tests/test_determinism.py` | hypothesis(derandomize) |

**안 되는 것 (설계에만 있음)**

- 시나리오 생성기, 정답 형식, 채점기, 지표 계산(v0.2). 데모는 고정 스크립트이며 T2 대응자 모형이 아니다.
- B0 서술형·B1 체크리스트 렌더러, 실험 조건 구성(v0.2).
- LLM 대응자, 응답 캐시, 비용 계측(v0.3). v0.1에는 LLM이나 클라우드를 호출하는 코드가 없다.
- 변조 주입기 전체(K1~K9 × A0~A2 × N/H/M)와 행렬 전체 검증(v0.4). v0.1은 위 표의 칸만 검증한다. 증거 레지스트리·custody 이벤트도 v0.4.
- 예외 레지스트리와 E0/E1/E2(v0.5).
- CACAO 2.0 / STIX 2.1 / VERIS 내보내기(v0.5). 플레이북 YAML의 `when`은 CACAO `if-condition`의 단순 대체이고, CACAO로 내보내지 않는다.
- HTTP API, 웹 UI(v0.6). Dockerfile, CITATION.cff(이후 버전).

**알려진 제약**

- 행위자와 승인자는 등록부 없이 문자열로 기록한다. "다른 승인자" 규칙은 대소문자와 앞뒤 공백만 무시하고 비교하며, 실제로 다른 사람인지는 확인하지 못한다.
- 요약 타임라인에 들어가는 이벤트 유형(현재 메모·관찰값 제외)은 v0.2 사전 등록 전에 정답 `G_s` 정의와 함께 확정한다.
- 참조 벡터 중 프로젝트 정규화 경로로도 비교하는 것은 `french.json` 하나다. 나머지는 실수, 배열 안 null, NFC가 아닌 문자열을 포함해 프로젝트 규칙상 거부되거나 바뀌므로 그 비교는 skip된다(원 JCS 계층 비교는 모두 실행).
- HMAC 키는 설계상 검증자만 가져야 하지만, v0.1에서는 쓰는 프로세스가 같은 키로 서명한다. 키 분리는 배치 방식의 문제로 남겨 두었다.
- SQLite 트리거는 사고나 단순 오용만 막는다. 파일 쓰기 권한이 있는 공격자는 트리거를 지울 수 있다. 무결성은 해시 체인과 앵커에 의존한다.
- `rfc8785` 패키지의 마지막 릴리스는 2024-09다. 참조 벡터 테스트로 확인했지만 내려받기 단계를 돌려야 실행된다.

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

- 실제 시스템에 명령을 실행하는 SOAR 커넥터 (모든 조치는 모의 실행, 플레이북은 `manual` 명령만)
- 탐지 엔진, SIEM, 위협 인텔리전스 플랫폼
- LLM 모델 간 순위 비교
- 법정 증거능력 보장
- 실제 사고 데이터나 개인정보 처리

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
| v0.1 | **구현됨**: 엔진 핵심, 해시 체인·앵커, 플레이북 형식, 자동 타임라인, 결정론 속성 테스트. 관련 연구 조사는 [docs/related-work.md](docs/related-work.md)(웹 검색 기반, 체계 검색은 v0.2 전 보강) |
| v0.2 | 시나리오 생성기(공개 10계열 + 보류 2계열)와 채점기, **정답 일치도·조건별 매처 정확도 측정**, 사전 등록 초안 |
| v0.3 | 시뮬레이션과 LLM 대응자 실험(파일럿 → 예산·표본 확정 → 본 실행). 파일럿 전 비용 추정치는 [DESIGN.md §7.3](DESIGN.md#73-t3a-llm-대응자-설정) |
| v0.4 | 증거 연계 기대 탐지 행렬 검증 |
| v0.5 | 예외 거버넌스(E0/E1/E2), CACAO/STIX/VERIS 상호운용성 |
| v0.6~v0.9 | 사람 대상 테이블탑 실험(H1, AB/BA 교차), 지표 동결 |
| v1.0 | 사양 동결, 보류 결과와 외부 재작성 정답 재채점 결과 공개 |

## 기여

[CONTRIBUTING.md](CONTRIBUTING.md)를 따른다. 핵심 원칙은 **클린룸**이다. 공개 표준, 공개 도구 문서, 공개 데이터셋, 일반 지식만 사용하고, 특정 조직의 내부 플레이북이나 사건 기록은 가져오지 않는다. 시나리오의 IP·도메인은 문서용 예약 공간(RFC 5737, RFC 3849, RFC 2606)만 쓴다.

## 라이선스

[MIT](LICENSE). 서드파티 출처는 [NOTICE](NOTICE), 의존성 라이선스는 [third_party/DEPENDENCIES.md](third_party/DEPENDENCIES.md)에 있다. 외부 표준, 스키마, 데이터는 각자의 라이선스를 따른다(예: VERIS 스키마는 CC BY-SA 4.0이므로 그 어휘를 이 저장소의 MIT 코드에 넣지 않는다. MITRE ATT&CK은 MITRE 라이선스). 자세한 내용은 [DESIGN.md §4](DESIGN.md#4-표준-데이터셋과-라이선스)를 참고한다.
