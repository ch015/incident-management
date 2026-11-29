# incident-management

> **상태: 설계 단계 (v0.1-rc, 코드 없음).** 설계 문서는 [DESIGN.md](DESIGN.md)에 있다. 독립 설계 검토를 반영했다(검토 기록은 저장소 밖에 별도 보관).

보안 사고 대응 수명주기(탐지 → 분류 → 격리 → 근절 → 복구 → 사후검토)를 다루는 **연구용 오픈소스 사고 관리 엔진**이다. 다음 질문에 답하는 것이 목표다.

- **플레이북을 구조화**(단계 그래프, 선후 제약, 경고형 게이트)하면 필수 단계 누락이 줄어드는가? 그 대가로 대응 시간이 늘어나는가?
- 엔진이 **자동으로 만든 타임라인**은 수동 기록보다 완전하고 정확한가?
- 해시 체인 기반 **증거 연계(chain of custody)** 로그는 공격자 능력과 앵커 방식에 따라 어떤 변조를 탐지하고, 무엇을 탐지하지 못하는가?
- 위험 수용/예외의 **만료 감사와 자동 재검토**는 수동 추적보다 방치 기간을 줄이는가?

모든 평가는 **합성 시나리오**로 한다. 실제 사고 데이터는 쓰지 않는다. 대응자는 규칙 기반 시뮬레이션 모형, LLM 에이전트, 동의한 사람 참가자이며, 계층마다 주장할 수 있는 범위를 제한한다([DESIGN.md §7.1](DESIGN.md#71-평가-계층)).

## 주요 구성 (계획)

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
| v0.1 | (착수 조건: 관련 연구 조사) 엔진 핵심, 해시 체인·앵커, 플레이북 형식, 자동 타임라인, 결정론 속성 테스트 |
| v0.2 | 시나리오 생성기(공개 10계열 + 보류 2계열)와 채점기, **정답 일치도·조건별 매처 정확도 측정**, 사전 등록 초안 |
| v0.3 | 시뮬레이션과 LLM 대응자 실험(파일럿 → 예산·표본 확정 → 본 실행). 파일럿 전 비용 추정치는 [DESIGN.md §7.3](DESIGN.md#73-t3a-llm-대응자-설정) |
| v0.4 | 증거 연계 기대 탐지 행렬 검증 |
| v0.5 | 예외 거버넌스(E0/E1/E2), CACAO/STIX/VERIS 상호운용성 |
| v0.6~v0.9 | 사람 대상 테이블탑 실험(H1, AB/BA 교차), 지표 동결 |
| v1.0 | 사양 동결, 보류 결과와 외부 재작성 정답 재채점 결과 공개 |

## 기여

기여 가이드(CONTRIBUTING.md)는 v0.1에서 추가한다. 핵심 원칙은 **클린룸**이다. 공개 표준, 공개 도구 문서, 공개 데이터셋, 일반 지식만 사용하고, 특정 조직의 내부 플레이북이나 사건 기록은 가져오지 않는다. 시나리오의 IP·도메인은 문서용 예약 공간(RFC 5737, RFC 3849, RFC 2606)만 쓴다.

## 라이선스

[MIT](LICENSE). 외부 표준, 스키마, 데이터는 각자의 라이선스를 따른다(예: VERIS 스키마는 CC BY-SA 4.0이므로 그 어휘를 이 저장소의 MIT 코드에 넣지 않는다. MITRE ATT&CK은 MITRE 라이선스). 자세한 내용은 [DESIGN.md §4](DESIGN.md#4-표준-데이터셋과-라이선스)를 참고한다.
