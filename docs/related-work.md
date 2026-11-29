# 관련 연구 조사 (related-work.md)

- 작성일: 2026-11-29
- 목적: DESIGN.md §13 v0.1 착수 조건 중 "관련 연구 조사 문서"를 채우고, §1.1의 차별점이 선행 연구와 겹치지 않는지 확인한다.
- 상태: **v0.2 사전 등록 전까지 계속 보강한다.** 아래는 체계적 문헌고찰이 아니다. 검색 범위와 한계는 §1에 적었다.

> **표기**(DESIGN.md와 같음)
> - ✅ 1차 출처로 확인: arXiv API 메타데이터와 본문(HTML), 출판사 DOI 메타데이터(Crossref), PubMed, RFC Editor, NIST CSRC, 학회 페이지, 저자 공개 PDF.
> - ⚠️ 미확인: 일반 지식이나 2차 자료에 기반함.
>
> 확인 수준은 항목마다 **서지**(제목·저자·발행처·날짜), **초록**, **본문**(해당 절을 직접 읽음)으로 나누어 적는다. 수치는 본문이나 초록에서 직접 읽은 것만 옮긴다.

## 1. 방법과 한계

- **검색**: 일반 웹 검색 7회(2026-11-29)로 후보를 찾았다. 질의 주제는 다음과 같다.
  - LLM 보안 운영·사고 대응 벤치마크
  - 플레이북 사용성 연구
  - 에이전트 절차 준수
  - 위험 수용·예외 관리
- **확인**: 후보마다 1차 출처를 직접 조회했다(arXiv API와 HTML 본문, Crossref, PubMed, RFC Editor, NIST CSRC, USENIX 페이지, 저자 공개 PDF). 검색 결과의 요약 문장은 근거로 쓰지 않았다.
- **한계**:
  - 학술 데이터베이스(ACM DL, IEEE Xplore, Scopus)를 체계적으로 검색하지 않았다. 검색어 몇 개로 찾은 문헌이라 **누락이 있을 수 있다** ⚠️.
  - 유료 논문은 출판사 초록이나 메타데이터까지만 확인했다.
  - 2026년 arXiv 사전 인쇄본 다수는 동료 심사를 거치지 않았다.
- **다음 보강 시점**: v0.2 사전 등록 초안 전. 학술 데이터베이스 검색을 추가하고, 검색식과 결과 수를 이 문서에 남긴다.

## 2. LLM 기반 보안 운영·사고 대응 벤치마크

이 프로젝트와 비교할 때 보는 축은 세 가지다. 첫째, 무엇을 실험 조건으로 바꾸는가(모델인가, 지침 형식인가). 둘째, 대응자에게 지침을 주는가. 셋째, 어떻게 채점하는가.

| 작업 | 과제와 데이터 | 바꾸는 것 | 지침 제공 | 채점 | 확인 수준 |
|---|---|---|---|---|---|
| **SIABench**: Jajodia et al., *Before You Hand Over the Wheel: Evaluating LLMs for Security Incident Analysis*, arXiv 2603.06422 (2026-03-06) | 심층 분석 시나리오 25개, 경보 분류 시나리오 135개. LLM 11종 | 모델, 에이전트 구성요소 | 플레이북·체크리스트를 주지 않음 | 해결 여부(Fully/Partially), 실패 유형 | ✅ 초록·본문(DESIGN §1.1에 정리) |
| **Elastic Security Labs**, *Benchmarking the Agentic SOC* (2026-08-05) | 합성 침입 1개, 프롬프트 21개 | 모델만 | 2단계 플레이북 하나로 고정 | 블라인드 1~10점 루브릭 | ✅ 본문(DESIGN §1.1) |
| **CyberSOCEval**: Deason et al., arXiv 2509.20166 (v1 2025-09-24, v2 2025-11-10). CyberSecEval 4에 포함 | 악성코드 분석(샌드박스 실행 보고서 JSON)과 위협 인텔리전스 보고서 추론 | 모델, 입력 표현(텍스트/이미지) | 해당 없음(문항형) | 정답이 여러 개일 수 있는 객관식. 정확도(정답 선택지를 빠짐없이, 그리고 정답만 고른 비율)와 Jaccard | ✅ 초록·본문(형식과 지표 절) |
| **ExCyTIn-Bench**: Wu et al., *Evaluating LLM agents on Cyber Threat Investigation*, arXiv 2507.14201 (v1 2025-07-14, v3 2026-05-01) | 통제된 Azure 테넌트, Microsoft Sentinel 등의 로그 테이블 57개, 질문 7,542개. 조사 그래프의 노드 쌍에서 LLM으로 질문 생성 | 모델 | 해당 없음(질의응답형) | 그래프 경로 기반 보상(중간 단서 부분 점수). 최고 0.606 | ✅ 초록·본문 일부 |
| **AuditBench**: Anand et al., *Benchmarking and Exploring the Capabilities of LLMs for Attack Investigations*, arXiv 2606.10281 (v1 2026-06-09, v2 2026-09-26) | Linux·Windows 감사 로그, 조사 시나리오 50개 이상, 로그 조사 과제 4종. LLM 5종 | 모델 크기, 데이터 표현, 청크 크기, **프롬프트 버전(v1/v2)**, 판정 해석 | 프롬프트에 과제 정의와 ATT&CK 설명을 넣음. v2는 구체성과 예시를 더함 | F1 등 탐지 지표, 설명 품질, 오류 유형 | ✅ 초록·본문(§4.2.2, §5.4) |
| **SecRespond**: Wang et al., *Benchmarking AI Agents for Real-World Post-Compromise Incident Response*, arXiv 2607.26791 (2026-07-29) | 침해된 클라우드 호스트 10개(디스크 스냅샷과 보안 제품의 경보·스캔 결과). ATT&CK 기법 21개. OpenCode 하네스 위에서 LLM 23종 | 모델. 추가로 **절차 지침("skills") 제공 여부**(§4.5) | 기본 조건은 지침 없음. 비교 조건에는 실사용 사고 대응 제품에서 추린 일반 조사 절차와 보고서·조치 템플릿을 줌(범위별 정답은 제외) | 범위별 체크포인트(통과/실패 기준) 대비 **LLM-as-a-Judge**(판정 모델 3개) | ✅ 초록·본문(§3, §4.2, §4.5) |
| **DiagChain**: Liu et al., arXiv 2608.03591 (2026-08-04) | 공격 체인 재구성 시나리오 69개(MAIN-69), 참조 단계 849개. LLM 6종 | 모델, 검색·스캐폴드 구성 | 출력 형식 규칙과 자체 점검 체크리스트를 프롬프트에 넣음 | 단계별 진단 지표 5개(누락·순서 포함) | ✅ 초록·본문 일부 |
| **CTIBench**: Alam et al., arXiv 2406.07599 (2024-06-11) | 위협 인텔리전스 지식 데이터셋 | 모델 | 해당 없음 | 문항 정답률 | ✅ 초록 |

**정리**
- 대부분의 작업은 **모델(또는 에이전트 구성)을 바꾸고 지침을 고정하거나 주지 않는다.** 질문은 "어느 모델이 잘하는가"다.
- **SecRespond §4.5가 이 프로젝트의 RQ1에 가장 가깝다.**
  - 같은 모델에 절차 지침을 주거나 주지 않는 비교를 하고, 지침을 주면 체크포인트 점수, 특히 조치 계획 점수가 오른다고 보고한다(본문 Figure 5, 6).
  - 다만 비교 대상은 **지침의 유무**다. 같은 내용을 서술형, 체크리스트, 구조화 그래프처럼 **다른 형식**으로 주는 비교가 아니다.
  - 채점은 LLM 판정이고, 시간 지표와 게이트 조건은 없다.
  - 한 번 실행한 결과를 그대로 보고하는지, 반복해 측정했는지는 이번에 확인하지 않았다 ⚠️.
- **AuditBench의 프롬프트 v1/v2 비교**는 지침의 구체성을 바꾼 것이다. 결과는 탐지 F1로 보고하며, 절차 단계의 누락은 측정하지 않는다.
- 이 프로젝트가 다루지만 위 작업들에 없는 것:
  - **내용을 같게 맞춘 형식 비교**(B0/B1/C1, DESIGN §7.2)
  - **soft/hard 게이트** 조건
  - **결정론적 채점**(LLM 판정 없음)
  - 시간 지표(TTC_decl)
  - **자동 타임라인** 조건
  - 같은 이벤트 로그에서 custody와 예외 거버넌스까지 함께 측정

## 3. 사람 대상 플레이북 연구

| 작업 | 내용 | 이 프로젝트와의 관계 | 확인 수준 |
|---|---|---|---|
| Stevens, Votipka, Dykstra, Tomlinson, Quartararo, Ahern, Mazurek, *How Ready is Your Ready? Assessing the Usability of Incident Response Playbook Frameworks*, CHI 2022, doi:10.1145/3491102.3517559 | 연구 1: 보안 전문가 12명이 플레이북 설계 프레임워크 두 가지로 플레이북을 각각 두 개씩 작성했고, 전문가가 정확도를 평가했다. 연구 2: 실제 SOC에서 사전 통보 없는 위협 연습을 하며 5명이 플레이북을 쓰는 모습을 관찰했다(n=5). 초록에 따르면 플레이북은 "효과에 대해 실증 평가된 적이 없다". 결과는 플레이북이 대응을 단순화·지원할 수 있지만, 그 프레임워크로 만든 플레이북은 실제 사용에 필요한 세부가 부족하고, 특히 초급자에게 그렇다는 것이다 | 사람 대상 플레이북 효과의 현장 근거. 통제 비교(형식 간 무작위 배정)가 아니고 표본이 작다. T3b(DESIGN §7.4)가 다룰 공백을 보여 준다 | ✅ 서지(Crossref)·초록·본문 일부(저자 공개 PDF) |
| Schlette, Empl, Caselli, Schreck, Pernul, *Do You Play It by the Books? A Study on Incident Response Playbooks and Influencing Factors*, IEEE S&P 2024, pp. 3625–3643, doi:10.1109/SP54263.2024.00060 | 공개 플레이북 1,217개 분석, 온라인 조사(147명), 심층 인터뷰(9명). 실무자와 조직이 플레이북을 정의하는 방식에 본질적인 모호함이 있고, 공개 플레이북은 그대로 쓸 수 없다고 보고한다 | 플레이북 형식이 표준화되어 있지 않다는 근거. B0(서술형)의 구성 타당도 논의(DESIGN §12)와 연결된다. 효과 측정 연구는 아니다 | ✅ 서지(Crossref)·초록(Semantic Scholar API가 제공한 출판사 초록) / 본문 ⚠️(비공개) |
| *Operationalizing Cybersecurity Knowledge: Design, Implementation & Evaluation of a Knowledge Management System for CACAO Playbooks*, arXiv 2503.05206 (2025-03-07) | CACAO 플레이북 관리·수명주기 도구의 설계와 평가 | CACAO 도구가 부족하다는 근거. 이 프로젝트의 CACAO 내보내기(v0.5)는 실험 산출물이고 관리 도구가 아니다 | ✅ 초록 |

## 4. 체크리스트 효과 (분야 외 근거)

| 작업 | 내용 | 관계 | 확인 수준 |
|---|---|---|---|
| Haynes et al., *A Surgical Safety Checklist to Reduce Morbidity and Mortality in a Global Population*, NEJM 360(5):491–499, 2009, doi:10.1056/NEJMsa0810119 | 19개 항목 체크리스트를 도입하기 전과 후를 비교 | H1의 분야 외 사전 근거 | ✅ 서지(PubMed). 효과 수치는 인용하지 않음 |
| Urbach et al., *Introduction of Surgical Safety Checklists in Ontario, Canada*, NEJM 370(11):1029–1038, 2014, doi:10.1056/NEJMsa1308261 | 온타리오주 병원들이 체크리스트를 도입한 시점을 자연 실험으로 보고 도입 전후를 비교했다. 초록 결론: 체크리스트 도입은 수술 사망률이나 합병증의 유의한 감소와 연관되지 않았다("was not associated with significant reductions in operative mortality or complications") | **반대 방향의 근거**. 체크리스트의 효과는 도입 방식과 맥락에 달려 있을 수 있다. H1을 일반화하지 말아야 할 이유이며, DESIGN §12 "합성 시나리오의 현실성"과 같은 맥락이다 | ✅ 서지(Crossref)·초록 결론(PubMed 24620866) / 본문 ⚠️(미정독) |
| Hales & Pronovost, *The checklist—a tool for error management and performance improvement*, Journal of Critical Care 21(3):231–235, 2006, doi:10.1016/j.jcrc.2006.06.002 | 체크리스트를 오류 관리 도구로 다룬 개관 | 배경 | ✅ 서지 / 내용 ⚠️ |
| Degani & Wiener, *Human Factors of Flight-Deck Checklists: The Normal Checklist*, NASA CR-177549, 1990-05 | 비행 체크리스트 설계 지침 | B1 렌더링 설계 참고 | ✅ 서지(NASA NTRS) / 본문 지침 ⚠️ |

## 5. LLM 에이전트의 절차 준수와 구조화된 지시

| 작업 | 내용 | 관계 | 확인 수준 |
|---|---|---|---|
| *MENTOR: Procedural Shielding of Tool-Using LLM Agents*, arXiv 2610.17039 (2026-10-12) | 자연어 절차 매뉴얼에서 이력에 의존하는 런타임 실드를 만든다. 금지만 하지 않고, 절차를 지키며 진행할 수 있는 안내도 준다. 초록에 따르면 도구 호출을 막기만 하면 에이전트가 올바르게 진행할 방법을 알지 못한다 | 엔진 게이트(soft는 경고, hard는 차단)와 같은 계열의 생각이다. hard 게이트 비용(DESIGN §2.1 RQ1)을 해석할 때 참고한다 | ✅ 초록 / 본문 ⚠️ |
| *Signed but Not Safe: Requirement Integrity in Multi-Agent LLM Handoffs*, arXiv 2611.07483 (v1 2026-11-05) | 사전 등록 연구. 자유 텍스트, 구조화 JSON, 서명한 요구사항 목록 형식의 인계를 결정론적으로 채점할 수 있는 합성 과제에서 비교한다 | **방법론이 가깝다**(사전 등록, 합성 과제, 결정론적 채점, 형식 비교). 다만 영역이 다르다(다중 에이전트 인계, 보안 사고 대응 아님) | ✅ 초록 / 본문 ⚠️ |

## 6. 변조 탐지 로그와 시각 증명 (RQ3)

| 작업 | 내용 | 관계 | 확인 수준 |
|---|---|---|---|
| Schneier & Kelsey, *Secure audit logs to support computer forensics*, ACM TISSEC 2(2):159–176, 1999, doi:10.1145/317087.317089 | 변조 탐지 감사 로그의 고전적 설계 | 이 프로젝트의 해시 체인과 MAC 앵커(H, M)는 새 기법이 아니다. 기존 기법을 공격자 능력별 **기대 탐지 행렬**(DESIGN §5.5)로 검증하는 것이 이 프로젝트의 일이다 | ✅ 서지(Crossref) / 기법 세부(키 진화 등) ⚠️ 일반 지식 |
| Ma & Tsudik, *A new approach to secure logging*, ACM Transactions on Storage, 2009-03, doi:10.1145/1502777.1502779 (학회판 LNCS 2008, doi:10.1007/978-3-540-70567-3_4) | 전방 보안 로그 봉인 | 꼬리 절단(K9) 탐지 한계(§5.5 ⑥)를 논의할 때의 참고 | ✅ 서지 / 내용 ⚠️ |
| Crosby & Wallach, *Efficient Data Structures for Tamper-Evident Logging*, 18th USENIX Security Symposium, 2009 | 트리 기반 변조 탐지 이력 구조 | 해시 체인의 선형 감사 비용에 대한 대안. v0.1은 체인만 쓴다 | ✅ 서지(USENIX 페이지) / 내용 ⚠️ |
| RFC 9162, *Certificate Transparency Version 2.0*, 2021-12, Experimental, RFC 6962를 폐지(obsoletes) | 공개 append-only Merkle 로그 | 외부 앵커 위치(DESIGN §15 3번)의 후보 계열 | ✅(RFC Editor 메타데이터) |
| RFC 3161 | 타임스탬프 프로토콜 | DESIGN §8.2에 정리 | ✅(DESIGN §14) |

## 7. 타임라인 재구성 (RQ2)

| 작업 | 내용 | 관계 | 확인 수준 |
|---|---|---|---|
| Hargreaves & Patterson, *An automated timeline reconstruction approach for digital forensic investigations*, Digital Investigation, 2012-08, doi:10.1016/j.diin.2012.05.006 | 저수준 포렌식 이벤트에서 고수준 타임라인을 자동으로 재구성 | 이 프로젝트의 자동 타임라인은 포렌식 아티팩트가 아니라 **대응 활동 기록**(엔진 이벤트)의 투영이다. 대상이 다르다 | ✅ 서지 / 내용 ⚠️ |
| Breitinger, Studiawan, Hargreaves et al., *SoK: Timeline based event reconstruction for digital forensics: Terminology, methodology, and current challenges*, Forensic Science International: Digital Investigation 53, 2025-07, doi:10.1016/j.fsidi.2025.301932 | 타임라인 기반 사건 재구성의 용어·방법론 정리 | Recall@Δ 등 타임라인 지표의 용어를 정할 때(v0.2) 참고할 후보 | ✅ 서지 / 내용 ⚠️(다음 보강 시 정독) |

## 8. 연습과 테이블탑

| 작업 | 내용 | 관계 | 확인 수준 |
|---|---|---|---|
| NIST SP 800-84, *Guide to Test, Training, and Exercise Programs for IT Plans and Capabilities*, 2006-09 | 테이블탑을 포함한 연습 프로그램 지침 | T3b 테이블탑 실험 프로토콜(v0.6)의 참고 | ✅(CSRC 페이지, 발행일). 철회 표시는 페이지에서 찾지 못함 |

## 9. 위험 수용·예외 거버넌스 (RQ4)

- 검색 1회로는 예외 만료나 재검토 지연을 측정한 **동료 심사 연구를 찾지 못했다** ⚠️. 결과는 실무 안내, 벤더 조사, 도구 문서뿐이었다.
- 따라서 RQ4는 "이 주제의 통제 비교가 드물다"는 가정 위에 있다. v0.5 전에 학술 데이터베이스로 다시 검색한다(검색어 후보: security exception, policy waiver, risk acceptance expiry).

## 10. 차별점 재평가 (DESIGN §1.1 갱신의 근거)

이번 조사로 바뀐 것과 유지되는 것은 다음과 같다.

1. **"지침을 주면 LLM 사고 대응이 나아지는가"는 이미 다뤄졌다.** SecRespond §4.5의 절차 지침 유무 비교와 AuditBench의 프롬프트 구체성 비교가 있다. 이 프로젝트가 지침 제공 효과 자체를 새 질문으로 내세우면 안 된다.
2. **유지되는 차별점**(이번 조사 범위 안에서 같은 설계를 찾지 못함 ⚠️ 누락 가능성 있음):
   - 내용을 같게 맞춘 **형식 비교**(서술형 / 체크리스트 / 구조화 그래프)
   - **게이트 강도**(soft/hard)를 조건으로 두고, hard는 강제 비용으로만 분석
   - **자동 타임라인**과의 2×2 설계
   - LLM 판정 없는 **결정론적 채점**과 **사전 등록**
   - 같은 이벤트 로그에서 custody 무결성(기대 탐지 행렬)과 예외 거버넌스까지 측정
   - 규칙, LLM, 사람 대응자를 같은 시나리오로 평가하는 계층 구조
3. **사람 대상 근거는 얇고 엇갈린다.**
   - 보안 분야: Stevens 2022는 소표본 현장 관찰이고 통제 비교가 아니다.
   - 의료 분야: Haynes 2009와 Urbach 2014의 결과가 엇갈린다.
   - 따라서 H1은 효과가 있다는 전제가 아니라 **검증할 가설**로 다루고, T3a(LLM) 결과를 사람에게 일반화하지 않는다는 DESIGN §12의 제한을 유지한다.
4. **변조 탐지 로그 기법은 새롭지 않다.** RQ3의 기여는 기법이 아니라 공격자 능력 × 앵커 방식별 **기대 행렬과 구현의 일치 검증**이다. README와 DESIGN에서 해시 체인을 새 기법처럼 쓰지 않는다.

## 11. 남은 확인 항목

| 항목 | 이유 | 다음 확인 |
|---|---|---|
| 학술 데이터베이스 체계 검색(ACM DL, IEEE Xplore, Scopus) | 이번에는 웹 검색 7회로 후보를 찾음 | v0.2 사전 등록 초안 전 |
| SecRespond §4.5의 반복 측정과 효과 크기 | 본문 해당 절만 읽음 | v0.2 전 |
| Schlette 2024 본문 | 비공개(출판사 초록만) | 저자 공개본이 있으면 v0.2 전 |
| Urbach 2014 본문, Haynes 2009 효과 수치 | 서지와 초록 수준 | T3b 설계 문서(v0.6) 전 |
| MENTOR, Signed but Not Safe 본문 | 초록만 읽음 | v0.3(LLM 대응자) 전 |
| 변조 탐지 로그 문헌 내용(Schneier & Kelsey, Ma & Tsudik, Crosby & Wallach) | 서지만 1차 확인, 내용은 일반 지식 | v0.4(증거 연계) 전 |
| 타임라인 SoK(Breitinger et al. 2025) | 서지만 확인 | v0.2(타임라인 지표 확정) 전 |
| 예외 거버넌스 학술 문헌 | 검색 1회에서 찾지 못함 | v0.5 전 |
