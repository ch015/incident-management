# 사람 판정 안내: 정답 이중 작성과 매처 판정 (초안)

> **상태: 미실시.** 도구와 양식만 있다. 외부 주석자와 판정자를 아직 확보하지 못했으므로 정답 일치도와 조건별 매처 정확도는 보고하지 않는다(DESIGN.md §5.4 3번, §6.8, v0.2 DoD).

## 1. 정답 이중 작성 (Truth Agreement)

1. 두 번째 작성자는 계열 설명 한 문단(`specs/scenarios/<family>/template.yaml`의 `title`과 플레이북 `description`)과 공개 지침만 보고, 기존 정답을 보지 않은 채 `truth` 블록(필수 단계와 가중치 1/3/9, 선후 제약)을 YAML로 쓴다. 단계 ID는 플레이북 ID를 쓰고, 플레이북에 없는 단계는 새 ID와 단계 레이블을 붙인다.
2. 일치도를 계산한다.
   ```sh
   uv run incman quality agreement specs/scenarios/s01-phishing-mailbox/template.yaml second-author/s01.yaml
   ```
   출력: R_s의 Jaccard, 공통 단계 가중치의 이차 가중 κ, 선후 결정의 Cohen κ, 한쪽에만 있는 단계.
3. 합의 전 일치도를 기록한 뒤 차이를 토론해 합의안을 만든다. 합의로 정답을 고치면 그 계열 결과에 표시한다.

## 2. 조건별 매처 판정 (Matcher Accuracy)

1. 자유 입력 조건(B0, B1, C2)의 세션 로그에서 판정표를 만든다.
   ```sh
   uv run incman quality sheet results/t3b/P01-s1 results/t3b/P02-s2 --out sheet.csv
   ```
2. 판정자 2명이 서로 보지 않고 `judge_1`, `judge_2` 열에 그 행동이 충족한 단계 ID(여러 개면 공백으로 구분, 없으면 `none`)를 적는다. `matcher_steps` 열은 가린 채 판정하는 것을 권한다.
3. 결과를 계산한다.
   ```sh
   uv run incman quality matcher-accuracy sheet.csv
   ```
   두 판정자가 일치한 항목을 기준으로 조건별 precision·recall을, 판정자 간 κ를 함께 보고한다. 목표 표본은 조건당 200건 이상이다 🎯.

## 3. T2·T3a 표본에 대해

T2 대응자와 v0.2의 스크립트 대역은 단계 이름을 그대로 적으므로 매처 판정 대상으로 쓸 수 없다. 판정 표본은 사람(T3b) 또는 실제 LLM(T3a) 로그에서만 뽑는다.
