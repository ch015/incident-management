# v0.2 결과 (합성 시나리오, 사람·실제 모델 없음)

이 디렉터리는 v0.2에서 실제로 돌린 실험의 출력이다. 독립 구현 검토(v0.2) 반영 후 다시 만들었다(정확 CI, H5 추정량, K8 역방향 칸). 각 하위 디렉터리에 `summary.json`(수치), `report.md`(표), `manifest.json`(버전, git 커밋, `git_dirty`, Python, 소요 시간)이 있다. 실행별 점수 `runs.jsonl`은 크기 때문에 넣지 않았다(t2-sweep 약 16MB). 같은 커밋에서 아래 명령을 돌리면 `summary.json`과 `report.md`가 바이트 단위로 같게 나온다.

```sh
for e in t2-main t2-sweep rq4-exceptions rq3-custody t3a-pilot; do
  uv run incman experiment run experiments/$e.yaml --out results/v0.2/$e
done
```

| 디렉터리 | 내용 | 읽을 때 주의 |
|---|---|---|
| `t2-main` | T2 규칙 기반 대응자, test 30변형 × 6조건 × k=5 = 900회 | 기계적 결과. 누락 비교(`H1_T2_analogue`)는 H1 근거가 아니다(DESIGN.md §7.1) |
| `t2-sweep` | T2 매개변수 스윕 32점 × 30변형 × 4조건 × k=3 = 11,520회 | 가정한 매개변수 범위 안에서만 |
| `rq4-exceptions` | 예외 E0/E1/E2, 격자 12점 × 50회, 365일. 감소 추정량 1 − median(E1)/median(E0) | H5는 이 모형에서 성립하지 않았다 |
| `rq3-custody` | 변조 탐지 행렬 117개 하위 칸(K8 역방향 이동 7칸 포함) | 합성 로그 1종. K8은 모든 열에서 작성자 위조로 실행 |
| `t3a-pilot` | T3a 루프 fixture 재생 12회 | **실제 모델 결과 아님**(스크립트 대역) |
