# 실사용 검증 기록 (v0.3)

"실사용 검증됨"은 **실제 공개 데이터와 공개 오픈소스 도구로 끝까지 돌려 결과를 확인한 것**에만 쓴다. 합성 fixture로만 확인한 기능은 README에 따로 표시했다.

- 확인일: 2026-12-02 (v0.3 리뷰 반영 후 다시 실행)
- 환경: MacBook(Apple Silicon, 12코어), macOS 26.5, Python 3.12.13, uv tool 설치
- incman: 0.3.0 (설치: `uv tool install <로컬 clone>`, 커밋 0369859)
- 실제 계정·원격 클러스터·남의 시스템에는 요청을 보내지 않았다. 내려받은 것은 아래 공개 릴리스와 공개 저장소뿐이다. incman에는 원격 환경을 건드리는 기능이 없다.

## 1. 대상 (고정 버전, 재배포하지 않음)

| 대상 | 버전 | 라이선스 | 고정 방법 |
|---|---|---|---|
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | 2.18.1 | GPL-3.0 | 릴리스 자산 SHA-256 (`scripts/realuse/fetch.sh`) |
| [SigmaHQ 규칙](https://github.com/SigmaHQ/sigma) `sigma_core` | r2026-07-01 | DRL 1.1 | 릴리스 자산 SHA-256 |
| Chainsaw Sigma 매핑 `sigma-event-logs-all.yml` | v2.18.1 태그 | GPL-3.0 | 파일 SHA-256 |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) (동봉 규칙 포함) | 4.5.1 | AGPL-3.0 (규칙 DRL 1.1) | 릴리스 자산 SHA-256 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 커밋 4ceed2f | GPL-3.0 | `.evtx` 278개 파일별 SHA-256 (`scripts/realuse/evtx-attack-samples.sha256`) |

이 데이터와 도구는 저장소에 커밋하지 않는다. 아래 인용은 incman의 출력 일부이며, 그 안의 규칙 제목은 SigmaHQ 규칙에서, 호스트·계정 이름은 공개 샘플 로그에서 온 것이다(NOTICE).

## 2. 실행한 명령

```sh
uv tool install ./incident-management            # UV_TOOL_DIR, UV_TOOL_BIN_DIR는 임시 디렉터리
scripts/realuse/fetch.sh  "$CACHE"               # 내려받기 + SHA-256 확인
scripts/realuse/detect.sh "$CACHE"               # Chainsaw(SigmaHQ) + Hayabusa를 EVTX 278개 전체에
uv run python scripts/realuse/http_e2e.py --incman "$(which incman)" --cache "$CACHE" --work "$WORK"
uv run python scripts/bench_workspace.py --dir "$BENCH/ws" --cases 1000 --http-seconds 60 --out "$BENCH/bench.json"
```

탐지 결과(EVTX 278개 전체):

| 도구 | 설정 | 탐지 건수 | incman 파싱 |
|---|---|---|---|
| Chainsaw 2.18.1 | `hunt -s sigma/rules -m sigma-event-logs-all.yml --jsonl` | 493 (high 473, critical 20) | 493/493, 거부 0 |
| Hayabusa 4.5.1 | `dfir-timeline -w -O -t jsonl -m medium` | 1,585 (medium 948, high 612, critical 25) | 1,585/1,585, 거부 0 |
| Hayabusa 4.5.1 | `dfir-timeline -w -m medium`(기본 CSV, 현지 시각 `+09:00`) | 1,585 | 1,585/1,585, 거부 0 |
| Hayabusa 4.5.1 | `dfir-timeline -w -O -t json -m medium`(들여쓴 객체를 이어 붙임) | 1,585 | 1,585/1,585, 거부 0 (v0.3 리뷰 전에는 파일 전체 거부) |

각 도구는 몇 초 안에 끝난다(이 기계에서 Chainsaw 2~8초, Hayabusa 3~11초. 다른 작업 부하에 따라 다름).

## 3. HTTP 끝까지 진행 (브라우저 없음, 사용자 2명)

`http_e2e.py`가 설치된 `incman`으로 작업 공간을 만들고 `incman serve`(실제 HTTP 서버, loopback)를 띄운 뒤, 로그인 → 경보 업로드 → 플레이북 진행 → 증거 → 종결 → 보고서 → 번들 검증까지 HTTP와 CLI로 진행한다. 담당자(responder)가 단계를 진행하는 동안 책임자(lead)가 같은 사건에 메모 10개를 동시에 쓴다.

결과: **검사 60개 모두 통과**(실패 0), 전체 2.4초. 원본 기록은 [http-e2e-summary.json](http-e2e-summary.json)(토큰은 가림).

| 결과 | 단계 | 출력 일부 |
|---|---|---|
| ok | cli init /private/tmp/claude-501/incman-measure/e2e/ws | incman serve            # web UI on http://127.0.0.1:8765 |
| ok | cli user add | added resp (responder); web token (shown once): incman_<redacted> |
| ok | server started | line=incman 0.3.0 web UI for /private/tmp/claude-501/incman-measure/e2e/ws on http://127.0.0.1:52454/ (Ctrl-C to stop) |
| ok | lead logs in |  |
| ok | responder logs in |  |
| ok | import Chainsaw Sigma detections over HTTP (one case per host, level >= high) | 493 records: 493 imported into 15 case(s), 0 imported before, 0 repeated in the file, 0 rejected |
| ok | list cases (CLI, server running) | ] |
| ok | chosen case | case_id=IR-2026-0003 title=MSEDGEWIN10 alerts=227 cases=15 |
| ok | lead note 0 (concurrent) |  |
| ok | assign decide-true-positive to resp |  |
| ok | lead note 1 (concurrent) |  |
| ok | step review-detections | review-detections done |
| ok | lead note 2 (concurrent) |  |
| ok | move to triage | now in triage |
| ok | lead note 3 (concurrent) |  |
| ok | soft gate stops containment | move to containment needs confirmation (soft gate); open critical steps: decide-true-positive, scope-hosts-accounts |
| ok | lead note 4 (concurrent) |  |
| ok | step decide-true-positive | decide-true-positive done |
| ok | lead note 5 (concurrent) |  |
| ok | step scope-hosts-accounts | scope-hosts-accounts done |
| ok | lead note 6 (concurrent) |  |
| ok | move to containment | now in containment |
| ok | lead note 7 (concurrent) |  |
| ok | lead note 8 (concurrent) |  |
| ok | register source EVTX as evidence (PanacheSysmon_vs_AtomicRedTeam01.evtx) | evidence E002 sha256 6903dff9f218fa027c704c8c445b74e08b952c8d71be79bd0327f1e792d4aa01 |
| ok | lead note 9 (concurrent) |  |
| ok | custody transfer to lead |  |
| ok | back-dated note |  |
| ok | fact severity |  |
| ok | observable |  |
| ok | step isolate-host | isolate-host done |
| ok | step collect-triage-data | collect-triage-data done |
| ok | skip request reset-used-accounts | skip of reset-used-accounts requested; a lead other than you must approve |
| ok | responder cannot approve | resp has role responder; this needs lead |
| ok | lead approves skip |  |
| ok | move to eradication | now in eradication |
| ok | step remove-malicious-artifacts | remove-malicious-artifacts done |
| ok | move to recovery | now in recovery |
| ok | step restore-host | restore-host done |
| ok | move to post_incident | now in post_incident |
| ok | step tune-detections | tune-detections done |
| ok | step lessons-learned | lessons-learned done |
| ok | lead closes the case | case closed |
| ok | report.html over HTTP | bytes=75719 |
| ok | report.md over HTTP | bytes=62133 |
| ok | report.json over HTTP | bytes=196306 |
| ok | report: closed, no open critical step, verification OK | verification=replay: OK anchors=35 events=265 |
| ok | verify page |  |
| ok | import Hayabusa detections (CLI, server running) | } |
| ok | hayabusa import counts | records=1585 imported=635 filtered=948 |
| ok | parse hayabusa.csv (dry run) | } |
| ok | hayabusa.csv: every record read | records=1585 rejected=0 |
| ok | parse hayabusa.json (dry run) | } |
| ok | hayabusa.json: every record read | records=1585 rejected=0 |
| ok | server stopped |  |
| ok | cli export IR-2026-0003 | check it anywhere with: python3 /private/tmp/claude-501/incman-measure/e2e/bundle/verify_bundle.py /private/tmp/claude-501/incman-measure/e2e/bundle |
| ok | standalone verify_bundle.py (separate interpreter, -I) | OK  head seq 264 hash 12719598519cb2cd6cab5d237f7863bc41cab2211356795de347c9cbd041d184 |
| ok | incman verify-bundle (with replay) | OK  head seq 264 hash 12719598519cb2cd6cab5d237f7863bc41cab2211356795de347c9cbd041d184 |
| ok | tampered bundle FAILS | seq 5: hash_mismatch: stored hash does not match the body |
| ok | incman ws verify (every case) | verified 16 cases, 1226 records in 0.08s: 16 OK, 0 FAILED |

## 4. 규모와 동시 사용 (사건 1,000건, 이벤트 약 10만 건, 사용자 2명)

`scripts/bench_workspace.py`. 데이터는 합성 경보(호스트 `.example`, 규칙 이름 임의)이고, 사건마다 경보 75건 가져오기 + 단계 10개·단계 이동·메모·사실·관찰값·증거·보관 이전·종결(10건 중 9건)을 workspace API로 실행한다. 그다음 실제 서버를 띄워 2명이 60초 동안 동시에 목록·사건 화면·메모 쓰기·HTML 보고서를 반복한다. 끝나고 모든 사건을 검증한다.

원본: [bench-1000-cases.json](bench-1000-cases.json) (incman 0.3.0, 커밋 0369859).

| 항목 | 값 |
|---|---|
| 규모 | 사건 1,000건, 이벤트 99,800개, 앵커 21,800줄, `cases.sqlite` 106 MB |
| 만들기 | 28.96초. 사건당 경보 75건 가져오기 p50 14.01 ms / p95 23.13 ms. 단계 완료(+딸린 작업) p50 0.98 ms / p95 2.2 ms |
| 사건 목록(열린 것) | p50 0.2 ms. 전체 500건 p50 1.3 ms, 검색 p50 0.15 ms |
| 사건 하나 읽기 | 처음 p50 3.02 ms, 다시 p50 0.82 ms |
| HTML 보고서(검증 포함) | p50 8.2 ms / p95 21.27 ms |
| 모든 사건 검증(`ws verify`) | 6.69초(14,916 이벤트/초), 실패 0 |
| 색인 재구성 | 4.15초 |
| HTTP 2명 동시 60초 | 요청 10,564건(175.8 req/s), **오류 0**, 끝나고 사건 1000건 검증 실패 0 |
| 지연(p50 / p95 / 최대, ms) | 목록 4.56 / 14.4 / 45.37; 사건 화면 3.71 / 11.65 / 36.59; 메모 쓰기 6.91 / 21.86 / 68.82; HTML 보고서 21.66 / 43.41 / 95.71 |

같은 기계에서도 다른 작업 부하에 따라 수치가 두 배 넘게 달랐다. 이전 실행들: HTTP 100~203 req/s, 모든 사건 검증 6.9~8.6초(독립 검토자의 재현 포함).

## 5. 큰 입력 (경보 10만 건, 300 MB)

실제 Chainsaw 출력 493줄을 레코드 번호만 바꿔 10만 줄(300 MB)로 늘린 파일을 사건 하나에 가져왔다(형식은 실제 출력 그대로, 내용 중복). 사건 하나에 이벤트 10만 개가 쌓이는 극단적인 경우다.

| 작업 | 결과 |
|---|---|
| `alert import`(새 사건 1건) | 9.5초(약 10,500 경보/초, 32 MB/초), 최대 메모리 663 MB |
| 같은 파일 다시 가져오기 | 2.2초, 10만 건 모두 "imported before"로 건너뜀 |
| `report --format html` | 5.2초(검증 포함). 경보 표는 규칙별 집계, 타임라인은 경보 500행까지 |
| `ws verify`(이벤트 100,004개) | 4.2초, OK |
| `case show` | 1.7초 |

통째로 메모리에 올리는 부분(파싱한 경보 목록, 사건 재생)이 있어 메모리는 입력 크기에 비례한다. 사건 하나에 경보를 수십만 건 넣기보다 `--group-by host`나 `--min-level`로 나누는 편이 낫다.

부하에 따라 차이가 크다. 같은 커밋 계열에서 앞선 실행은 가져오기 24.6초, 보고서 14.6초, 검증 11.2초였고, 독립 검토자의 재현은 37.5초, 26.6초, 23.8초였다(다른 작업과 함께 실행). JCS 빠른 경로를 넣기 전(커밋 440ac8f)에는 37초, 33초, 22초였다.

## 6. 확인하지 않은 것

- 브라우저 화면(사람이 보는 렌더링·접근성)은 확인하지 않았다. HTTP 응답 내용과 상태만 확인했다.
- Linux·Windows, pipx 설치, 일반 JSON/CSV 실제 파일(SIEM 내보내기), Chainsaw `--json`(배열) 실제 파일.
- 독립 검토자는 다른 공개 EVTX 묶음(mdecrevoisier/EVTX-to-MITRE-Attack, CC0)으로 Chainsaw JSONL과 Hayabusa JSONL·CSV를 거부 없이 가져오는 것을 따로 확인했다(이 저장소에는 그 결과를 커밋하지 않았다).
- 실제 대응팀의 사용(사용성, 플레이북 내용의 적절성).
