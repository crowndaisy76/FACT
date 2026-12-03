# FACT

Windows 환경에서 OS 잠금이 걸린 주요 포렌식 아티팩트 11종을 원시 볼륨(`\\.\C:`)에서 직접 수집·파싱하고, 타임라인 상관분석 결과를 STIX 2.1 형식으로 출력하는 Rust 기반 단독 실행 CLI 도구입니다.

## 주요 기능 및 처리 흐름

1. **원시 볼륨 부트스트랩 (`collector`)**: `SeBackupPrivilege` 권한을 활성화해 `\\.\C:` 볼륨을 직접 열고 VBR, `$MFT` 0번 레코드(USA Fixup, `$ATTRIBUTE_LIST` 런리스트)를 해석해 OS 잠금 파일에 접근합니다.
2. **11종 아티팩트 병렬 수집·파싱 (`collector`, `parser`)**: `Rayon` 병렬 처리로 실행·로그·파일·지속성 아티팩트를 수집하고 파싱합니다.
   - 실행 흔적: Prefetch (Windows 10/11 MAM 압축 해제), Amcache, LNK
   - 로그·파일시스템: EVTX, `$MFT`, `$UsnJrnl`
   - 지속성·설정: Registry (`SYSTEM`, `SOFTWARE`, `NTUSER`), Scheduled Tasks, WMI
3. **정규화 및 전처리 (`analyzer/preprocess`)**: 아티팩트별 출력을 공통 `ForensicEvent` 구조로 정규화하고 중복·노이즈를 줄인 뒤 UTC 타임스탬프로 정렬합니다.
4. **타임라인 상관분석 (`analyzer/correlation`)**: 60분 시간 창과 파일 해시·부모 프로세스 관계를 기준으로 이벤트를 연결하고 BFS 기반으로 위협 캠페인을 묶습니다.
5. **ATT&CK 태깅 및 STIX 2.1 출력 (`analyzer/intelligence`, `analyzer/stix`)**: PowerShell 난독화 실행, Run Key, 서비스·예약작업 등록, WMI, LSASS 접근 패턴을 태깅하고 STIX 2.1 JSON 번들(`Results/final_threat_report.json`)로 저장합니다.
6. **로컬 질의 프로토타입 (`rag_analyst`)**: 생성된 STIX 보고서를 텍스트 컨텍스트로 변환해 로컬 Ollama 모델에서 질의할 수 있는 보조 스크립트를 포함합니다.

## 저장소 구조

```text
FACT/
├── engine/
│   ├── cli/          # 6단계 파이프라인 실행 진입점 및 단계별 소요 시간 계측
│   ├── collector/    # SeBackupPrivilege, 원시 볼륨 리더, $MFT·NTFS 파일시스템 탐색
│   ├── parser/       # EVTX, Prefetch(MAM), Registry, MFT, UsnJrnl, Amcache, LNK, Tasks, WMI 파서
│   ├── analyzer/     # 전처리, 타임라인 상관분석, ATT&CK 태깅, STIX 2.1 빌더
│   └── models/       # 공통 이벤트·NTFS·아티팩트 데이터 모델
└── rag_analyst/      # STIX 보고서 파싱 및 로컬 Ollama 보조 질의 프로토타입
```

## 주요 구현 및 병목 개선 내역

- **EVTX 파싱 병목 개선 (`ea7060b3`)**: 전체 EVTX 레코드를 일괄 XML DOM으로 파싱하던 구조를 수정해 XML 들여쓰기를 끄고(`.indent(false)`), 프로세스(4688, 1)·네트워크(3, 5156)·권한(4624, 4672)·지속성(7045, 4698)·로그 삭제(104, 1102)·스크립트(4104) 등 침해 핵심 EventID 16종만 문자열 사전 선별한 뒤 `Rayon` 병렬 DOM 파싱으로 전환했습니다.
- **Windows 10/11 MAM 프리패치 복원 (`engine/parser/src/prefetch.rs`)**: Rust FFI로 `ntdll.dll`(`RtlDecompressBufferEx`)을 직접 호출해 MAM 압축 프리패치를 해제하고 실행 횟수와 참조 파일 경로를 복원했습니다.
- **상관분석 연산 최적화 (`c3066f23`)**: 이벤트 연결 단계의 선형 탐색(`.find()`)을 `HashMap` `O(1)` 인덱스로 교체하고, `cmd.exe`처럼 빈도가 지나치게 높은 정상 엔티티(200건 초과)는 조합 대상에서 제외해 연산량이 급증하는 문제를 막았습니다.

## 빌드 및 실행

Windows 환경에서 관리자 권한으로 실행해야 원시 볼륨(`\\.\C:`)에 접근할 수 있습니다.

```powershell
# 1. Rust 엔진 빌드
cd engine
cargo build --release

# 2. 관리자 권한 PowerShell에서 실행 (결과: ../Results/final_threat_report.json)
.\target\release\cli.exe
```

로컬 Ollama 보조 질의 스크립트 사용 시:

```powershell
cd rag_analyst
pip install -r requirements.txt
python stix_parser.py ../Results/final_threat_report.json
python chatbot.py rag_context.txt
```

## 설계 회고 및 알려진 한계

이 프로젝트는 수집부터 파싱, 상관분석, 출력까지 한 번에 끝내는 단일 실행 구조로 구현한 뒤 다음과 같은 구조적 한계를 정리했습니다.

1. **증거 수집과 반복 분석의 분리 필요**: 원시 수집 결과를 디스크에 해시·메타데이터와 함께 먼저 보존하지 않아, 탐지 조건이나 상관 기준을 바꿀 때마다 대상 볼륨에서 처음부터 다시 읽어야 합니다.
2. **자동 점수화보다 원본 근거 역추적 우선**: 코드에 하드코딩된 규칙과 점수로 캠페인을 자동 분류하기보다, 모든 이벤트에 원본 파일·레코드 ID를 연결하고 탐지 룰을 외부(Sigma 등)로 분리하는 구조가 사후 검증에 적합합니다.

위 두 가지 반성은 이후 진행한 Linux·Kubernetes 메모리 포렌식 프로젝트에서 수집기(해시·누락 원장 포함 덤프 생성)와 분석기(SQLite DB 기반 반복 조회)를 분리하는 설계에 반영했습니다.
