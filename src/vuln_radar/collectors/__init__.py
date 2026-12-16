"""취약점 수집기 모음.

수집기 공통 형태
----------------
각 수집기 모듈(kev.py, nvd.py, epss.py)은 다음 약속을 지킨다.

1. ``SOURCE``: ``vuln_radar.models``의 SOURCE_* 상수 하나.

2. ``parse(payload) -> list[VulnRecord]``: 이미 디코딩한 응답 하나(JSON dict)를 레코드로
   바꾸는 순수 함수. 네트워크·환경변수·현재 시각에 기대지 않는다. 테스트는 주로 여기에
   fixture를 넣어 확인한다. 항목 하나가 깨졌으면(필수 키 없음, CVE 형식 오류 등) 그 항목만
   건너뛰고 logging으로 남긴 뒤 계속한다.

3. ``collect(...) -> list[VulnRecord]``: 실제 API를 부르는 함수. 소스별 인자는 키워드 전용이고,
   다음 키워드는 모든 수집기가 똑같이 받는다.

   - ``session``: ``_common.HttpSession``(``requests.Session`` 호환). None이면
     ``_common.new_session()``으로 만든다. 테스트는 여기에 가짜 세션을 넣는다.
   - ``sleep``: 대기 함수(기본 ``time.sleep``). 재시도·속도 제한 대기에 쓰고, 테스트는 기록만 하는
     함수를 넣는다.

   소스별 시그니처
       kev.collect(*, since: date | None = None, session=None, sleep=time.sleep)
       epss.collect(cve_ids: Iterable[str], *, batch_size: int = 100, session=None, sleep=time.sleep)
       nvd.collect(*, hours: int = 24, now: datetime | None = None, api_key: str | None = None,
                   session=None, sleep=time.sleep)
       nvd.collect_cve(cve_id: str, *, api_key: str | None = None,
                       session=None, sleep=time.sleep) -> VulnRecord | None
       nvd.collect_cves(cve_ids: Iterable[str], *, api_key: str | None = None,
                        session=None, sleep=time.sleep)

4. HTTP 요청은 ``_common.get_json``만 거친다(내부에서 ``session.get``만 부른다). 실패하면
   ``_common.CollectorError``가 올라온다.

5. 비밀값은 환경변수(NVD_API_KEY)로만 읽고 HTTP 헤더로만 보낸다. URL·쿼리 문자열·예외 메시지·
   로그·repr에 넣지 않는다.

6. 출력은 ``logging.getLogger(__name__)``로만 한다. print는 쓰지 않는다.

표시 전용 수집기(kisa.py)
-------------------------
KISA 보안공지 RSS는 VulnRecord를 만들지 않고(SOURCE도 models의 SOURCE_*에 없다) 매칭·알림 판단에 쓰이지 않는다.
``parse(payload) -> ParsedFeed``, ``collect(*, session=None, sleep=time.sleep) -> ParsedFeed``이고, XML을 크기
상한까지만 읽어야 해서 ``get_json`` 대신 자체 요청 함수를 쓴다. 위 약속 6은 같다(비밀값은 쓰지 않는다).
"""
