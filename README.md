# 우리의 계획 노트

집 매수·결혼 준비 계획 페이지. 개인 데이터는 이 저장소에 없고, 비밀번호로 보호된 Supabase 저장소에서 불러옵니다.

- `index.html`: 페이지 전체 (정적 파일 하나)
- `interior/index.html`: 이사갈 집 3D로 꾸미기 (같은 비밀번호로 둘이 조합 공유)
- `supabase-init.sql`: 저장소 테이블·함수 (참고용, 이미 적용됨)

## 캘린더 구독

일정 탭의 일정을 ICS로 내보내는 Supabase Edge Function이 `supabase/functions/calendar`에 있습니다(JWT 확인 끔, 구독 키로 확인). 달력에서 직접 추가한 일정은 `data.ev = [{id,s,e,h,g,t,m,u}]`(h·g는 시작·끝 시간)에, 할 일 시간은 `data.tm[id]`에, 아이폰에 보내지 않을 일정은 `data.calOff = [uid]`에 저장합니다. `index.html`의 일정 규칙을 바꾸면 `feed.js`도 같이 고쳐 다시 배포하세요.
