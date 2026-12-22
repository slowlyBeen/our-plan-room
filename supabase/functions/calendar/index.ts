// 아이폰 캘린더 구독 주소. 캘린더 앱은 로그인할 수 없어서 긴 구독 키(k)로만 확인합니다.
import { ics } from './feed.js';

Deno.serve(async (req) => {
  const k = new URL(req.url).searchParams.get('k') ?? '';
  if (!/^[0-9a-f]{48}$/.test(k)) return new Response('not found', { status: 404 });
  const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const r = await fetch(`${Deno.env.get('SUPABASE_URL')}/rest/v1/rpc/plan_cal_data`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', apikey: key, Authorization: `Bearer ${key}` },
    body: JSON.stringify({ k }),
  });
  if (!r.ok) return new Response('error', { status: 502 });
  const data = await r.json();
  if (!data) return new Response('not found', { status: 404 });
  return new Response(ics(data, new Date()), {
    headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'Cache-Control': 'no-store', 'X-Feed-Rev': '4' },
  });
});
