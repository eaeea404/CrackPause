// ==UserScript==
// @name         크랙 쉼표
// @namespace    crackpause.personal
// @version      1.6.0
// @description  시간제 채팅 입력 잠금 · 매월 세 번 암호 해제
// @match        https://crack.wrtn.ai/*
// @run-at       document-end
// @grant        GM.getValue
// @grant        GM.setValue
// @inject-into  content
// @noframes
// ==/UserScript==
(()=>{
'use strict';
if(window.top!==window.self || document.querySelector('crack-pause-control'))return;
const db={
 get:async()=>({state:await GM.getValue('timerState',null) || undefined}),
 set:async({state})=>GM.setValue('timerState',state)
};
const monthKey=()=>new Date(Date.now()+32400000).toISOString().slice(0,7);
async function derive(pass,salt){
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveBits']);
 return [...new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:new Uint8Array(salt),iterations:600000,hash:'SHA-256'},key,256))];
}
const DAY=86400000;
const kday=t=>Math.floor((t+32400000)/DAY);
const midnight=t=>(kday(t)+1)*DAY-32400000;
function remaining(s,t){
 const limit=s.prefs?.limit||0;
 return !limit||s.exempt===kday(t)?null:Math.max(0,limit*60000-(s.log?.[kday(t)]?.ms||0));
}
function earliest(d){
 const now=new Date(d*DAY);
 return Date.UTC(now.getUTCFullYear()-1,now.getUTCMonth(),1)/DAY;
}
function report(s,now){
 const d=kday(now),mon=d-(d+3)%7;
 let week=0,month=0;const firstDay=earliest(d),records={};
 for(const [key,row] of Object.entries(s.log)){
  if(+key<firstDay||+key>d)continue;
  records[key]=[row.ms,row.count||0];
  if(+key>=mon&&+key<=d)week+=row.ms;
  if(new Date(key*DAY).toISOString().slice(0,7)===monthKey())month+=row.ms;
 }
 return {prefs:s.prefs,today:s.log[d]?.ms||0,count:s.log[d]?.count||0,week,month,
  leftMs:remaining(s,now),day:d,firstDay,records,history:Array.from({length:7},(_,i)=>s.log[d-6+i]?.ms||0)};
}
function windowsFor(s,now){
 const day=Math.floor((now+32400000)/DAY);
 const ranges=[];
 for(let i=-1;i<=15;i++){
  const base=(day+i)*DAY-32400000;
  for(const r of s.rules){
   if(!r.on||!(r.days&(1<<((day+i+4)%7))))continue;
   const a=base+r.from*60000,b=base+r.to*60000+(r.to<r.from?DAY:0);
   if(b>now&&a>=(r.skip||0))ranges.push([a,b]);
  }
 }
 if(remaining(s,now)===0)ranges.push([now,midnight(now)]);
 if(s.end>now)ranges.push([now,s.end]);
 const merged=[];
 for(const range of ranges.sort((a,b)=>a[0]-b[0])){
  const last=merged[merged.length-1];
  if(last&&range[0]<=last[1])last[1]=Math.max(last[1],range[1]);
  else merged.push(range);
 }
 return merged;
}
function timing(s){
 const now=Date.now(),list=windowsFor(s,now);
 const end=list.length&&list[0][0]<=now?list.shift()[1]:0;
 return {end,next:list[0]?.[0]||0,nextEnd:list[0]?.[1]||0};
}
async function run(m,sender){
 const {state:s={end:0,used:{}}}=await db.get('state');
 s.rules??=[];
 s.prefs??={track:false,limit:0,remind:0,warn:false,grace:false};
 s.log??={};
 const view=()=>({...timing(s),...report(s,Date.now()),rules:s.rules,ready:!!s.hash,left:3-(s.used[monthKey()]||0)});
 if(m.type==='read')return view();
 if(m.type==='claim'){
  if(!s.prefs.grace||!m.end||timing(s).end!==m.end||s.claimed>Date.now())return {ok:false};
  s.claimed=m.end;
  await db.set({state:s});
  return {ok:true};
 }
 if(m.type==='beat'){
  if(!s.prefs.track)return view();
  const now=Date.now(),d=kday(now),prev=s.last||0;
  const row=day=>s.log[day]??={ms:0,count:0};
  let notice='',changed=false;
  if(m.sent){row(d).count++;changed=true}
  if(m.ms>0&&Number.isFinite(m.ms)){
   const start=Math.max(prev,now-Math.min(8000,m.ms));
   if(start<now){
    const boundary=midnight(start);
    row(kday(start)).ms+=Math.min(now,boundary)-start;
    if(boundary<now)row(d).ms+=now-boundary;
    s.last=now;changed=true;
   }
  }
  if(changed){
   const freq=s.prefs.remind*60000;
   if(freq&&row(d).ms>=(row(d).notified||0)+freq){
    row(d).notified=Math.floor(row(d).ms/freq)*freq;
    notice='오늘 크랙 사용 '+Math.floor(row(d).ms/60000)+'분 · 메시지 약 '+row(d).count+'개';
   }
   for(const key in s.log)if(+key<earliest(d))delete s.log[key];
   await db.set({state:s});
  }
  return {...view(),notice};
 }
 const active=()=>!!timing(s).end;
 if(m.type==='prefs'){
  if(active())return {error:'잠금이 끝나면 변경할 수 있어.'};
  const {track,limit,remind,warn,grace}=m;
  if(![limit,remind].every(x=>Number.isInteger(x)&&x>=0&&x<=1440))return {error:'시간은 1~1440분으로 입력해 줘.'};
  if(limit&&!s.hash){
   if(!m.pass||m.pass.trim().length<4)return {error:'일일 한도를 쓰려면 해제 암호를 설정해 줘.'};
   s.salt=[...crypto.getRandomValues(new Uint8Array(16))];
   s.hash=await derive(m.pass,s.salt);
   if(active())return view();
  }
  if(limit!==s.prefs.limit)delete s.exempt;
  const r=s.log[kday(Date.now())];
  if(r&&remind!==s.prefs.remind)r.notified=remind?Math.floor(r.ms/(60000*remind))*60000:0;
  s.prefs={track:!!(track||limit||remind),limit,remind,warn:!!warn,grace:!!grace};
 }else
 if(['start','add','toggle','remove'].includes(m.type)){
  if(active())return {error:'잠금 중에는 예약을 변경할 수 없어.'};
  if(!s.hash){
   if(!m.pass||m.pass.trim().length<4)return {error:'해제 암호를 4자 이상 설정해 줘.'};
   s.salt=[...crypto.getRandomValues(new Uint8Array(16))];
   s.hash=await derive(m.pass,s.salt);
   if(active())return view();
  }
  if(m.type==='start'){
   if(!Number.isInteger(m.minutes)||m.minutes<1||m.minutes>1440)return {error:'1분부터 24시간까지 설정할 수 있어.'};
   s.end=Date.now()+60000*m.minutes;
  }else{
   if(m.type==='add'){
    const {from,to,days}=m;
    if(![from,to].every(v=>Number.isInteger(v)&&v>=0&&v<1440)||from===to)return {error:'시작과 종료 시각을 다르게 선택해 줘.'};
    if(!Number.isInteger(days)||days<1||days>127)return {error:'반복할 요일을 골라 줘.'};
    if(s.rules.some(r=>r.from===from&&r.to===to&&r.days===days))return {error:'이미 있는 예약이야.'};
    s.rules.push({from,to,days,on:true});
   }else{
    const i=s.rules.findIndex(r=>JSON.stringify(r)===m.rule);
    if(i<0)return view();
    if(m.type==='remove')s.rules.splice(i,1);
    else s.rules[i].on=!s.rules[i].on;
   }
   if(windowsFor({...s,rules:s.rules.map(r=>({...r,skip:0})),end:0},Date.now()).some(([a,b])=>b-a>=7*DAY))return {error:'일주일 내내 잠기지 않도록 빈 시간을 남겨 줘.'};
  }
 }else if(m.type==='stop'){
  if(!active()||timing(s).end!==m.end)return view();
  if(!view().left)return {error:'이번 달 해제 기회를 모두 썼어.'};
  const chargedMonth=monthKey();
  const check=await derive(m.pass,s.salt);
  if(timing(s).end!==m.end)return view();
  if(check.some((x,i)=>x!==s.hash[i]))return {error:'암호가 맞지 않아. 횟수는 그대로야.'};
  const k=monthKey();
  if(k!==chargedMonth)return {...view(),error:'달이 바뀌었어. 횟수는 차감되지 않았어. 다시 시도해 줘.'};
  if(!view().left)return view();
  s.used[k]=(s.used[k]||0)+1;
  for(const r of s.rules)if(r.on)r.skip=m.end;
  if(remaining(s,Date.now())===0)s.exempt=kday(Date.now());
  s.end=0;delete s.claimed;
 }else if(m.type==='reset'&&!active()){
  if(s.prefs.limit||s.rules.some(r=>r.on))return {error:'예약과 일일 한도를 끈 뒤 암호를 다시 설정해 줘.'};
  delete s.hash;delete s.salt;
 }else return view();
 await db.set({state:s});
 return view();
}
let fallbackQueue=Promise.resolve();
function dispatch(m){
 if(navigator.locks)return navigator.locks.request('crackpause.timer',()=>run(m));
 const op=fallbackQueue.then(()=>run(m));
 fallbackQueue=op.catch(()=>{});
 return op;
}
const host=document.createElement('crack-pause-control');
host.style.cssText='all:initial;position:fixed;right:10px;top:calc(72px + env(safe-area-inset-top,0px));z-index:2147483647';
const root=host.attachShadow({mode:'closed'});
root.innerHTML=`<style>
*{box-sizing:border-box}#panel{margin:0;width:344px;padding:20px;background:#f7f7fd;color:#252039;font:14px/1.5 system-ui,"Malgun Gothic",sans-serif}
header,.row{display:flex;align-items:center;gap:8px}header{font-size:16px;font-weight:750;margin-bottom:20px}header span{margin-left:auto;font-size:12px;color:#5945bc;background:#eae6ff;padding:5px 10px;border-radius:20px}
h2{font-size:20px;margin:0 0 12px;letter-spacing:-.7px}input,button{border:1px solid #dedce9;border-radius:11px;background:white;font:inherit;color:inherit;padding:10px;width:100%;min-width:0}input:focus{outline:2px solid #7259df}
button{cursor:pointer;font-weight:650;padding:9px 4px}button:hover{filter:brightness(.96)}button:disabled{opacity:.5;cursor:default}
.row{margin:10px 0 15px}.row input{font-size:22px;font-weight:700;text-align:center;flex:1}.row label{white-space:nowrap;margin-right:6px}
p,small{color:#706b83;font-size:12px}p{margin:7px 0}input[type=password]{margin-top:7px}
.primary{background:#5641ce;color:white;border:0;padding:13px;margin-top:14px;font-size:15px}
#clock{color:#d7ffb0;font:700 40px/1.4 monospace;letter-spacing:1px}
article{background:#2f2654;color:white;text-align:center;border-radius:16px;padding:17px;margin-bottom:15px}
#reset{border:none;background:none;color:#625b79;font-size:12px}
footer{border-top:1px solid #dedce9;margin-top:14px;padding-top:12px;text-align:center}
#error{color:#b12c50;font-weight:600}#error:empty{display:none}
[hidden]{display:none!important}#panel{border-radius:20px;width:min(350px,94vw);max-height:85vh;max-height:85dvh;overflow:auto;box-shadow:0 10px 50px #0004;overscroll-behavior:contain}input{font-size:16px}#veil{position:fixed;inset:0;background:#16112e66;display:grid;place-items:center}#open{display:grid;place-items:center;width:36px;height:36px;background:#5141c2;color:white;padding:0;border:none;border-radius:50%;box-shadow:0 3px 10px #17133b33;font:600 14px system-ui}#open::before{content:"";width:4px;height:14px;border-inline:4px solid currentColor;box-sizing:content-box}#close{width:38px;padding:6px} [hidden]{display:none!important}
#mode{display:flex;gap:4px;background:#eae8f7;border-radius:12px;padding:4px;margin-bottom:16px}
#mode button{background:transparent;border:0}
#mode button[aria-pressed=true]{background:white;color:#513bc1;box-shadow:0 1px 4px #30265a22}
.times,#days,.rule{display:flex;gap:5px;margin:12px 0;align-items:center}
.times label{flex:1;min-width:0;font-size:12px}
.times input{display:block;box-sizing:border-box;appearance:none;min-height:44px;font-size:16px;padding:7px;margin-top:4px}
#days button{padding:8px 0}
#days button[aria-pressed=true],.rule button[aria-pressed=true]{background:#5641ce;color:white}
.rule{background:white;padding:10px;border-radius:12px}
.rule div{flex:1;font-size:13px}
.rule button{width:auto;padding:7px;font-size:12px}
#upcoming{color:#5641ce;font-weight:650}
#setup{margin:10px 0}
#mode button{font-size:13px;padding:10px 1px}
#usage{font-size:13px}
#totals,#bars{display:flex;gap:5px;text-align:center}
#totals>div,#bars>div{flex:1;min-width:0;font-size:11px}
#totals>div{background:#ece8ff;border-radius:10px;padding:9px 1px}
#totals b{display:block;font-size:13px;color:#433490}
#bars{align-items:flex-end;padding:10px 4px;background:white;border-radius:12px}
#bars i{display:block;width:55%;margin:4px auto;background:#7761db;border-radius:4px}
#options label{display:flex;align-items:center;gap:5px;padding:7px 0}
#options input[type=checkbox]{width:18px;height:18px;margin:0;accent-color:#5945bc}
#options input[type=number]{width:68px;padding:6px 1px;text-align:center;margin-left:auto;font-size:16px}
#saved,#remaining{color:#493892;font-weight:600}
#stop{margin:0}#stop .primary{display:block;margin-top:18px}
#locked:not([hidden])+#usage{padding-top:22px}
#totals{gap:8px}
#remaining{margin:12px 0 16px}
#periods{display:flex;gap:6px;padding:4px;background:#ebe9f5;border-radius:13px}
#periods button{background:transparent;border:none;color:#655f7c;min-height:38px}
#periods button[aria-pressed=true]{background:white;color:#5039af;box-shadow:0 1px 4px #30265a1c}
#browse{display:flex;align-items:center;justify-content:space-between;margin:12px 0}
#browse button{width:40px;height:40px;font:22px/1 system-ui;padding:0;color:#513bc1}
#browse button:disabled{opacity:.32}
#range{font-size:13px}
#periodSummary{font-weight:650;text-align:center;margin-bottom:10px}
#bars{gap:2px;padding:12px 4px}
#bars>div{white-space:nowrap;font-variant-numeric:tabular-nums;font-size:10px;color:#524a70}
#bars i{width:50%;margin:6px auto;background:#7965d9}
#caption{margin:10px 0 18px;text-align:center;font-size:11px}
#options{border-top:1px solid #dedce9;padding-top:10px}
#options label{padding:10px 0}
#reset{margin-top:8px}
</style><button id="open" type="button" aria-label="크랙 쉼표 설정"></button><div id="veil" hidden><div id="panel" role="dialog" aria-label="크랙 쉼표">
<header>Ⅱ　크랙 쉼표<span id="count"></span><button id="close" aria-label="닫기">✕</button></header>
<div id="setup"><b>처음 한 번만 해제 암호 설정</b>
<input type="password" id="pass" placeholder="전용 암호 4자 이상" autocomplete="new-password" maxlength="128" aria-label="새 암호">
<input type="password" id="again" placeholder="암호 다시 입력" autocomplete="new-password" maxlength="128" aria-label="암호 확인"></div>
<div id="mode" hidden><button id="nowTab">지금 잠금</button><button id="repeatTab">예약 잠금</button><button id="usageTab">사용 관리</button></div>
<form id="start" hidden>
<h2>얼마나 쉴까?</h2>
<div class="row"><input id="h" type="number" min="0" max="24" value="0"><label for="h">시간</label><input id="m" type="number" min="0" max="59" value="30"><label for="m">분</label></div>
<div class="row"><button type="button" data-min="15">15분</button><button type="button" data-min="30">30분</button><button type="button" data-min="60">1시간</button><button type="button" data-min="120">2시간</button></div>
<p>1분~24시간 동안 모든 크랙 탭에서 채팅 입력을 잠가. 기존 대화는 계속 읽을 수 있어.</p>
<button class="primary">지금 입력 잠그기</button>
<button id="reset" type="button" hidden>해제 암호 다시 설정</button>
</form>
<section id="schedule" hidden>
<h2>반복 잠금</h2>
<p id="upcoming"></p>
<div id="rules"></div>
<div class="times"><label>시작<input id="from" type="time" value="12:00" required></label><label>종료<input id="to" type="time" value="13:00" required></label></div>
<div id="days"></div>
<p>한국 시간 기준 · 선택한 요일에 매주 반복해.<br>종료가 더 이르면 다음 날까지 잠겨.</p>
<button type="button" class="primary" id="addRule">예약 추가</button>
<p>현재 시간대에 해당하면 바로 잠겨. 겹치거나 이어지는 시간은 한 번의 잠금으로 처리해.</p>
</section>
<section hidden id="locked">
<article>입력 잠금 중<div id="clock"></div><div id="until"></div></article>
<form id="stop">
<label for="key"><b>일찍 해제하기</b><p>이번 잠금만 풀리고 다음 예약은 유지돼.</p><b></b></label>
<input id="key" type="password" autocomplete="off" placeholder="해제 암호 입력" required maxlength="128">
<button class="primary">잠금 해제 · 1회 사용</button>
</form>
<p id="limit" hidden>이번 달 해제 기회를 모두 썼어. 시간이 끝나면 자동으로 풀려.</p>
</section>
<section id="usage" hidden>
<div id="totals"><div>오늘<b id="today"></b></div><div>이번 주<b id="week"></b></div><div>이번 달<b id="monthSum"></b></div></div>
<p id="remaining"></p><div id="periods"><button id="weekly" type="button">일주일</button><button id="monthly" type="button">한 달</button></div>
<div id="browse"><button id="older" aria-label="이전 기간" type="button">‹</button><strong id="range"></strong><button id="newer" aria-label="다음 기간" type="button">›</button></div>
<div id="periodSummary"></div>
<div id="bars"></div>
<p id="caption"></p>

<div id="options">
<label><input type="checkbox" id="track">사용 시간과 메시지 수 집계</label>
<label><input type="checkbox" id="remind">현실 자각 알림<input id="every" type="number" min="1" max="1440" value="30" aria-label="알림 간격">분마다</label>
<label><input type="checkbox" id="cap">하루 사용 한도<input id="budget" type="number" min="1" max="1440" value="120" aria-label="하루 한도">분</label>
<p>알림이나 한도를 켜면 집계도 켜져. 한도에 도달하면 자정까지 입력이 잠겨.</p>
<label><input type="checkbox" id="warn">잠금 10분·5분·1분 전 화면 알림</label>
<label><input type="checkbox" id="grace">작성 중인 메시지 한 번 전송 허용</label>
<p>잠금 시 작성 중이면 최대 2분간 마무리할 수 있어. 전송하거나 새로고침하면 바로 잠겨.</p>
<button class="primary" id="saveUsage">사용 설정 저장</button>
</div>
<p id="saved" role="status"></p>
</section>
<p id="error" role="alert"></p>
<footer><small>매월 1일 0시 기준 3회 충전 · 한국 시간<br>자동 종료와 암호 오류는 횟수 차감 없음</small></footer>
</div></div>`;
document.documentElement.append(host);

 let end=0,banner,style,next=0,nextEnd=0;
 function effectiveEnd(){return next&&Date.now()>=next?nextEnd:end}
 const fields='textarea,input:is([type=text],:not([type]),[type=search]),[contenteditable]:not([contenteditable=false]),[role=textbox]';
 const buttons='button,[role=button],input[type=submit]';
 const visible=e=>e.getClientRects().length>0;
 function composer(e){
  if(!e||!e.matches(fields)||e.matches('input[type=search],[role=searchbox]'))return false;
  const label=['placeholder','aria-label','data-placeholder'].map(k=>e.getAttribute(k)||'').join(' ');
  if(/검색|search|제목|닉네임|캐릭터 이름/i.test(label))return false;
  if(/메시지|메세지|채팅|대화|답장|message|chat|보내기/i.test(label))return true;
  if(e.closest('[role=dialog],dialog'))return false;
  return /\/(c|chats?|chatting|rooms?|conversation|play)(\/|$)/i.test(location.pathname)||e.getBoundingClientRect().bottom>innerHeight*.6;
 }
 function send(b){
  if(!b)return false;
  if(/보내기|전송|^send$|send.message/i.test([b.title,b.ariaLabel,b.innerText?.trim(),b.dataset.testid].join(' ').trim()))return true;
  let p=b.parentElement;
  for(let i=0;p&&i<6&&p!==document.body;i++,p=p.parentElement){
   const f=[...p.querySelectorAll(fields)].find(e=>visible(e)&&composer(e));
   if(!f)continue;
   if(b.type==='submit'&&b.form&&b.form.contains(f))return true;
   const a=f.getBoundingClientRect(),r=b.getBoundingClientRect();
   return r.top<=a.bottom+75&&r.bottom>=a.top-15&&r.left>=a.left-60&&r.left<=a.right+120;
  }
  return false;
 }
 const sendRequest=m=>dispatch(m);
 let prefs={},lastActive=Date.now(),lastBeat=0,ready=false,wasLocked=false;
 let ticket=null,pending=false,toast,hideToast,warningKey='',sending=false,dirty=null;
 const ink=e=>!!(e&&(e.value??e.textContent??'').trim());
 const foreground=()=>!document.hidden&&document.hasFocus();
 const usable=()=>foreground()&&Date.now()-lastActive<120000;
 function notify(text,ms=6000){
  if(document.hidden||!document.documentElement)return;
  if(!toast){
   toast=document.createElement('div');toast.setAttribute('role','status');
   toast.style.cssText='all:initial;position:fixed;top:calc(12px + env(safe-area-inset-top,0px));left:50%;transform:translateX(-50%);font:600 13px/1.55 system-ui;text-align:center;color:white;background:#352d56f5;border-radius:16px;padding:10px 16px;box-shadow:0 4px 16px #0002;pointer-events:none;width:max-content;max-width:80vw;z-index:2147483646';
  }
  toast.textContent=text;
  if(!toast.isConnected)document.documentElement.append(toast);
  clearTimeout(hideToast);hideToast=setTimeout(()=>toast.remove(),ms);
 }
 function warning(s){
  if(s.notice)notify(s.notice);
  if(!prefs.warn||s.end||!foreground())return;
  const schedule=s.next?s.next-Date.now():Infinity;
  const budget=s.leftMs??Infinity;
  const remaining=Math.min(schedule,budget);
  const level=[1,5,10].find(k=>remaining>0&&remaining<=k*60000);
  const key=(schedule<=budget?'예약 '+s.next:'한도 '+s.day+' '+prefs.limit)+'/'+level;
  if(!level||key===warningKey)return;
  warningKey=key;
  notify((s.notice?s.notice+' · ':'')+(schedule<=budget?'예약 잠금':'일일 한도')+'까지 약 '+Math.ceil(remaining/60000)+'분'+(prefs.grace?' · 작성 중이면 마지막 한 턴 가능':''));
 }
 function allowed(){
  return ticket&&ticket.el.isConnected&&ticket.url===location.href&&ticket.until>Date.now()&&effectiveEnd()>Date.now();
 }
 function checkGrace(){
  const locked=effectiveEnd()>Date.now();
  if(!locked){ticket=null;wasLocked=false;return}
  if(ticket&&(!allowed()||(!ink(ticket.el)&&!sending)))ticket=null;
  if(wasLocked)return;
  wasLocked=true;
  if(!ready||!prefs.grace||document.hidden||!dirty||!dirty.isConnected||!visible(dirty)||!ink(dirty))return;
  const el=dirty,until=Math.min(effectiveEnd(),Date.now()+120000),url=location.href;
  pending=true;
  sendRequest({type:'claim',end:effectiveEnd()}).then(result=>{
   if(result?.ok&&ink(el)&&el.isConnected&&effectiveEnd()>Date.now()){
    ticket={el,url,until};
    notify('작성 중인 메시지 1회 전송 가능 · 최대 2분',8500);
   }
  }).catch(()=>{}).finally(()=>{pending=false;paint()});
 }
 function update(s){
  if(!Number.isFinite(s?.end))return;
  prefs=s.prefs||prefs;end=s.end;next=s.next;nextEnd=s.nextEnd;
  if(prefs.track&&!lastBeat&&usable())lastBeat=Date.now();
  checkGrace();ready=true;warning(s);paint();
 }
 const activity=()=>{lastActive=Date.now()};
 for(const type of ['keydown','pointerdown','touchstart','wheel','scroll'])window.addEventListener(type,activity,{capture:true,passive:true});
 window.addEventListener('input',ev=>{
  if(!(ev.target instanceof Element))return;
  const el=ev.target.closest(fields);
  if(!composer(el))return;
  activity();
  if(!effectiveEnd()||effectiveEnd()<=Date.now())dirty=ink(el)?el:null;
  else if(ticket?.el===el&&!ink(el)&&!sending){ticket=null;paint()}
 },true);
 function watchSend(el){
  if(sending||!ink(el))return;
  sending=1;
  const reserved=ticket;
  let attempts=0;
  function inspect(){
   if(!el.isConnected||!ink(el)){
    sending=false;dirty=null;
    if(ticket&&ticket===reserved){ticket=null;notify('마지막 한 턴 종료 · 입력이 잠겼어.',3000);paint()}
    if(prefs.track)sendRequest({type:'beat',sent:true}).catch(()=>{});
   }else if(++attempts<40)setTimeout(inspect,50);
   else if(reserved&&ticket===reserved&&allowed())setTimeout(inspect,150);
   else sending=false;
  }
  setTimeout(inspect,0);
 }
 function handleTurn(ev){
  const t=ev.target;
  if(!(t instanceof Element))return;
  const enter=ev.type==='keydown'&&ev.key==='Enter'&&!ev.isComposing&&!ev.shiftKey&&ev.keyCode!==229;
  const btn=ev.type==='click'?t.closest(buttons):null;
  const click=!!btn&&send(btn)&&!/추천|설정|첨부|옵션|모델|메뉴|^\s*[*+/]\s*$/i.test(btn.innerText||btn.ariaLabel||'');
  const submit=ev.type==='submit'&&[...t.querySelectorAll(fields)].some(composer);
  if(!enter&&!click&&!submit)return;
  const el=enter?t.closest(fields):(ticket?.el||dirty);
  if(!composer(el)||!ink(el))return;
  if(effectiveEnd()>Date.now()&&(!allowed()||ticket.el!==el))return;
  // An Enter handler can synthesize a click or a form submit in the same task.
  // Reject subsequent independent attempts even before the site clears the field.
  if(ticket&&sending){
   const chained=sending===1&&click&&!ev.isTrusted||sending<3&&submit;
   if(!chained){ev.preventDefault();ev.stopImmediatePropagation();return}
  }
  watchSend(el);
  if(sending&&(click||submit))sending=submit?3:2;
  if(ticket&&sending)setTimeout(()=>{if(sending)sending=3},0);
 }
 let inFlight=false;
 async function pulse(){
  if(inFlight||document.hidden)return;
  const now=Date.now(),active=usable();
  const ms=active&&lastBeat&&now-lastBeat<=8000?now-lastBeat:0;
  lastBeat=active?now:0;

  inFlight=true;
  try{
   const s=await sendRequest(prefs.track&&ms?{type:'beat',ms}:{type:'read'});
   if(!Number.isFinite(s?.end))return;
   if(busy)return;
   update(s);totals(s);
   if(!state||state.end!==s.end||state.next!==s.next||state.day!==s.day||state.left!==s.left||state.ready!==s.ready||JSON.stringify(state.rules)!==JSON.stringify(s.rules)||JSON.stringify(state.prefs)!==JSON.stringify(s.prefs))await request('read');
   else Object.assign(state,s);
  }catch{}finally{inFlight=false}
 }
 window.addEventListener('blur',()=>{lastBeat=0});
 window.addEventListener('focus',()=>{activity();lastBeat=0;pulse()});
 document.addEventListener('visibilitychange',()=>{lastBeat=0;if(!document.hidden){activity();pulse()}});
 setInterval(pulse,3000);
 function block(ev){
  if(ev.composedPath().includes(host))return;
  checkGrace();
  if(prefs.track||ticket)handleTurn(ev);
  if(allowed()&&ev.target instanceof Element&&(ticket.el.contains(ev.target)||send(ev.target.closest?.(buttons))||(ev.type==='submit'&&ev.target.contains(ticket.el))))return;

  if(effectiveEnd()<=Date.now()||!(ev.target instanceof Element))return;
  const t=ev.target;
  if(composer(t.closest(fields))||send(t.closest(buttons))||
    (ev.type==='submit'&&[...t.querySelectorAll(fields)].some(composer))){
   ev.preventDefault();ev.stopImmediatePropagation();
   if(ev.type==='focusin')t.blur();
  }
 }
 for(const name of ['focusin','keydown','keyup','keypress','beforeinput','paste','cut','drop','compositionstart','pointerdown','pointerup','mousedown','mouseup','click','submit'])
  window.addEventListener(name,block,true);
 let frame=0;
 function schedulePaint(){
  if(!frame && (banner||effectiveEnd()>Date.now()))frame=requestAnimationFrame(()=>{frame=0;paint()});
 }
 window.addEventListener('scroll',schedulePaint,{capture:true,passive:true});
 window.addEventListener('resize',schedulePaint);
 window.visualViewport?.addEventListener('resize',schedulePaint);
 window.visualViewport?.addEventListener('scroll',schedulePaint);
 const watch=new MutationObserver(records=>{
  if(records.some(r=>r.target!==banner))schedulePaint();
 });
 function paint(){
  if(!document.documentElement)return;
  const n=Math.ceil((effectiveEnd()-Date.now())/1000);
  checkGrace();
  if(n<=0||allowed()||pending){
   if(!banner)return;
   watch.disconnect();
   banner.remove();style.remove();banner=null;
   document.querySelectorAll('[data-crack-timer]').forEach(e=>e.removeAttribute('data-crack-timer'));
   document.querySelectorAll('[data-crack-pause]').forEach(e=>e.removeAttribute('data-crack-pause'));
   return;
  }
  if(!banner){
   banner=document.createElement('div');
   banner.setAttribute('role','timer');
   banner.setAttribute('aria-label','입력 잠금 남은 시간');
   banner.style.cssText='all:initial;position:fixed;display:none;box-sizing:border-box;align-items:center;justify-content:center;overflow:hidden;background:transparent;font:650 14px/1 system-ui;font-variant-numeric:tabular-nums;z-index:2147483645;pointer-events:none;white-space:nowrap;user-select:none';
   style=document.createElement('style');
   style.textContent='[data-crack-pause]{cursor:not-allowed!important;caret-color:transparent!important}[data-crack-timer]{opacity:.5!important}[data-crack-timer],[data-crack-timer] *{-webkit-text-fill-color:transparent!important;text-shadow:none!important}[data-crack-timer]::placeholder,[data-crack-timer]::before{opacity:0!important}';
   watch.observe(document.documentElement,{childList:true,subtree:true});
  }
  if(!banner.isConnected)document.documentElement.append(style,banner);
  let box=null,target=null,best=-Infinity;
  for(const e of document.querySelectorAll(fields+', [data-crack-pause]')){
   const lock=visible(e)&&composer(e);
   e.toggleAttribute('data-crack-pause',lock);
   if(!lock)continue;
   if(document.activeElement===e)e.blur();
   const r=e.getBoundingClientRect();
   if(r.width<68||r.height<14||r.bottom<=0||r.top>=innerHeight)continue;
   const hit=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
   if(!hit||!e.contains(hit))continue;
   const label=['placeholder','aria-label','data-placeholder'].map(k=>e.getAttribute(k)||'').join(' ');
   const score=r.bottom+(/메시지|메세지|채팅|message|보내기/i.test(label)?innerHeight:0);
   if(score>best){box=r;target=e;best=score}
  }
  document.querySelectorAll('[data-crack-timer]').forEach(e=>{if(e!==target)e.removeAttribute('data-crack-timer')});
  if(!box){banner.style.display='none';return}
  target.toggleAttribute('data-crack-timer',true);
  banner.style.color=getComputedStyle(target).color;
  const time=[Math.floor(n/3600),Math.floor(n/60)%60,n%60].map(x=>String(x).padStart(2,'0')).join(':');
  const text=(box.width>=182?'Ⅱ　입력 잠금　':'')+time;
  if(banner.textContent!==text)banner.textContent=text;
  Object.assign(banner.style,{display:'flex',top:box.top+'px',left:box.left+'px',
   width:box.width+'px',height:box.height+'px',borderRadius:Math.min(10,box.height/4)+'px',
   fontSize:Math.min(14,box.height*.78,box.width/6)+'px'});
 }
function set(s){update(s)}
const $=id=>root.getElementById(id);
let state,busy=false,month;
const current=()=>new Date(Date.now()+32400000).toISOString().slice(0,7);
function tick(){
 if(!state||busy)return;
 const n=Math.ceil((state.end-Date.now())/1000);
 if((state.next&&Date.now()>=state.next)||month!==current()||(! $('locked').hidden&&n<=0)){request('read');return}
 $('clock').textContent=[Math.floor(n/3600),Math.floor(n/60)%60,n%60].map(v=>String(v).padStart(2,'0')).join(':');
}
async function request(type,extra={}){
 if(busy)return;
 busy=true;
 root.querySelectorAll('button').forEach(b=>b.disabled=true);
 $('error').textContent='';
 try{
  const s=await dispatch({type,...extra});
  $('saved').textContent='';if(s.error){$('error').textContent=s.error;return}
  const clearSecrets=type!=='read'||!state||state.end!==s.end||state.ready!==s.ready;
  state=s;set(s);month=current();
  const on=s.end>Date.now();
  $('count').textContent='이번 달 해제 '+s.left+'/3회 남음';
  totals(s);if(type==='prefs'){loadPrefs();$('saved').textContent='설정을 저장했어.'}
  renderRules();$('locked').hidden=!on;
  $('setup').hidden=s.ready||on;$('reset').hidden=!s.ready;
  $('stop').hidden=!s.left;$('limit').hidden=!!s.left;
  $('until').textContent=new Date(s.end).toLocaleString('ko-KR',{timeZone:'Asia/Seoul',month:'long',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'})+' 종료';
  if(clearSecrets)for(const id of ['key','pass','again'])$(id).value='';
 }catch{$('error').textContent='확장 프로그램을 다시 열어 줘.'}
 finally{busy=false;root.querySelectorAll('button').forEach(b=>b.disabled=false);drawPeriod()}
 tick();
}
root.querySelectorAll('[data-min]').forEach(b=>b.onclick=()=>{
 $('h').value=Math.floor(b.dataset.min/60);$('m').value=b.dataset.min%60;
});
let usageOpen=false;
function duration(ms){
 const min=Math.floor(ms/60000);
 return min>=60?Math.floor(min/60)+'시간 '+min%60+'분':min+'분';
}
let periodData,monthlyView=false,periodOffset=0,chartSignature='';
function drawPeriod(){
 if(!periodData)return;
 const {day,records={},firstDay}=periodData;
 const unit=86400000, date=d=>new Date(d*unit);
 const today=date(day),year=today.getUTCFullYear(),m=today.getUTCMonth();
 const monday=day-(day+3)%7;
 const from=monthlyView?Date.UTC(year,m+periodOffset,1)/unit:monday+7*periodOffset;
 const to=monthlyView?Date.UTC(year,m+periodOffset+1,1)/unit-1:from+6;
 const a=date(from),b=date(to);
 const short=d=>(d.getUTCMonth()+1)+'.'+d.getUTCDate();
 $('older').disabled=from<=firstDay;
 $('newer').disabled=periodOffset>=0;
 $('weekly').setAttribute('aria-pressed',!monthlyView);
 $('monthly').setAttribute('aria-pressed',monthlyView);
 const sig=[day,from,to,firstDay,JSON.stringify(records)].join('/');
 if(sig===chartSignature)return;
 chartSignature=sig;
 $('range').textContent=a.getUTCFullYear()+'년 '+(monthlyView?(a.getUTCMonth()+1)+'월':short(a)+' – '+short(b));
 const buckets=[];
 let total=0,messages=0,actual=0;
 for(let i=from;i<=to;i++){
  const j=Math.floor((i-from)/(monthlyView?7:1));
  const group=buckets[j]??={ms:0,label:monthlyView?(i===to?String(i-from+1):(i-from+1)+'~'+(Math.min(i+6,to)-from+1)):'월화수목금토일'[j],present:false};
  if(i>day||i<firstDay||!records[i])continue;
  const [ms,count]=records[i];
  total+=ms;messages+=count;actual++;group.ms+=ms;group.present=true;
 }
 const peak=Math.max(60000,...buckets.map(g=>g.ms));
 $('periodSummary').textContent=actual?'총 '+(total<60000&&total>0?'1분 미만':duration(total))+' · 메시지 약 '+messages+'개':'이 기간에 집계된 기록이 없어';
 $('bars').replaceChildren();
 buckets.forEach(({ms,label,present})=>{
  const col=document.createElement('div'),bar=document.createElement('i');
  bar.style.height=Math.max(2,ms/peak*54)+'px';
  if(!present)bar.style.background='#dedbe9';
  const min=Math.floor(ms/60000);
  const value=!present?'–':ms>0&&min===0?'<1분':min>=60?Math.floor(min/60)+':'+String(min%60).padStart(2,'0'):min+'분';
  col.setAttribute('aria-label',label+(monthlyView?'일':'요일')+' '+(present?duration(ms):'기록 없음'));
  col.append(value,bar,label);
  $('bars').append(col);
 });
 $('caption').textContent=(monthlyView?'날짜별 구간':'월요일 시작')+' · 시간:분 · – 기록 없음';
}
for(const [id,mode] of [['weekly',false],['monthly',true]])$(id).onclick=()=>{
 monthlyView=mode;periodOffset=0;drawPeriod();
};
$('older').onclick=()=>{if(!$('older').disabled){periodOffset--;drawPeriod()}};
$('newer').onclick=()=>{if(periodOffset<0){periodOffset++;drawPeriod()}};
function totals(s){
 if(!s.prefs)return;
 $('today').textContent=duration(s.today);
 $('week').textContent=duration(s.week);
 $('monthSum').textContent=duration(s.month);
 $('remaining').textContent='오늘 메시지 약 '+s.count+'개 · '+(!s.prefs.track?'집계 꺼짐':s.leftMs===null?'한도 없음':'잔여 '+Math.ceil(s.leftMs/60000)+'분');
 periodData=s;drawPeriod();
}
function loadPrefs(){
 const p=state.prefs;
 if(!p)return;
 for(const k of ['track','warn','grace'])$(k).checked=p[k];
 $('cap').checked=!!p.limit;$('budget').value=p.limit||120;
 $('remind').checked=!!p.remind;$('every').value=p.remind||30;
}
$('usageTab').onclick=()=>{usageOpen=true;modes();loadPrefs();$('error').textContent='';$('saved').textContent=''};
$('saveUsage').onclick=()=>{
 const limit=$('cap').checked?Number($('budget').value):0,remind=$('remind').checked?Number($('every').value):0;
 if(($('cap').checked&&!limit)||($('remind').checked&&!remind)){$('error').textContent='1~1440분으로 설정해 줘.';return}
 if(limit&&state.today>=limit*60000&&!confirm('이미 한도를 넘겨서 바로 잠겨. 저장할까?'))return;
 modify('prefs',{limit,remind,track:$('track').checked,warn:$('warn').checked,grace:$('grace').checked});
};
$('warn').onchange=()=>{if($('warn').checked)$('grace').checked=true};
for(const id of ['remind','cap'])$(id).onchange=()=>{if($(id).checked)$('track').checked=true};
$('track').onchange=()=>{if(!$('track').checked){$('remind').checked=false;$('cap').checked=false}};
let recurring=false,days=127;
const dayNames='일월화수목금토';
const order=[1,2,3,4,5,6,0];
function modes(){
 const on=state.end>Date.now();
 $('mode').hidden=on;
 $('start').hidden=on||recurring||usageOpen;
 $('usage').hidden=!usageOpen&&!on;
 $('options').hidden=on;
 $('usageTab').setAttribute('aria-pressed',usageOpen);
 $('schedule').hidden=on||!recurring||usageOpen;
 $('nowTab').setAttribute('aria-pressed',!recurring&&!usageOpen);
 $('repeatTab').setAttribute('aria-pressed',recurring&&!usageOpen);
}
$('nowTab').onclick=()=>{usageOpen=false;recurring=false;modes();$('error').textContent=''};
$('repeatTab').onclick=()=>{usageOpen=false;recurring=true;modes();$('error').textContent=''};
function makeButton(label,action,pressed){
 const b=document.createElement('button');b.type='button';b.textContent=label;b.onclick=action;
 if(pressed!==undefined)b.setAttribute('aria-pressed',pressed);
 return b;
}
for(const i of order){
 const b=makeButton(dayNames[i],()=>{days^=1<<i;b.setAttribute('aria-pressed',!!(days&(1<<i)))},true);
 $('days').append(b);
}
const fmt=t=>[Math.floor(t/60),t%60].map(x=>String(x).padStart(2,'0')).join(':');
function renderRules(){
 modes();
 $('rules').replaceChildren();
 $('upcoming').textContent=state.next?'다음 잠금 · '+new Date(state.next).toLocaleString('ko-KR',{timeZone:'Asia/Seoul',weekday:'short',hour:'2-digit',minute:'2-digit'}):'켜진 예약 없음';
 for(const r of state.rules){
  const el=document.createElement('div'),label=document.createElement('div'),sub=document.createElement('small');
  el.className='rule';
  label.textContent=fmt(r.from)+' – '+(r.to<r.from?'익일 ':'')+fmt(r.to);
  sub.textContent=r.days===127?'매일':order.filter(i=>r.days&(1<<i)).map(i=>dayNames[i]).join(' ');
  label.append(document.createElement('br'),sub);
  const rule=JSON.stringify(r);
  el.append(label,makeButton(r.on?'켜짐':'꺼짐',()=>modify('toggle',{rule}),r.on),
    makeButton('삭제',()=>{if(confirm('이 예약을 삭제할까?'))request('remove',{rule})}));
  $('rules').append(el);
 }
}
function modify(type,data){
 if(!state.ready&&$('pass').value!==$('again').value){$('error').textContent='두 암호가 서로 달라.';return}
 request(type,{...data,pass:$('pass').value});
}
function minutesOf(id){
 const v=$(id).value;
 return v?Number(v.slice(0,2))*60+Number(v.slice(3,5)):-1;
}
$('addRule').onclick=()=>modify('add',{from:minutesOf('from'),to:minutesOf('to'),days});
$('start').onsubmit=e=>{
 e.preventDefault();
 if(!state.ready&&$('pass').value!==$('again').value){$('error').textContent='두 암호가 서로 달라.';return}
 request('start',{minutes:60*Number($('h').value)+Number($('m').value),pass:$('pass').value});
};
$('stop').onsubmit=e=>{e.preventDefault();request('stop',{pass:$('key').value,end:state.end})};
$('reset').onclick=()=>{if(confirm('기존 암호를 지울까? 이번 달 해제 횟수는 그대로야.'))request('reset')};


function closePanel(){
 $('veil').hidden=true;
 for(const id of ['key','pass','again'])$(id).value='';
}
const handle=$('open');
handle.title='짧게 누르면 설정 · 꾹 누르면 이동';
handle.style.cssText='touch-action:none;-webkit-touch-callout:none;-webkit-user-select:none;user-select:none;cursor:grab;white-space:nowrap';
let gesture=null,position=null,skipClick=false;
const clamp=v=>Math.min(1,Math.max(0,v));
function bounds(){
 const v=window.visualViewport;
 return {x:(v?.offsetLeft||0)+8,y:(v?.offsetTop||0)+8,
 w:Math.max(1,(v?.width||innerWidth)-handle.offsetWidth-16),
 h:Math.max(1,(v?.height||innerHeight)-handle.offsetHeight-16)};
}
function place(){
 if(!position)return;
 const b=bounds();
 Object.assign(host.style,{right:'auto',left:b.x+clamp(position.x)*b.w+'px',top:b.y+clamp(position.y)*b.h+'px'});
}
GM.getValue('buttonPosition',null).then(p=>{
 if(!gesture&&!position&&Number.isFinite(p?.x)&&Number.isFinite(p?.y)){position=p;place()}
}).catch(()=>{});
window.addEventListener('resize',place);
window.visualViewport?.addEventListener('resize',place);
window.visualViewport?.addEventListener('scroll',place);
handle.oncontextmenu=e=>e.preventDefault();
handle.onpointerdown=e=>{
 if(gesture||!e.isPrimary||e.button!==0)return;
 skipClick=false;
 const r=handle.getBoundingClientRect();
 const g=gesture={id:e.pointerId,x:e.clientX,y:e.clientY,dx:e.clientX-r.left,dy:e.clientY-r.top};
 handle.setPointerCapture(e.pointerId);
 g.timer=setTimeout(()=>{
  g.active=true;skipClick=true;
  handle.style.cursor='grabbing';handle.style.outline='3px solid #b8aaff';
 },400);
};
handle.onpointermove=e=>{
 const g=gesture;
 if(!g||g.id!==e.pointerId)return;
 if(!g.active){
  if(Math.hypot(e.clientX-g.x,e.clientY-g.y)>10){clearTimeout(g.timer);skipClick=true}
  return;
 }
 const b=bounds();
 position={x:clamp((e.clientX-g.dx-b.x)/b.w),y:clamp((e.clientY-g.dy-b.y)/b.h)};
 g.moved=true;place();
};
function finishMove(e){
 const g=gesture;
 if(!g||g.id!==e.pointerId)return;
 clearTimeout(g.timer);gesture=null;
 handle.style.cursor='grab';handle.style.outline='';
 if(g.moved)GM.setValue('buttonPosition',position).catch(()=>{handle.title='위치를 저장하지 못했어. 다시 옮겨 줘.'});
}
handle.onpointerup=handle.onpointercancel=handle.onlostpointercapture=finishMove;
handle.onclick=e=>{
 if(skipClick&&e.detail!==0){skipClick=false;e.preventDefault();return}
 $('veil').hidden=false;request('read');
};

$('close').onclick=closePanel;
$('veil').onclick=e=>{if(e.target===$('veil'))closePanel()};
root.addEventListener('keydown',e=>{e.stopPropagation();if(e.key==='Escape')closePanel()});
window.addEventListener('pageshow',pulse);
setInterval(()=>{if(!document.hidden){tick();paint()}},1000);
request('read');
})();
