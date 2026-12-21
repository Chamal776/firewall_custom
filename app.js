const $=id=>document.getElementById(id);
const fmt=n=>{if(n==null)return "—";let u=["B","KB","MB","GB","TB"],i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};
const esc=v=>String(v??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let profileDirty=false;let selected=null,lastState=null,lastEventId=null,trafficHistory=[],deviceRates={};
const deviceSearch=document.createElement("input");deviceSearch.type="search";deviceSearch.name="aegira_device_inventory_search";deviceSearch.autocomplete="off";deviceSearch.setAttribute("autocapitalize","off");deviceSearch.spellcheck=false;deviceSearch.setAttribute("aria-label","Search devices by name, IP, MAC or type");deviceSearch.placeholder="Search name, IP, MAC or type";deviceSearch.className="device-search";deviceSearch.readOnly=true;deviceSearch.addEventListener("focus",()=>{if(deviceSearch.matches(":-webkit-autofill"))deviceSearch.value="";deviceSearch.readOnly=false});deviceSearch.addEventListener("blur",()=>{deviceSearch.readOnly=true});deviceSearch.addEventListener("animationstart",event=>{if(event.animationName==="aegira-autofill"&&document.activeElement!==deviceSearch){deviceSearch.value="";if(lastState)filterDevices()}});
let deviceStatusView='unknown';
$("devices").querySelector(".panel-head").append(deviceSearch);
deviceSearch.oninput=()=>{if(lastState)refresh()};
$('devices').querySelector('thead tr').innerHTML='<th scope="col">Device</th><th scope="col">Network &amp; Type</th><th scope="col">Access</th><th scope="col">Today · UTC</th><th scope="col">Live Speed</th><th scope="col">Last Seen</th><th scope="col">Actions</th>';
const ipPanel=document.createElement("article");ipPanel.className="panel wide";ipPanel.id="ip-policy";
ipPanel.innerHTML='<div class="panel-head"><div><span class="eyebrow">BRIDGE ENFORCEMENT</span><h2>MAC and IP blocking</h2></div><span class="muted">Saved across reboot</span></div><p class="muted">MAC blocks stop frames sent from a protected device. IP blocks stop its IPv4 or IPv6 traffic across the bridge. An IP can change or be shared.</p><form id="ip-form" class="dns-form"><input id="ip-address" type="text" placeholder="10.5.200.100 or IPv6 address" aria-label="IP to block"><button class="primary">Block IP</button></form><div id="ip-list" class="ip-list"></div><div id="mac-list" class="ip-list"></div>';
$("policy").after(ipPanel);
const healthPanel=document.createElement("article");healthPanel.className="panel wide";healthPanel.id="health";
healthPanel.innerHTML='<div class="panel-head"><div><span class="eyebrow">SYSTEM HEALTH</span><h2>Firewall appliance</h2></div><span class="muted">Live host and link indicators</span></div><div class="traffic-metrics"><div><span>SERVER LOAD</span><strong id="health-load">-</strong><small>1 minute average</small></div><div><span>MEMORY USED</span><strong id="health-memory">-</strong><small>Operating system</small></div><div><span>DATA DISK USED</span><strong id="health-disk">-</strong><small>Firewall database volume</small></div><div><span>PORT LINKS</span><strong id="health-links">-</strong><small id="health-link-speeds">Upstream / protected</small></div></div><div id="service-status" class="ip-list"></div>';
$("traffic").after(healthPanel);
let captureStatus=document.createElement("div");captureStatus.className="caution";captureStatus.id="capture-status";captureStatus.textContent="Capture drops: waiting for data";$("health").append(captureStatus);
const analyticsPanel=document.createElement("article");analyticsPanel.className="panel wide";analyticsPanel.id="analytics";
analyticsPanel.innerHTML='<div class="panel-head"><div><span class="eyebrow">USAGE ANALYTICS</span><h2>Top devices and monthly totals</h2></div><span class="muted">Observed bridge traffic</span></div><div id="top-devices" class="rule-list"></div><div id="monthly-totals" class="rule-list"></div><div class="export-links"><a href="/api/export/devices.csv" download="devices.csv">Export device inventory</a><a href="/api/export/events.csv" download="events.csv">Export audit events</a></div>';
$("health").after(analyticsPanel);
const notifyPanel=document.createElement("article");notifyPanel.className="panel wide";notifyPanel.id="notification-settings";
notifyPanel.innerHTML='<div class="panel-head"><div><span class="eyebrow">BACKGROUND ALERTS</span><h2>Webhook notifications</h2></div><span id="notification-queue" class="muted">-</span></div><p class="muted">Deliver JSON alerts to an HTTPS webhook even when this dashboard is closed. Failed deliveries retry automatically.</p><form id="notify-form" class="dns-form"><input id="notify-url" type="url" placeholder="https://your-webhook.example/alerts" aria-label="HTTPS webhook URL"><label><input id="notify-new" type="checkbox" checked> New device</label><label><input id="notify-ids" type="checkbox" checked> IDS alert</label><label><input id="notify-health" type="checkbox" checked> Service/link change</label><label><input id="notify-enabled" type="checkbox"> Enabled</label><button class="primary">Save alerts</button></form>';
notifyPanel.insertAdjacentHTML('beforeend','<div class="popup-setting"><div><span class="eyebrow">ON-SCREEN ALERTS</span><h3>New Device Popups</h3><p>Show a glass alert for new devices while this dashboard is open. It closes after three seconds. This setting applies to this browser.</p></div><label class="popup-toggle"><input id="new-device-popups" type="checkbox"><span>Enable New Device Popups</span></label></div>');
$('security').after(notifyPanel);
const dosPanel=document.createElement('article');dosPanel.className='panel wide dos-panel';dosPanel.id='dos-protection';
dosPanel.innerHTML='<div class="panel-head"><div><span class="eyebrow">PROTECTED PORT · BRIDGE FIREWALL</span><h2>DoS Protection</h2></div><span class="pill" id="dos-status">Loading…</span></div><p class="muted">Limits unusually rapid new TCP connections and UDP packet floods per device on the protected port. Existing connections and ordinary bulk transfers are not capped.</p><form id="dos-form" class="dos-controls"><label class="dos-switch"><input id="dos-enabled" type="checkbox"><span>Enable DoS Protection</span></label><label>Protection Profile<select id="dos-profile"><option value="relaxed">Relaxed · 400 SYN/s · 30,000 UDP packets/s</option><option value="balanced">Balanced · 200 SYN/s · 15,000 UDP packets/s</option><option value="strict">Strict · 100 SYN/s · 10,000 UDP packets/s</option></select></label><button type="submit" class="primary">Save Protection</button></form><div class="dos-stats"><div><span>Excess TCP SYN Dropped</span><strong id="dos-syn-count">0</strong></div><div><span>Excess UDP Dropped</span><strong id="dos-udp-count">0</strong></div></div><p class="muted dos-note">Counts reset when firewall policy changes or the service restarts. Protection only covers traffic forwarded from the protected port; it cannot stop floods saturating the upstream link.</p>';
notifyPanel.after(dosPanel);
let dosDirty=false;
$('dos-enabled').onchange=$('dos-profile').onchange=()=>{dosDirty=true};
$('dos-form').onsubmit=async event=>{
 event.preventDefault();
 const enabled=$('dos-enabled').checked,profile=$('dos-profile').value;
 if(!await confirmGlass(enabled?'Enable per-device DoS limits on the protected port? Test a client after applying.':'Disable DoS protection on the protected port?')){dosDirty=false;if(lastState)renderDos(lastState);return}
 try{const response=await fetch('/api/policy',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'set-dos',enabled,profile})});const payload=await response.json();if(!response.ok)throw Error(payload.error||'Protection update failed');toast(enabled?'DoS protection enabled':'DoS protection disabled');dosDirty=false;await refresh()}catch(error){toast('DoS protection: '+error.message)}
};
function renderDos(state){const settings=state.policy?.dos||{enabled:false,profile:'balanced'};if(!dosDirty){$('dos-enabled').checked=!!settings.enabled;$('dos-profile').value=settings.profile;}const status=$('dos-status');status.textContent=settings.enabled?'● Active':'○ Off';status.classList.toggle('dos-active',!!settings.enabled);$('dos-syn-count').textContent=Number(state.dos_counters?.syn||0).toLocaleString();$('dos-udp-count').textContent=Number(state.dos_counters?.udp||0).toLocaleString()}

let newDevicePopupsEnabled=true;
try{newDevicePopupsEnabled=localStorage.getItem('aegira-new-device-popups')!=='off'}catch(_error){}
const newDeviceToggle=notifyPanel.querySelector('#new-device-popups');
newDeviceToggle.checked=newDevicePopupsEnabled;
newDeviceToggle.onchange=()=>{newDevicePopupsEnabled=newDeviceToggle.checked;try{localStorage.setItem('aegira-new-device-popups',newDevicePopupsEnabled?'on':'off')}catch(_error){};toast(newDevicePopupsEnabled?'New device popups enabled':'New device popups disabled')};
let notifyLoaded=false;
$("notify-form").onsubmit=async e=>{
 e.preventDefault();let kinds=[];if($("notify-new").checked)kinds.push("new device");if($("notify-ids").checked)kinds.push("IDS alert");if($("notify-health").checked)kinds.push("service health");
 try{let r=await fetch("/api/notify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"configure",url:$("notify-url").value,enabled:$("notify-enabled").checked,kinds})}),j=await r.json();if(!r.ok)throw Error(j.error);toast("Notification settings saved");await refresh()}catch(err){toast(err.message)}
};
const familyField=document.createElement("label");familyField.innerHTML='IP family<select id="rule-family"><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select>';
const nameField=document.createElement("label");nameField.innerHTML='Rule name<input id="rule-name" maxlength="64" placeholder="Optional description">';
$("rule-form").prepend(nameField,familyField);
$("rule-protocol").insertAdjacentHTML("beforeend",'<option value="icmpv6">ICMPv6</option>');
$("rule-family").onchange=()=>{if($("rule-protocol").value.startsWith("icmp"))$("rule-protocol").value="any"};
async function toggleRule(id){
 try{let r=await fetch("/api/policy",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"toggle-rule",id})}),j=await r.json();if(!r.ok)throw Error(j.error);toast("Rule state updated");await refresh()}catch(e){toast(e.message)}
}
function enhanceRules(rules,hits){
 document.querySelectorAll("#rule-list .rule-row").forEach((row,i)=>{
  let rule=rules[i],count=hits?.[rule.id];if(!rule)return;
  let summary=document.createElement("small");summary.className="sub";
  summary.textContent=`${rule.name||"Unnamed"} · ${rule.family} · ${rule.enabled?"enabled":"disabled"} · ${count?.packets||0} hits / ${fmt(count?.bytes||0)} since last policy change`;
  row.insertBefore(summary,row.lastElementChild);
  let toggle=document.createElement("button");toggle.textContent=rule.enabled?"Disable":"Enable";toggle.onclick=()=>toggleRule(rule.id);
  row.insertBefore(toggle,row.lastElementChild);
 });
}
async function ipAct(action,ip){
 try{let r=await fetch("/api/policy",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action,ip})}),j=await r.json();if(!r.ok)throw Error(j.error);toast("IP policy updated");$("ip-address").value="";await refresh()}
 catch(e){toast("IP policy error: "+e.message)}
}
$("ip-form").onsubmit=e=>{e.preventDefault();ipAct("block-ip",$("ip-address").value)};
function updateTraffic(d,previous){
 let now=d.interfaces?.enp4s0||{},old=previous?.interfaces?.enp4s0||{};
 let seconds=Math.max(1,(Date.parse(d.generated_at)-Date.parse(previous?.generated_at||d.generated_at))/1000);
 let rx=previous?Math.max(0,(now.rx_bytes-old.rx_bytes)/seconds):0;
 let tx=previous?Math.max(0,(now.tx_bytes-old.tx_bytes)/seconds):0;
 let oldDevices=new Map((previous?.devices||[]).map(x=>[x.mac,x]));
 deviceRates=Object.fromEntries(d.devices.map(x=>{
  let old=oldDevices.get(x.mac);
  return [x.mac,{rx:old?Math.max(0,(x.rx-old.rx)/seconds):0,tx:old?Math.max(0,(x.tx-old.tx)/seconds):0}];
 }));
 // Live rates and the line chart are owned by the 700 ms feed below.
 // The slower inventory refresh must never replace that chart's SVG.
 $("connections").textContent=d.active_connections??"Unavailable";
 $("drops").textContent=(now.rx_dropped??0)+(now.tx_dropped??0);
}
function showRules(rules){
 $("rule-list").innerHTML=rules.length?rules.map((r,i)=>`<div class="rule-row"><span class="tag ${r.action==="drop"?"blocked":"approved"}">${esc(r.action)}</span><b>${i+1}. ${esc(r.direction)} · ${esc(r.protocol)}:${esc(r.port)}</b><span>${esc(r.source)} → ${esc(r.destination)}</span><button data-rule="${esc(r.id)}" class="danger">Remove</button></div>`).join(""):"No custom rules.";
 document.querySelectorAll("[data-rule]").forEach(b=>b.onclick=async()=>{
  if(!await confirmGlass("Remove this firewall rule?"))return;
  try{let res=await fetch("/api/policy",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"delete-rule",id:b.dataset.rule})});let j=await res.json();if(!res.ok)throw Error(j.error);toast('Firewall rule removed');await refresh()}catch(e){toast(e.message)}
 });
}
function details(mac){
 if(selected!==mac)profileDirty=false;selected=mac;let d=lastState,x=d.devices.find(y=>y.mac===mac);if(!x)return;
 $("detail-title").textContent=mac;$("detail-status").textContent=x.online?"Online · "+x.status:"Last seen · "+x.status;
 let days=d.daily.filter(y=>y.mac===mac).sort((a,b)=>a.day.localeCompare(b.day)).slice(-30),max=Math.max(1,...days.map(y=>y.rx+y.tx));
 $("detail-body").innerHTML=`<div class="detail-kpi"><span>IPV4 ADDRESS</span><b>${esc(x.ip||"Not observed")}</b></div>${$("show-ipv6")?.checked?`<div class="detail-kpi"><span>IPV6 ADDRESS</span><b>${esc(x.ipv6||"Not observed")}</b></div>`:""}<div class="detail-kpi"><span>FIRST OBSERVED</span><b>${new Date(x.first_seen).toLocaleDateString()}</b></div><div class="detail-kpi"><span>DOWNLOAD</span><b>${fmt(x.rx)}</b></div><div class="detail-kpi"><span>UPLOAD</span><b>${fmt(x.tx)}</b></div><div class="bars">${days.map(y=>`<i title="${esc(y.day)} · ${fmt(y.rx+y.tx)}" style="height:${Math.max(5,Math.round((y.rx+y.tx)/max*100))}%"></i>`).join("")}</div><div class="bars-label">Observed daily traffic · latest 30 UTC calendar days. Counts exclude traffic that bypasses this bridge.</div>`;
}
const baseDetails=details;
let activeDeviceTab='usage',tabDeviceMac=null;
const ipHistoryCache=new Map(),ipHistoryAt=new Map(),ipHistoryPending=new Set(),ipHistoryErrors=new Map();
const domainHistoryCache=new Map(),domainHistoryAt=new Map(),domainHistoryPending=new Set(),domainHistoryErrors=new Map();
let activeDomainPeriod='month';
const domainPeriods=[['today','Daily'],['week','Weekly'],['month','Monthly'],['3months','3 Months'],['6months','6 Months'],['year','Yearly']];
function domainHistoryChart(result){
 if(!result)return '';
 const values=new Map();
 const period=result.period;
 let labels=[];
 if(period==='today'){
  for(let hour=0;hour<24;hour++)labels.push([String(hour).padStart(2,'0')+':00',hour]);
  for(const row of result.hours||[])values.set(row.hour,row.requests);
 }else{
  for(const row of result.series||[]){
   let key=row.day;
   if(period==='3months'){
    const monday=new Date(row.day+'T00:00:00Z');monday.setUTCDate(monday.getUTCDate()-(monday.getUTCDay()+6)%7);key=monday.toISOString().slice(0,10);
   }else if(period==='6months'||period==='year')key=row.day.slice(0,7);
   values.set(key,(values.get(key)||0)+row.requests);
  }
  const start=new Date(result.start_day+'T00:00:00Z');
  if(period==='3months')start.setUTCDate(start.getUTCDate()-(start.getUTCDay()+6)%7);
  if(period==='6months'||period==='year')start.setUTCDate(1);
  for(let d=new Date(start);d<=new Date();){
   const key=(period==='6months'||period==='year')?d.toISOString().slice(0,7):d.toISOString().slice(0,10);
   if(!labels.some(([_,existing])=>existing===key))labels.push([key.slice(5),key]);
   if(period==='3months')d.setUTCDate(d.getUTCDate()+7);
   else if(period==='6months'||period==='year')d.setUTCMonth(d.getUTCMonth()+1);
   else d.setUTCDate(d.getUTCDate()+1);
  }
 }
 const max=Math.max(1,...values.values());
 return '<div class="domain-chart" role="img" aria-label="Observed DNS requests by '+(period==='today'?'hour':'day or period')+' in UTC">'+
  labels.map(([label,key],index)=>{const amount=values.get(key)||0,height=amount?Math.max(3,amount/max*100):0;
   return '<div class="domain-chart-column" title="'+esc(label)+': '+amount.toLocaleString()+' DNS requests"><div class="domain-chart-track"><i style="height:'+height.toFixed(1)+'%"></i></div><small>'+((labels.length>20&&index%4!==0&&index!==labels.length-1)?'':esc(label))+'</small></div>';
  }).join('')+'</div>';
}
function renderDeviceDomains(mac,panel){
 const key=mac+'|'+activeDomainPeriod,result=domainHistoryCache.get(key),entries=result?.entries||[];
 const count=(result?.series||[]).reduce((sum,row)=>sum+row.requests,0);
 panel.innerHTML='<div class="profile-section-title"><div><span class="eyebrow">OBSERVED DOMAIN ACTIVITY</span><h3>DNS Requests From This Device</h3></div><span class="profile-history-note">Linked by MAC · Up to 365 UTC Days</span></div>'+
  '<div class="domain-periods" role="group" aria-label="Domain activity date range">'+domainPeriods.map(([period,label])=>'<button type="button" data-domain-period="'+period+'" aria-pressed="'+(period===activeDomainPeriod)+'">'+label+'</button>').join('')+'</div>'+
  '<p class="domain-history-scope">These are domain names requested through ordinary DNS, including background app traffic. They are not confirmed page visits or full browsing URLs. Encrypted DNS, cached results and traffic outside the protected port are not visible.</p>'+
  (result?'<div class="domain-history-totals"><div><small>DNS REQUESTS</small><strong>'+count.toLocaleString()+'</strong></div><div><small>DOMAINS OBSERVED</small><strong>'+Number(result.unique_domains||0).toLocaleString()+'</strong></div><span>'+esc(result.granularity)+' · UTC</span></div>'+domainHistoryChart(result):'')+
  (entries.length?'<div class="domain-history-list">'+entries.map(row=>'<div class="domain-history-entry"><strong>'+esc(row.domain)+'</strong><span>'+(row.day?'UTC Day '+esc(row.day)+' · ':'')+'Last Requested '+esc(new Date(row.last_seen*1000).toLocaleString())+'</span><span>'+Number(row.query_count||0).toLocaleString()+' DNS '+(row.query_count===1?'request':'requests')+'</span></div>').join('')+'</div>':'<p class="muted">'+(domainHistoryErrors.get(key)||(!result?'Loading domain activity…':'No ordinary DNS requests recorded for this device in this period.'))+'</p>')+
  (result?.next_cursor?'<button type="button" class="domain-history-more" id="domain-history-more">Load Older Activity</button>':'');
 panel.querySelectorAll('[data-domain-period]').forEach(button=>button.onclick=()=>{activeDomainPeriod=button.dataset.domainPeriod;renderDeviceDomains(mac,panel);loadDeviceDomains(mac)});
 const more=panel.querySelector('#domain-history-more');if(more){more.disabled=domainHistoryPending.has(key);more.onclick=()=>loadDeviceDomains(mac,true)}
}
async function loadDeviceDomains(mac,older=false){
 const period=activeDomainPeriod,key=mac+'|'+period;
 if(domainHistoryPending.has(key))return;
 if(!older && domainHistoryCache.has(key) && Date.now()-(domainHistoryAt.get(key)||0)<30000)return;
 const current=domainHistoryCache.get(key);
 if(older && !current?.next_cursor)return;
 domainHistoryPending.add(key);
 const query='/api/device/domain-history?mac='+encodeURIComponent(mac)+'&period='+encodeURIComponent(period)+(older?'&before='+encodeURIComponent(current.next_cursor):'');
 try{
  const response=await fetch(query,{cache:'no-store',signal:AbortSignal.timeout(12000)});
  if(response.status===401){location.replace('/login');return}
  const result=await response.json();if(!response.ok)throw Error(result.error||'Domain activity unavailable');
  domainHistoryCache.set(key,{...result,entries:older?[...current.entries,...(result.entries||[])]:result.entries||[]});
  domainHistoryErrors.delete(key);if(!older)domainHistoryAt.set(key,Date.now());
 }catch(error){domainHistoryErrors.set(key,'Could not load domain activity: '+esc(error.message))}
 finally{domainHistoryPending.delete(key);if(selected===mac&&activeDomainPeriod===period){const panel=$('detail-body').querySelector('.profile-domain-panel');if(panel)renderDeviceDomains(mac,panel)}}
}
function renderDeviceIPs(mac,panel){
 const x=lastState?.devices.find(d=>d.mac===mac);if(!x)return;
 const rows=(ipHistoryCache.get(mac)||[]).filter(row=>$('show-ipv6')?.checked||row.family!=='IPv6');
 panel.innerHTML='<div class="profile-section-title"><div><span class="eyebrow">ADDRESS HISTORY</span><h3>IP addresses for this device</h3></div><span class="profile-history-note">Linked by MAC · latest 30 UTC days</span></div>'+
  (rows.length?'<div class="profile-ip-list">'+rows.map(row=>'<div class="profile-ip-entry"><span class="profile-ip-family">'+esc(row.family)+'</span><strong>'+esc(row.address)+'</strong><span class="profile-ip-dates">First recorded '+esc(new Date(row.first_seen).toLocaleString())+'<br>Last observed '+esc(new Date(row.last_seen).toLocaleString())+'</span>'+(row.address===x.ip||row.address===x.ipv6?'<span class="profile-ip-current">Current</span>':'')+'</div>').join('')+'</div>':'<p class="muted">'+(ipHistoryErrors.get(mac)||(!ipHistoryCache.has(mac)?'Loading address history…':'No IP addresses recorded in the last 30 days.'))+'</p>');
}
async function loadDeviceIPs(mac){
 if(ipHistoryPending.has(mac)||Date.now()-(ipHistoryAt.get(mac)||0)<30000)return;
 ipHistoryPending.add(mac);ipHistoryAt.set(mac,Date.now());
 try{let response=await fetch('/api/device/ip-history?mac='+encodeURIComponent(mac),{cache:'no-store'});if(response.status===401){location.replace('/login');return}let result=await response.json();if(!response.ok)throw Error(result.error||'Address history unavailable');ipHistoryCache.set(mac,result.addresses||[]);ipHistoryErrors.delete(mac)}
 catch(error){ipHistoryErrors.set(mac,'Could not load address history: '+esc(error.message))}
 finally{ipHistoryPending.delete(mac);if(selected===mac){let panel=$('detail-body').querySelector('.profile-ip-panel');if(panel)renderDeviceIPs(mac,panel)}}
}
 details=mac=>{
  baseDetails(mac);let x=lastState?.devices.find(d=>d.mac===mac);if(!x)return;
  const typeSelect=$('device-type');
  if(typeSelect)for(const label of ['Speaker','Watch'])if(![...typeSelect.options].some(option=>option.value===label)){
    typeSelect.add(new Option(label,label));
  }
  if(tabDeviceMac!==mac){activeDeviceTab='usage';activeDomainPeriod='month';tabDeviceMac=mac}
  $('detail-title').textContent=x.name||x.hostname||'Unnamed device';
  $('detail-mac').textContent=mac;
  let profilePin=$('profile-pin');
  if(!profilePin){profilePin=document.createElement('button');profilePin.id='profile-pin';profilePin.type='button';profilePin.className='device-pin profile-pin';$('details').querySelector('.panel-head').append(profilePin)}
  profilePin.textContent=x.pinned?'★ Pinned':'☆ Pin Device';
  profilePin.setAttribute('aria-pressed',String(!!x.pinned));
  profilePin.title=x.pinned?'Unpin this device':'Keep this device in your pinned list';
  profilePin.onclick=()=>setDevicePin(mac,!x.pinned);
  const reportTools=document.createElement('div');reportTools.className='device-report-tools';
  reportTools.innerHTML='<div><span class="eyebrow">DEVICE REPORT</span><strong>Export A Premium, Print-Ready Document</strong><small>IP history: latest 30 days · DNS history: selected range</small></div><label>DNS RANGE <select id="report-period"><option value="week">Weekly</option><option value="month">Monthly</option><option value="3months">3 Months</option><option value="6months">6 Months</option><option value="year" selected>Yearly</option></select></label><button type="button" class="primary" id="device-report">Open Report / Save PDF</button>';
  reportTools.querySelector('#device-report').onclick=()=>window.open('/api/device/report?mac='+encodeURIComponent(mac)+'&period='+encodeURIComponent(reportTools.querySelector('#report-period').value),'_blank','noopener');
  for(const label of $('detail-body').querySelectorAll('.detail-kpi span'))if(['DOWNLOAD','UPLOAD'].includes(label.textContent))label.parentElement.remove();
  const summary=document.createElement('div');summary.className='device-usage-summary';
  summary.innerHTML='<div><small>'+(x.online?'CURRENT':'LAST')+' OBSERVED SESSION</small><strong>'+fmt((x.session_rx||0)+(x.session_tx||0))+'</strong><span>Since '+(x.session_start?esc(new Date(x.session_start).toLocaleString()):'the next observed packet')+' · resets after 5 minutes without observed traffic</span></div><div><small>TODAY · UTC</small><strong>'+fmt((x.today_rx||0)+(x.today_tx||0))+'</strong><span>↓ '+fmt(x.today_rx||0)+' · ↑ '+fmt(x.today_tx||0)+'</span></div><div><small>LAST 30 DAYS</small><strong>'+fmt((x.rolling_rx||0)+(x.rolling_tx||0))+'</strong><span>↓ '+fmt(x.rolling_rx||0)+' · ↑ '+fmt(x.rolling_tx||0)+'</span></div>';
  $('detail-body').prepend(summary);
 let extra=document.createElement("div");extra.className="device-extra";
 extra.innerHTML=`<div class="device-profile-grid"><div><span>DEVICE NAME</span><b>${esc(x.name||x.hostname||"Unnamed device")}</b></div><div><span>DEVICE TYPE</span><b>${esc(x.device_type)} <small>${esc(x.type_source)}</small></b></div><div><span>HOSTNAME</span><b>${esc(x.hostname||"Not observed")}</b></div><div><span>MANUFACTURER</span><b>${esc(x.manufacturer||"Not identified")}</b></div><div><span>DHCP VENDOR CLASS</span><b>${esc(x.vendor_class||"Not observed")}</b></div><div><span>LAST SEEN</span><b>${new Date(x.last_seen).toLocaleString()}</b></div><div><span>LIVE DOWNLOAD</span><b>${fmt(x.rx_bps)}/s</b></div><div><span>LIVE UPLOAD</span><b>${fmt(x.tx_bps)}/s</b></div></div><form id="device-form" class="device-form"><label>Display name<input id="device-name" maxlength="64" value="${esc(x.name||"")}" placeholder="e.g. Accounts laptop"></label><label>Device type<select id="device-type">${["Auto","PC","Desktop","Laptop","Router","Phone","Tablet","Printer","TV","Camera","Network","Server","IoT","Other"].map(t=>`<option value="${t}" ${(x.type_override||"Auto")===t?"selected":""}>${t}</option>`).join("")}</select></label><button class="primary">Save device details</button></form>`;
 $("detail-body").append(extra);
 let live=document.createElement("div");live.className="device-extra";live.innerHTML='<h3>Live device bandwidth</h3><div class="legend"><span class="down">● Download</span><span class="up">● Upload</span></div><div id="device-live-chart" class="line-chart"></div>';$("detail-body").append(live);drawLine("device-live-chart",deviceHistory.get(mac)||[],["down","up"],"Selected device bandwidth");
 let form=$("device-form");form.oninput=()=>{profileDirty=true};
 let group=document.createElement("label");group.innerHTML=`Group<input id="device-group" maxlength="32" value="${esc(x.device_group||"")}" placeholder="e.g. Staff">`;
 let notes=document.createElement("label");notes.innerHTML=`Notes<input id="device-notes" maxlength="500" value="${esc(x.notes||"")}" placeholder="Owner or location">`;
 form.insertBefore(group,form.lastElementChild);form.insertBefore(notes,form.lastElementChild);
 $("device-form").onsubmit=async e=>{e.preventDefault();try{let r=await fetch("/api/device",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"update-device",mac,name:$("device-name").value,device_type:$("device-type").value})}),j=await r.json();if(!r.ok)throw Error(j.error);profileDirty=false;toast("Device details saved");await refresh()}catch(error){toast(error.message)}};
 $("device-form").onsubmit=async e=>{e.preventDefault();try{let r=await fetch("/api/device",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"update-device",mac,name:$("device-name").value,device_type:$("device-type").value,device_group:$("device-group").value,notes:$("device-notes").value})}),j=await r.json();if(!r.ok)throw Error(j.error);profileDirty=false;toast("Device details saved");await refresh()}catch(error){toast(error.message)}};
 const body=$('detail-body'),usage=document.createElement('div'),history=document.createElement('div'),domains=document.createElement('div'),tabs=document.createElement('div');
 usage.className='profile-usage-panel';history.className='profile-ip-panel';domains.className='profile-domain-panel';tabs.className='profile-tabs';tabs.setAttribute('role','tablist');tabs.setAttribute('aria-label','Device profile sections');
 while(body.firstChild)usage.append(body.firstChild);
 renderDeviceIPs(mac,history);
 renderDeviceDomains(mac,domains);
 for(const [key,label] of [['usage','Usage & Details'],['ips','IP Address History'],['domains','Domain Activity']]){const button=document.createElement('button');button.type='button';button.textContent=label;button.setAttribute('role','tab');button.setAttribute('aria-selected',String(activeDeviceTab===key));button.onclick=()=>{activeDeviceTab=key;usage.hidden=key!=='usage';history.hidden=key!=='ips';domains.hidden=key!=='domains';for(const tab of tabs.children)tab.setAttribute('aria-selected',String(tab===button));if(key==='ips')loadDeviceIPs(mac);if(key==='domains')loadDeviceDomains(mac)};tabs.append(button)}
 usage.hidden=activeDeviceTab!=='usage';history.hidden=activeDeviceTab!=='ips';domains.hidden=activeDeviceTab!=='domains';body.append(reportTools,tabs,usage,history,domains);
 if(activeDeviceTab==='ips')loadDeviceIPs(mac);
 if(activeDeviceTab==='domains')loadDeviceDomains(mac);
};
const popupHistory=new Map();
function showGlassPopup(title,message,kind='success'){
 const key=title+'|'+message,now=Date.now(),repeatWindow=/connection|failed to fetch|network/i.test(message)?30000:5000;if(now-(popupHistory.get(key)||0)<repeatWindow)return;
 popupHistory.set(key,now);if(popupHistory.size>50)for(const [old,at] of popupHistory)if(now-at>30000)popupHistory.delete(old);
 let host=$('glass-popup-stack');if(!host){host=document.createElement('div');host.id='glass-popup-stack';host.className='glass-popup-stack';host.setAttribute('aria-live','polite');document.body.append(host)}
 const card=document.createElement('article');card.className='glass-popup '+kind;card.setAttribute('role','status');
 const emblem=document.createElement('span');emblem.className='glass-popup-emblem';emblem.textContent=kind==='device'?'⌁':kind==='error'?'!':'✓';
 const content=document.createElement('div');content.className='glass-popup-copy';
 const heading=document.createElement('strong');heading.textContent=title;
 const detail=document.createElement('p');detail.textContent=String(message||'');content.append(heading,detail);
 const close=document.createElement('button');close.type='button';close.className='glass-popup-close';close.setAttribute('aria-label','Dismiss notification');close.textContent='×';
 const progress=document.createElement('span');progress.className='glass-popup-progress';
 card.append(emblem,content,close,progress);host.prepend(card);
 const dismiss=()=>{if(!card.isConnected)return;card.classList.add('closing');setTimeout(()=>card.remove(),180)};
 const timer=setTimeout(dismiss,2800);close.onclick=()=>{clearTimeout(timer);dismiss()};
 while(host.children.length>3)host.lastElementChild.remove();
}
function toast(msg,kind='auto'){const message=String(msg||'');const error=kind==='error'||(kind==='auto'&&/error|fail|lost|denied|unavailable|invalid|enter your|choose a|set both|not granted/i.test(message));showGlassPopup(error?'Action Needs Attention':'Aegira Updated',message,error?'error':'success')}
function confirmGlass(message){return new Promise(resolve=>{
 const overlay=document.createElement('div');overlay.className='glass-confirm-backdrop';
 const dialog=document.createElement('div');dialog.className='glass-confirm';dialog.setAttribute('role','alertdialog');dialog.setAttribute('aria-modal','true');dialog.setAttribute('aria-labelledby','glass-confirm-title');
 const title=document.createElement('h2');title.id='glass-confirm-title';title.textContent='Confirm Action';
 const copy=document.createElement('p');copy.textContent=message;
 const actions=document.createElement('div');actions.className='glass-confirm-actions';
 const cancel=document.createElement('button');cancel.type='button';cancel.textContent='Cancel';
 const proceed=document.createElement('button');proceed.type='button';proceed.className='primary';proceed.textContent='Confirm';
 actions.append(cancel,proceed);dialog.append(title,copy,actions);overlay.append(dialog);document.body.append(overlay);
 const prior=document.activeElement;const finish=value=>{document.removeEventListener('keydown',key);overlay.remove();if(prior?.isConnected)prior.focus();resolve(value)};
 const key=event=>{if(event.key==='Escape')finish(false)};document.addEventListener('keydown',key);
 cancel.onclick=()=>finish(false);proceed.onclick=()=>finish(true);overlay.onclick=event=>{if(event.target===overlay)finish(false)};cancel.focus();
})}
async function act(action,mac){
 if(action==="allowlist"&&!await confirmGlass("Block every unapproved device on the protected port? Keep console access available."))return;
 try{let r=await fetch("/api/policy",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action,mac})}),j=await r.json();if(!r.ok)throw Error(j.error);toast("Policy updated");await refresh()}
 catch(e){toast("Error: "+e.message)}
}
async function dnsAct(action,domain){
 try{let r=await fetch("/api/dns",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action,domain})}),j=await r.json();if(!r.ok)throw Error(j.error);toast("DNS policy updated");$("domain").value="";await refresh()}
 catch(e){toast("DNS error: "+e.message)}
}
let adBusy=false;
async function adAct(action,domain){
 if(adBusy)return;
 adBusy=true;$('ad-action-status').textContent=action==='enable-adblock'||action==='update-adblock'?'Downloading and validating the ad list…':'Applying DNS settings…';
 try{
  let r=await fetch('/api/dns',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,domain})}),j=await r.json();
  if(!r.ok)throw Error(j.error);$('ad-allow-domain').value='';toast('Ad blocking updated');await refresh();
 }catch(e){toast('Ad blocking error: '+e.message);$('ad-action-status').textContent=e.message}
 finally{adBusy=false}
}
function renderAdblock(data){
 let a=data.adblock||{},on=!!a.enabled;
 $('ad-state').textContent=on?'● Enabled':'○ Disabled';$('ad-state').className=on?'ad-state enabled':'ad-state';
 $('ad-toggle').textContent=on?'Disable ad blocking':'Enable ad blocking';
 $('ad-count').textContent=(a.active_count||0).toLocaleString()+' domains blocked';
 $('ad-source-count').textContent=(a.source_count||0).toLocaleString()+' list entries';
 $('ad-last-update').textContent=a.last_update?'Updated '+new Date(a.last_update).toLocaleString():'Not downloaded';
 if(!adBusy)$('ad-action-status').textContent=a.last_error?'Update error: '+a.last_error:'Automatic updates run daily while enabled.';
 $('ad-allow-list').innerHTML=(a.allow||[]).map(x=>`<button data-ad-allow="${esc(x)}" title="Remove allowlist entry">${esc(x)} ×</button>`).join('')||'<span class="muted">No exceptions.</span>';
 document.querySelectorAll('[data-ad-allow]').forEach(b=>b.onclick=()=>adAct('unallow-domain',b.dataset.adAllow));
}
async function refresh(){
 if(inFlight)return;inFlight=true;
 try{
  let r=await fetch("/api/state",{signal:AbortSignal.timeout(12000),cache:"no-store"});if(r.status===401){location.replace("/login");return}if(!r.ok)throw Error("Dashboard request failed");
  let previous=lastState;let d=await r.json(),today=new Date().toISOString().slice(0,10);updateTraffic(d,lastState);lastState=d;renderDos(d);renderProtectionHealth(d);showRules(d.policy.rules||[]);
  enhanceRules(d.policy.rules||[],d.rule_hits);
  $("top-devices").innerHTML='<h3>TOP DEVICES · LAST 30 DAYS</h3>'+(d.top||[]).map((x,i)=>`<div class="rule-row"><b>${i+1}. ${esc(x.name)}</b><small>${esc(x.mac)}</small><strong>${fmt(x.total)}</strong></div>`).join("");
  let monthTotals=new Map();(d.monthly||[]).forEach(x=>monthTotals.set(x.month,(monthTotals.get(x.month)||0)+x.rx+x.tx));
  $("monthly-totals").innerHTML='<h3>MONTHLY OBSERVED USAGE</h3>'+[...monthTotals].sort((a,b)=>b[0].localeCompare(a[0])).slice(0,12).map(([month,bytes])=>`<div class="rule-row"><b>${esc(month)}</b><strong>${fmt(bytes)}</strong></div>`).join("");
  let h=d.health||{},mem=h.memory||{},links=h.links||{};
  $("capture-status").textContent=`Packet observer: ${d.capture?.packets||0} packets reported, ${d.capture?.drops||0} dropped since service start. Per-device totals may undercount when drops rise.`;
  $("health-load").textContent=Number(h.load?.[0]||0).toFixed(2);
  $("health-memory").textContent=mem.MemTotal?Math.round((1-mem.MemAvailable/mem.MemTotal)*100)+"%":"-";
  $("health-disk").textContent=h.disk_total?Math.round(h.disk_used/h.disk_total*100)+"%":"-";
  $("cpu-model").textContent=h.cpu_model||"Not Reported";
  $("cpu-model").title=h.cpu_model||"";
  $("cpu-clock").textContent=h.cpu_mhz?((h.cpu_mhz/1000).toFixed(2)+" GHz"):"Not Reported";
  $("memory-capacity").textContent=mem.MemTotal?fmt(mem.MemTotal):"Not Reported";
  $("memory-speed").textContent=h.memory_speed||"Not Reported";
  $("disk-capacity").textContent=h.disk_total?fmt(h.disk_total):"Not Reported";
  $("disk-available").textContent=h.disk_total?fmt(Math.max(0,h.disk_total-h.disk_used)):"Not Reported";
  $("health-links").textContent=["enp3s0","enp4s0"].filter(n=>links[n]?.carrier).length+" / 2 UP";
  $("service-status").innerHTML='<h3>MONITORED SERVICES</h3>'+Object.entries(d.services||{}).map(([name,active])=>`<span class="tag ${active?"approved":"blocked"}">${esc(name)}: ${active?"active":"inactive"}</span>`).join("");
  $("health-link-speeds").textContent=["enp3s0","enp4s0"].map(n=>n+": "+(links[n]?.carrier?(links[n].speed_mbps||"?")+" Mbps":"down")).join(" · ");
  let recent=d.events.filter(x=>x.kind==="new device");
  $("notification-queue").textContent=(d.pending_deliveries||0)+" queued";
  if(!notifyLoaded){
    $("notify-url").value=d.notifications?.url||"";
    $("notify-enabled").checked=!!d.notifications?.enabled;
    for(let [id,kind] of [["notify-new","new device"],["notify-ids","IDS alert"],["notify-health","service health"]])$(id).checked=!!d.notifications?.kinds?.includes(kind);
    notifyLoaded=true;
  }
  if(lastEventId!==null){
    const newEvents=recent.filter(x=>x.id>lastEventId).sort((a,b)=>a.id-b.id);
    if(newDevicePopupsEnabled)for(const item of newEvents.slice(-3))showGlassPopup('New Device Connected',item.detail,'device');
    if("Notification" in window&&Notification.permission==="granted")for(const item of newEvents)new Notification("New device observed",{body:item.detail});
  }
  lastEventId=Math.max(lastEventId||0,...d.events.map(x=>x.id));
  $("count").textContent=d.devices.length;$("online").textContent=d.devices.filter(x=>x.online).length;
  $("usage").textContent=fmt(d.daily.filter(x=>x.day===today).reduce((a,x)=>a+x.rx+x.tx,0));
  $("alerts-count").textContent=d.alerts.length;
  $("dns-status").textContent=d.dns_active?"DNS service active":"Install DNS service to use domain controls";
  renderAdblock(d);
  $("domain-list").innerHTML=d.domains.map(x=>`<button data-domain="${esc(x)}" title="Remove block">${esc(x)} ×</button>`).join("")||'<span class="muted">No blocked domains.</span>';
  document.querySelectorAll("[data-domain]").forEach(b=>b.onclick=()=>dnsAct("unblock-domain",b.dataset.domain));
  $("mode").textContent=d.policy.mode;$("mode-copy").textContent=d.policy.mode==="observe"?"Unknown devices are observed; explicitly blocked MACs are denied.":"Only approved MACs can send traffic from the protected port.";
  $("ip-list").innerHTML='<h3>Blocked IP addresses</h3>'+((d.policy.blocked_ips||[]).map(ip=>`<button data-unblock-ip="${esc(ip)}" title="Unblock IP">${esc(ip)} ×</button>`).join("")||'<span class="muted">No IP addresses blocked.</span>');
  $("mac-list").innerHTML='<h3>Blocked MAC addresses</h3>'+((d.policy.blocked||[]).map(mac=>`<button data-unblock-mac="${esc(mac)}" title="Unblock MAC">${esc(mac)} ×</button>`).join("")||'<span class="muted">No MAC addresses blocked.</span>');
  document.querySelectorAll("[data-unblock-ip]").forEach(b=>b.onclick=()=>ipAct("unblock-ip",b.dataset.unblockIp));
  document.querySelectorAll("[data-unblock-mac]").forEach(b=>b.onclick=()=>act("unblock",b.dataset.unblockMac));
  $("toggle").textContent=d.policy.mode==="observe"?"Enable MAC allowlist":"Return to observe mode";
  $("toggle").onclick=()=>act(d.policy.mode==="observe"?"allowlist":"observe");
  let rows=d.devices.map(x=>`<tr><td><button type="button" class="device-pin" data-pin="${esc(x.mac)}" aria-pressed="${!!x.pinned}" title="${x.pinned?'Unpin device':'Pin device'}" aria-label="${x.pinned?'Unpin':'Pin'} ${esc(x.name||x.hostname||x.mac)}">${x.pinned?'★':'☆'}</button><button class="device-link" data-device="${esc(x.mac)}">${esc(x.mac)}</button><span class="sub">${x.online?"● Online":"○ Last seen"}</span><span class="sub device-last-mobile">Last Seen: ${new Date(x.last_seen).toLocaleString()}</span><span class="sub device-access-mobile">Access: ${esc(x.status)}</span></td><td class="device-network"></td><td><span class="tag ${esc(x.status)}">${esc(x.status)}</span></td><td class="device-today"></td><td><b class="rate-down">↓ ${fmt(x.rx_bps)}/s</b><br><b class="rate-up">↑ ${fmt(x.tx_bps)}/s</b></td><td>${new Date(x.last_seen).toLocaleString()}</td><td><div class="actions"><button data-action="approve" data-mac="${esc(x.mac)}">Approve</button><button class="danger" data-action="block" data-mac="${esc(x.mac)}">Block</button><button data-action="unblock" data-mac="${esc(x.mac)}">Clear</button></div></td></tr>`).join("");
  $("device-rows").innerHTML=rows;
  document.querySelectorAll("[data-action]").forEach(b=>b.onclick=()=>act(b.dataset.action,b.dataset.mac));
  document.querySelectorAll("[data-pin]").forEach(b=>b.onclick=()=>setDevicePin(b.dataset.pin,b.getAttribute("aria-pressed")!=="true"));
  const query=deviceSearch.value.trim().toLowerCase();
  document.querySelectorAll("[data-device]").forEach(b=>{
    let x=d.devices.find(y=>y.mac===b.dataset.device),row=b.closest("tr");if(!x)return;
    b.textContent=x.name||x.hostname||x.mac;let avatar=document.createElement('span');avatar.className='device-avatar';avatar.textContent=(x.device_type||'D').slice(0,1).toUpperCase();b.prepend(avatar);
    let secondary=document.createElement("span");secondary.className="sub";secondary.textContent=x.mac;
    row.cells[0].append(secondary);

    if(x.ip){let block=document.createElement("button");block.textContent="Block IPv4";block.className="danger";block.onclick=()=>ipAct("block-ip",x.ip);row.cells[6].querySelector(".actions").append(block)}
    if(x.ipv6){let block=document.createElement("button");block.textContent="Block IPv6";block.className="danger ipv6-block";block.onclick=()=>ipAct("block-ip",x.ipv6);row.cells[6].querySelector(".actions").append(block)}
    row.hidden=!!query&&!`${x.name||""} ${x.hostname||""} ${x.ip||""} ${x.mac} ${x.device_type} ${x.manufacturer||""}`.toLowerCase().includes(query);
  });
  document.querySelectorAll("[data-device]").forEach(b=>b.onclick=()=>details(b.dataset.device));
  if(selected&&!profileDirty&&!$("device-form")?.contains(document.activeElement))details(selected);
  let events=[...d.alerts.map(x=>({kind:"IDS · "+(x.action||"alert"),detail:x.signature,at:x.at})),...d.events];
  events.sort((a,b)=>String(b.at).localeCompare(String(a.at)));
  $("time").textContent=new Date().toLocaleString();$("updated").textContent="Updated "+new Date(d.generated_at).toLocaleTimeString();
  workspaceUpdate(d,previous);finishSplash();
 }catch(e){$("connection-state").textContent="● Connection lost";$("connection-state").classList.add("disconnected");toast(e.message)}finally{inFlight=false}
}
$("notifications").onclick=async()=>{if(!("Notification" in window)){toast("Desktop notifications are unavailable in this browser");return}let p=await Notification.requestPermission();toast(p==="granted"?"Desktop alerts enabled":"Notification permission was not granted")};
$("dns-form").onsubmit=e=>{e.preventDefault();dnsAct("block-domain",$("domain").value)};
$("rule-form").onsubmit=async e=>{
 e.preventDefault();let rule={direction:$("rule-direction").value,action:$("rule-action").value,protocol:$("rule-protocol").value,source:$("rule-source").value.trim(),destination:$("rule-destination").value.trim(),port:$("rule-port").value.trim()};
 rule.family=$("rule-family").value;rule.name=$("rule-name").value.trim();
 if(rule.action==="drop"&&rule.source==="any"&&rule.destination==="any"&&rule.port==="any"&&!await confirmGlass("This broad rule can stop traffic across the bridge. Add it?"))return;
 try{let res=await fetch("/api/policy",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"add-rule",rule})});let j=await res.json();if(!res.ok)throw Error(j.error);toast("Firewall rule added");await refresh()}catch(err){toast("Rule error: "+err.message)}
};


/* v0.6 workspace: independent screens backed by the existing management API. */
const screens={overview:['Command Center','A clear view of your network, traffic and appliance health.'],traffic:['Live Traffic','Measured throughput across the protected bridge port.'],devices:['Device Intelligence','Identity, activity, usage history and access controls.'],rules:['Firewall Rules','Ordered IPv4 and IPv6 controls with live rule counters.'],policy:['Access Control','Manage device approval and persistent MAC / IP blocks.'],security:['Security Center','Passive IDS detections, audit events and alert delivery.'],logs:['Logs','Search and export recorded appliance and IDS events.'],dns:['DNS Filtering','Persistent domain controls for clients using 10.5.200.201.'],analytics:['Usage Analytics','Explore recorded daily, monthly and per-device consumption.'],health:['System Performance','Appliance resources, link capacity and service health.']};
screens.power=['Power & Schedule','Control appliance uptime and plan one-time power events.'];
screens.about=['About Aegira','Meet your network guardian and explore its capabilities.'];
screens.recovery=['Health & Recovery','Verify protection coverage and prepare encrypted backups.'];
const paths={overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',traffic:'M2 12h4l3-8 6 16 3-8h4',devices:'M3 4h18v12H3z M8 21h8 M12 16v5',rules:'M4 6h16 M4 12h16 M4 18h16 M8 3v6 M16 9v6 M10 15v6',policy:'M12 2l9 4v6c0 5-9 10-9 10S3 17 3 12V6z M8 12l3 3 5-6',security:'M12 3L2 21h20z M12 9v5 M12 17v1',dns:'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20 M2 12h20 M12 2c-6 5-6 15 0 20 M12 2c6 5 6 15 0 20',analytics:'M4 20V10 M10 20V4 M16 20v-8 M22 20V7',health:'M4 4h16v16H4z M9 9h6v6H9z M8 1v3 M16 1v3 M8 20v3 M16 20v3'};
paths.logs='M5 3h14v18H5z M8 7h8 M8 11h8 M8 15h6';
paths.power='M12 2v10 M6 5a9 9 0 1 0 12 0';
paths.about='M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20 M12 10v6 M12 7v.01';
 paths.recovery='M4 4h16v16H4z M7 12l3 3 7-7 M4 8h16';
const icon=k=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="'+paths[k]+'"/></svg>';
let deviceHistory=new Map();
let screen='overview', livePoints=[],lastGood=0,inFlight=false, chartPaused=false;
function panel(title,body,cls=''){return '<article class="panel '+cls+'"><div class="panel-head"><h2>'+title+'</h2></div>'+body+'</article>'}
function chart(id){return '<div class="line-chart" id="'+id+'"><div class="empty">Collecting measurements…</div></div>'}
function meter(id,label){return '<div class="gauge-card"><div class="gauge" id="'+id+'" style="--value:0"><div><strong>—</strong><small>'+label+'</small></div></div><p id="'+id+'-note">Waiting for measurement</p></div>'}
function setupWorkspace(){
 document.querySelector('.brand b').textContent='Aegira';
  document.querySelector('.brand small').textContent='APPLIANCE CONSOLE / 1.5.0';
 document.querySelectorAll('.sidebar .nav').forEach(x=>x.remove());
 const nav=document.createElement('nav');nav.setAttribute('aria-label','Main navigation');
 nav.innerHTML=Object.entries(screens).map(([k,v])=>'<a class="nav" aria-label="'+v[0]+'" title="'+v[0]+'" href="#'+k+'">'+icon(k)+'<span>'+v[0]+'</span></a>').join('');
 document.querySelector('.nav-label').after(nav);
 document.querySelector('header .eyebrow').textContent='WORKSPACE / OVERVIEW';
 document.querySelector('.top-right').innerHTML='<span id="time"></span><span id="fast-status" class="fast-status">Starting 700 ms feed</span><select id="palette-select" aria-label="Color palette"><option value="mint">Mint</option><option value="cobalt">Cobalt</option><option value="violet">Violet</option><option value="amber">Amber</option><option value="coral">Coral</option></select><button id="appearance-toggle" type="button" aria-label="Switch to light mode" aria-pressed="false" title="Switch color mode">☀ Light</button><button id="refresh-now" aria-label="Refresh measurements">Refresh</button><span class="pill" id="connection-state">Connecting…</span><button id="logout" title="Sign out">Sign out</button>'; 
 const main=document.querySelector('main'), footer=main.querySelector('footer');
   const groups={overview:['overview'],traffic:['traffic'],devices:['devices','details'],rules:['rules'],policy:['policy','ip-policy'],security:['security','notification-settings','dos-protection'],logs:[],dns:['dns'],analytics:['analytics'],health:['health'],power:[],about:[],recovery:[]};
 for(const [key,ids] of Object.entries(groups)){let page=document.createElement('div');page.id='page-'+key;page.className='workspace-page';page.hidden=true;ids.forEach(id=>page.append($(id)));main.insertBefore(page,footer)}
  $('page-about').innerHTML='<section class="about-hero"><div class="about-mark"><img src="/aegira-logo.png" alt="Aegira guardian emblem"></div><div><span class="eyebrow">YOUR NETWORK GUARDIAN</span><h2>Aegira</h2><p class="about-tagline">The Guardian Of Every Connection</p><p class="about-intro">Aegira gives you a clear view of the devices and traffic crossing your protected network, with local controls for access, filtering and security.</p><span class="about-version">Appliance Console · Version 1.5.0</span></div></section><section class="about-section"><div class="about-heading"><span class="eyebrow">CAPABILITIES</span><h2>Protection With A Clear View</h2><p>Explore the controls and insights available in your appliance.</p></div><div class="about-features"><article><span>01</span><h3>Transparent Protection</h3><p>Traffic passes through the bridge while connection state and configured firewall rules guide protection.</p></article><article><span>02</span><h3>Device Intelligence</h3><p>View device names, addresses, likely types, activity and MAC-linked history. Approve or block devices when needed.</p></article><article><span>03</span><h3>Live Traffic And Usage</h3><p>See live network activity, per-device rates and observed usage, including the latest 30 days of daily records.</p></article><article><span>04</span><h3>Access And Firewall Rules</h3><p>Manage device approval, MAC and IP blocks, and ordered traffic rules from dedicated screens.</p></article><article><span>05</span><h3>DNS And Ad Blocking</h3><p>Manage site blocks, ad filtering and allowlist exceptions for devices using Aegira as their DNS resolver.</p></article><article><span>06</span><h3>Security And Appliance Health</h3><p>Review passive threat alerts, service status, system resources, notifications and power schedules.</p></article></div></section><section class="desktop-install-panel"><div><span class="eyebrow">AEGIRA DESKTOP</span><h2>Aegira On Your PC</h2><p>Open the same live dashboard in a dedicated desktop window. Install it on each PC you use to manage the firewall.</p></div><div class="desktop-install-action"><button id="desktop-install" class="primary" hidden>Install Aegira</button><p>If the button is unavailable, use your browser menu:<br><strong>Chrome:</strong> More (⋮) → Cast, Save, And Share → Install Page As App.<br><strong>Edge:</strong> Settings And More → More Tools → Apps → Install This Site As An App.</p></div></section><section class="about-credit"><div><span class="eyebrow">CREATED BY</span><h2>Chamal H. Bandara</h2><p>Developed for thoughtful, local network visibility and control.</p></div><div class="about-legal"><strong>Aegira · 2026</strong><span>© 2026 Aegira. All Rights Reserved.</span></div></section>';
  $('page-power').innerHTML='<div class="power-hero"><div><span class="eyebrow">APPLIANCE OPERATIONS</span><h2>Power, on your terms.</h2><p>Control this firewall and plan a one-time shutdown or RTC wake. Scheduled times use your computer’s local time.</p></div><span class="power-orb">'+icon('power')+'</span></div><article class="panel power-auth"><label for="power-password">Confirm every power action with your dashboard password</label><input id="power-password" type="password" autocomplete="current-password" placeholder="Dashboard password"><span id="power-message" role="status" class="muted">No changes queued.</span></article><div class="power-grid"><article class="panel"><span class="eyebrow">IMMEDIATE ACTIONS</span><h2>Appliance power</h2><p class="muted">Connected devices may lose network access while the firewall is off or rebooting.</p><div class="power-actions"><button id="power-reboot" class="primary">↻ Reboot firewall</button><button id="power-shutdown" class="power-danger">⏻ Power off firewall</button></div></article><article class="panel"><span class="eyebrow">ONE-TIME TIMER</span><h2>Scheduled shutdown</h2><p id="power-off-status" class="power-schedule-status">Loading schedule…</p><label>Turn off at<input id="power-off-at" type="datetime-local"></label><div class="power-actions"><button id="power-off-save" class="primary">Schedule power off</button><button id="power-off-cancel">Cancel schedule</button></div></article><article class="panel"><span class="eyebrow">HARDWARE WAKE ALARM</span><h2>Scheduled power on</h2><p id="power-on-status" class="power-schedule-status">Loading wake alarm…</p><label>Wake at<input id="power-on-at" type="datetime-local"></label><div class="power-actions"><button id="power-on-save" class="primary">Arm RTC wake</button><button id="power-on-cancel">Cancel wake</button></div><p class="muted">Power-on requires an RTC wake alarm supported by your motherboard and firmware. Arming the alarm cannot guarantee that the machine will start from full shutdown.</p></article></div>';
  $('usage').nextElementSibling.textContent='Today UTC · traffic observed on enp4s0';
  for(const label of $('devices').querySelectorAll('thead th'))if(['DOWNLOAD','UPLOAD'].includes(label.textContent))label.textContent+=' · TODAY UTC';
  $('page-analytics').insertAdjacentHTML('beforeend','<p class="muted usage-scope">Usage here includes all traffic seen on the protected port, including local network traffic and protocol headers. It is not an ISP billing meter. The daily history keeps the latest 30 UTC calendar days.</p>');
  for(const [id,action,input] of [['power-reboot','reboot'],['power-shutdown','poweroff'],['power-off-save','schedule-off','power-off-at'],['power-off-cancel','cancel-off'],['power-on-save','schedule-on','power-on-at'],['power-on-cancel','cancel-on']]) $(id).onclick=()=>powerAction(action,input);
  $('page-power').insertAdjacentHTML('beforeend','<article class="panel daily-power"><span class="eyebrow">REPEATS EVERY DAY</span><h2>Daily On & Off Timer</h2><p class="muted">The appliance shuts down at the off time and arms its hardware RTC alarm for the next on time. Times use the selected time zone. This requires a working RTC wake from full shutdown; test it while you have physical access.</p><p id="daily-power-status" class="power-schedule-status">Checking daily schedule…</p><div class="daily-power-fields"><label>Turn Off Each Day<input id="daily-off-time" type="time" value="22:00"></label><label>Turn On Each Day<input id="daily-on-time" type="time" value="06:00"></label><label>Time Zone<input id="daily-timezone" type="text" readonly></label></div><p id="daily-power-preview" class="muted"></p><div class="power-actions"><button id="daily-power-save" class="primary">Enable Daily Timer</button><button id="daily-power-cancel">Disable Daily Timer</button></div></article>');
  $('daily-timezone').value=Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC';
  $('daily-power-save').onclick=()=>powerAction('schedule-daily');
  $('daily-power-cancel').onclick=()=>powerAction('cancel-daily');
  for(const id of ['daily-off-time','daily-on-time']) $(id).onchange=previewDailyPower;
 main.querySelector('.grid')?.remove();const splash=document.createElement('div');splash.id='splash';splash.className='app-splash';splash.innerHTML='<div class="splash-stage"><img class="splash-symbol aegira-mark" src="/aegira-logo.png" alt="" aria-hidden="true" draggable="false"><span class="splash-wordmark"><span class="reveal-unit" style="--step:0">A</span><span class="reveal-unit" style="--step:1">E</span><span class="reveal-unit" style="--step:2">G</span><span class="reveal-unit" style="--step:3">I</span><span class="reveal-unit" style="--step:4">R</span><span class="reveal-unit" style="--step:5">A</span></span><span class="splash-tagline"><span class="tagline-word"><span class="reveal-unit" style="--step:0">T</span><span class="reveal-unit" style="--step:1">h</span><span class="reveal-unit" style="--step:2">e</span></span> <span class="tagline-word"><span class="reveal-unit" style="--step:3">G</span><span class="reveal-unit" style="--step:4">u</span><span class="reveal-unit" style="--step:5">a</span><span class="reveal-unit" style="--step:6">r</span><span class="reveal-unit" style="--step:7">d</span><span class="reveal-unit" style="--step:8">i</span><span class="reveal-unit" style="--step:9">a</span><span class="reveal-unit" style="--step:10">n</span></span> <span class="tagline-word"><span class="reveal-unit" style="--step:11">O</span><span class="reveal-unit" style="--step:12">f</span></span> <span class="tagline-word"><span class="reveal-unit" style="--step:13">E</span><span class="reveal-unit" style="--step:14">v</span><span class="reveal-unit" style="--step:15">e</span><span class="reveal-unit" style="--step:16">r</span><span class="reveal-unit" style="--step:17">y</span></span> <span class="tagline-word"><span class="reveal-unit" style="--step:18">C</span><span class="reveal-unit" style="--step:19">o</span><span class="reveal-unit" style="--step:20">n</span><span class="reveal-unit" style="--step:21">n</span><span class="reveal-unit" style="--step:22">e</span><span class="reveal-unit" style="--step:23">c</span><span class="reveal-unit" style="--step:24">t</span><span class="reveal-unit" style="--step:25">i</span><span class="reveal-unit" style="--step:26">o</span><span class="reveal-unit" style="--step:27">n</span></span></span><div class="splash-line"></div></div>';document.body.append(splash);splash.querySelectorAll('.splash-wordmark .reveal-unit').forEach((el,i)=>setTimeout(()=>el.classList.add('lit'),120+i*110));splash.querySelectorAll('.splash-tagline .reveal-unit').forEach((el,i)=>setTimeout(()=>el.classList.add('lit'),850+i*120));
 $('page-overview').insertAdjacentHTML('afterbegin','<div class="hero"><div><span class="eyebrow">NETWORK OPERATIONS</span><h2>Every connection.<br><em>In focus.</em></h2><p>Transparent bridge visibility with direct control over your protected devices.</p><a class="primary link-button" href="#devices">Explore devices <span>↗</span></a></div><div class="orbit"><div class="orbit-ring"></div><div class="orbit-ring second"></div><div class="orbit-core">'+icon('policy')+'<b>BRIDGE</b><small id="hero-mode">Connecting</small></div><span class="orbit-node n1"></span><span class="orbit-node n2"></span></div></div>');
 $('page-overview').insertAdjacentHTML('beforeend','<div class="two-col">'+panel('Network pulse','<div class="legend"><span class="down">● Download</span><span class="up">● Upload</span><span>Latest 105 seconds · 700 ms sampling</span></div>'+chart('overview-chart')+'<div class="pulse-values"><div><small>DOWNLOAD</small><b id="overview-down">—</b></div><div><small>UPLOAD</small><b id="overview-up">—</b></div></div>')+panel('Resource Pressure','<div class="gauges compact">'+meter('overview-cpu','CPU')+meter('overview-mem','Memory')+meter('overview-disk','Disk')+'</div><a href="#health" class="text-link">View appliance performance →</a>','resource-panel')+'</div><div class="two-col">'+panel('Most active devices','<div id="overview-top"></div>')+panel('Operational status','<div id="overview-services"></div><div class="notice">IDS is passive. Unmatched bridge traffic is allowed unless a configured policy blocks it.</div>')+'</div>');
  $('overview-top').parentElement.querySelector('h2').textContent='Most active today';
 $('traffic-chart').className='line-chart';
 $('traffic-chart').before(Object.assign(document.createElement('div'),{className:'legend',innerHTML:'<span class="down">● Download / protected port out</span><span class="up">● Upload / protected port in</span><button id="pause-chart">Pause chart</button>'}));
 $('page-traffic').insertAdjacentHTML('beforeend',panel('Link utilization','<div id="link-utilization"></div><p class="muted">Each direction is compared with the negotiated protected-port speed. This is link utilization, not an Internet speed test.</p>')+panel('Device bandwidth leaderboard','<div id="bandwidth-leaders"></div>'));
  $('page-health').insertAdjacentHTML('afterbegin','<div class="panel hardware-panel"><div class="panel-head"><h2>Resource Utilization</h2><span class="muted">Live Operating System Measurements</span></div><div class="gauges">'+meter('system-cpu','CPU Utilization')+meter('system-memory','Memory Used')+meter('system-disk','Disk Used')+'</div></div>');
  for(const [gauge, rows] of [['system-cpu',[['Model','cpu-model'],['Current Clock','cpu-clock']]],['system-memory',[['Usable Memory','memory-capacity'],['Memory Speed','memory-speed']]],['system-disk',[['Data Volume','disk-capacity'],['Available','disk-available']]]]){
    $(gauge).parentElement.insertAdjacentHTML('beforeend','<dl class="hardware-meta">'+rows.map(([label,id])=>'<div><dt>'+label+'</dt><dd id="'+id+'">—</dd></div>').join('')+'</dl>');
  }
 $('page-health').insertAdjacentHTML('beforeend',panel('Bridge links','<div id="bridge-map" class="bridge-map"></div>')+panel('CPU history',chart('cpu-chart')));
 $('page-analytics').insertAdjacentHTML('afterbegin',panel('Daily traffic','<div class="legend"><span>UTC dates · recorded days in the last 30 days</span></div><div id="daily-chart" class="daily-chart"></div>'));
 $('analytics').querySelector('h2').textContent='Usage distribution';
 $('page-analytics').insertAdjacentHTML('afterbegin',panel('Live traffic trend','<div class="legend"><span class="down">● Download</span><span class="up">● Upload</span><span>700 ms samples</span></div>'+chart('analytics-live')));
 $('page-analytics').insertAdjacentHTML('beforeend',panel('Devices today','<div id="today-devices"></div>'));
 $('page-dns').insertAdjacentHTML('afterbegin','<div class="feature-banner">'+icon('dns')+'<div><span class="eyebrow">YOUR NETWORK RESOLVER</span><h2>10.5.200.201</h2><p>Domain blocks apply to devices that use this DNS server.</p></div><strong id="domain-count">— domains</strong></div>');
 $('page-dns').insertAdjacentHTML('beforeend','<article class="panel wide ad-panel"><div class="panel-head"><div><span class="eyebrow">OPTIONAL FILTERING</span><h2>Ad and tracker blocking</h2></div><span id="ad-state" class="ad-state">○ Disabled</span></div><p class="muted">A curated hosts list blocks known ad domains for clients using 10.5.200.201. Manual domain blocks above remain independent.</p><div class="ad-stats"><div><small>ACTIVE BLOCKS</small><strong id="ad-count">0 domains blocked</strong></div><div><small>SOURCE</small><strong id="ad-source-count">0 list entries</strong></div><div><small>LAST UPDATE</small><strong id="ad-last-update">Not downloaded</strong></div></div><div class="ad-controls"><button id="ad-toggle" class="primary">Enable ad blocking</button><button id="ad-update">Update list now</button><span class="muted" id="ad-action-status">Ready.</span></div><h3>Allowlist exceptions</h3><form id="ad-allow-form" class="dns-form"><input id="ad-allow-domain" aria-label="Domain to allow" type="text" placeholder="example.com" maxlength="253" required><button>Allow domain</button></form><div id="ad-allow-list" class="domain-list"></div><p class="muted">Allowlisting a domain also excludes its listed subdomains. It does not override a manual domain block above. Encrypted DNS and devices using another resolver can bypass this filter.</p></article>');
 $('ad-toggle').onclick=()=>adAct(lastState?.adblock?.enabled?'disable-adblock':'enable-adblock');
 $('ad-update').onclick=()=>adAct('update-adblock');
 $('ad-allow-form').onsubmit=e=>{e.preventDefault();adAct('allow-domain',$('ad-allow-domain').value)};
 $('page-logs').innerHTML='<section class="logs-hero"><div><span class="eyebrow">APPLIANCE RECORDS</span><h2>Event Logs</h2><p>Browse Aegira audit activity and passive IDS detections in one timeline.</p></div><div class="logs-summary"><strong id="logs-audit-count">—</strong><span>Audit Events</span><strong id="logs-ids-count">—</strong><span>IDS Detections</span></div></section><article class="panel logs-panel"><div class="panel-head"><div><span class="eyebrow">RECORDED HISTORY</span><h2>Event Timeline</h2></div><button id="logs-refresh" type="button">Refresh Logs</button></div><div class="logs-controls"><label>Search<input id="logs-search" type="search" placeholder="Event, device, address or signature" autocomplete="off" maxlength="160"></label><label>Source<select id="logs-source"><option value="all">All Sources</option><option value="audit">Audit</option><option value="ids">IDS</option></select></label><a id="logs-export" class="primary logs-export" href="/api/export/logs.csv" download="aegira-logs.csv">Export CSV</a></div><p id="logs-coverage" class="logs-coverage">Loading recorded events…</p><p id="logs-status" class="logs-status" role="status"></p><div class="logs-table-wrap"><table class="logs-table"><thead><tr><th>Time</th><th>Source</th><th>Event</th><th>Details</th></tr></thead><tbody id="logs-rows"></tbody></table></div><button id="logs-more" type="button" hidden>Show More Events</button></article>';
 $('logs-refresh').onclick=refreshLogs;
 $('logs-search').oninput=renderLogs;
 $('logs-source').onchange=renderLogs;
 $('logs-more').onclick=()=>{logsShown+=100;renderLogs()};
 $('page-security').insertAdjacentHTML('afterbegin','<div class="feature-banner">'+icon('policy')+'<div><span class="eyebrow">SURICATA / PASSIVE DETECTION</span><h2>Threat Visibility</h2><p>Review detections and delivery status. Passive IDS does not block attacks.</p></div><strong id="ids-service">—</strong></div><div id="ids-diagnostics" class="ids-diagnostics" role="status">Checking sensor and event log…</div><div id="ids-detections" class="panel ids-detections"><div class="panel-head"><h2>IDS Detections</h2><span id="ids-count" class="muted">Loading…</span></div><div id="ids-alert-list"></div></div>');
 $('security').querySelector('.panel-head').insertAdjacentHTML('afterend','<div class="toolbar"><input id="event-search" placeholder="Search events or signatures" aria-label="Search events"><select id="event-kind" aria-label="Event category"><option value="all">All events</option><option value="ids">IDS detections</option><option value="audit">Audit events</option></select><a href="/api/export/events.csv">Export audit CSV ↗</a></div>');
  $('page-security').insertAdjacentHTML('beforeend','<article id="security-incidents" class="panel"><div class="panel-head"><div><span class="eyebrow">GROUPED DETECTIONS</span><h2>Security Incidents</h2></div><a href="/api/export/incidents.csv" download="aegira-incidents.csv">Export Incidents CSV</a></div><div id="incident-list" class="insight-list"></div></article><article id="dns-bypass" class="panel"><div class="panel-head"><div><span class="eyebrow">PROTECTED PORT</span><h2>DNS Bypass Visibility</h2></div><span class="muted">Latest 30 days</span></div><p class="muted">Direct DNS attempts to other destinations on ports 53 and 853. DNS inside HTTPS cannot be identified here. A request does not prove it was allowed through the firewall.</p><div id="dns-bypass-list" class="insight-list"></div></article>');
  const securitySections=[['ids-detections','Detections'],['security-incidents','Incidents'],['dns-bypass','DNS Bypass'],['security','Activity'],['notification-settings','Notifications'],['dos-protection','DoS Protection']];
  const securityTabs=document.createElement('div');securityTabs.className='security-tabs';securityTabs.setAttribute('role','tablist');securityTabs.setAttribute('aria-label','Security Center sections');
  for(const [id,label] of securitySections){const tab=document.createElement('button');tab.type='button';tab.className='security-tab';tab.id='security-tab-'+id;tab.textContent=label;tab.setAttribute('role','tab');tab.setAttribute('aria-controls',id);tab.onclick=()=>selectSecuritySection(id);securityTabs.append(tab)}
  securityTabs.onkeydown=e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();const tabs=[...securityTabs.children],current=tabs.indexOf(document.activeElement);const next=e.key==='Home'?0:e.key==='End'?tabs.length-1:(current+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;tabs[next].click();tabs[next].focus()};
  $('ids-detections').before(securityTabs);selectSecuritySection('ids-detections');
  $('page-policy').insertAdjacentHTML('beforeend','<article class="panel"><div class="panel-head"><div><span class="eyebrow">READ-ONLY POLICY CHECK</span><h2>Why Was This Blocked?</h2></div></div><p class="muted">Enter a connection to check the current rule order. This is a policy prediction for a new packet, not proof of what happened to a past connection.</p><form id="explain-form" class="explain-form"><label>Direction<select id="explain-direction"><option value="outbound">Protected to upstream</option><option value="inbound">Upstream to protected</option></select></label><label>Device MAC (if known)<input id="explain-mac" placeholder="aa:bb:cc:dd:ee:ff"></label><label>Source IP<input id="explain-source" required placeholder="10.5.200.100"></label><label>Destination IP<input id="explain-destination" required placeholder="1.1.1.1"></label><label>Protocol<select id="explain-protocol"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="icmpv6">ICMPv6</option></select></label><label>Destination Port<input id="explain-port" type="number" min="0" max="65535" value="443"></label><button class="primary">Explain Policy</button></form><div id="explain-result" class="insight-result" role="status">Enter the details above to see the first matching rule.</div></article>');
  $('explain-form').onsubmit=explainConnection;
  $('page-recovery').innerHTML='<div class="feature-banner"><div><span class="eyebrow">OPERATIONS</span><h2>Protection Health & Recovery</h2><p>See what is running, then keep a portable encrypted copy of the settings and device history.</p></div></div><article class="panel"><div class="panel-head"><h2>Protection Health</h2><span class="muted">Live appliance observations</span></div><div id="protection-health" class="health-checks"></div></article><article class="panel"><div class="panel-head"><h2>Encrypted Backup</h2><span id="backup-mount-status" class="muted">Checking network share.</span></div><p class="muted">Download a password-protected snapshot of settings and stored device history. Keep the backup passphrase safe; Aegira cannot recover it.</p><form id="backup-export-form" class="explain-form"><label>Dashboard Password<input id="backup-password" type="password" autocomplete="current-password" required></label><label>Backup Passphrase (12+ characters)<input id="backup-passphrase" type="password" autocomplete="new-password" minlength="12" required></label><button class="primary">Download Encrypted Backup</button></form><p id="backup-result" class="muted" role="status"></p><p id="backup-schedule" class="muted"></p><p class="muted">Scheduled backups require a mounted network share at /mnt/aegira-backups and a passphrase file on the appliance. Restore is an offline console action to prevent replacing a live database or accidentally disconnecting your management session. See the included recovery guide.</p></article>';
  $('backup-export-form').onsubmit=exportEncryptedBackup;
 $('devices').querySelector('.panel-head').insertAdjacentHTML('afterend','<div class="device-status-tabs" role="group" aria-label="Device approval status"><button type="button" data-device-status="unknown" aria-pressed="true"><span>Unknown</span><strong data-status-count="unknown">0</strong><small>Needs review</small></button><button type="button" data-device-status="approved" aria-pressed="false"><span>Approved</span><strong data-status-count="approved">0</strong><small>Approved MAC</small></button><button type="button" data-device-status="blocked" aria-pressed="false"><span>Blocked</span><strong data-status-count="blocked">0</strong><small>MAC or IP blocked</small></button><button type="button" data-device-status="pinned" aria-pressed="false"><span>★ Pinned</span><strong data-status-count="pinned">0</strong><small>Quick access</small></button><button type="button" data-device-status="all" aria-pressed="false"><span>All Devices</span><strong data-status-count="all">0</strong><small>Observed inventory</small></button></div><p class="device-status-note">Pinned devices are linked to their MAC and always appear first. The Pinned view includes offline devices and devices without a current IP. Unknown means neither explicitly approved nor blocked.</p><div class="toolbar"><select id="device-filter" aria-label="Device activity filter"><option value="online" selected>Online only</option><option value="all">Online and offline</option><option value="offline">Offline history</option></select><select id="device-type-filter" aria-label="Filter by type"><option value="all">All types</option><option value="PC">PC</option><option value="Router">Router</option><option value="Phone">Phone</option><option value="Laptop">Laptop</option><option value="Unknown">Unknown</option></select><select id="device-sort" aria-label="Device sort"><option value="recent">Recently seen</option><option value="speed">Highest live speed</option><option value="usage">Highest usage today</option><option value="name">Name</option></select><label class="device-switch"><input id="show-ipv6" type="checkbox"> Show IPv6</label><label class="device-switch"><input id="show-no-ip" type="checkbox"> Show without IP</label><span id="device-result-count"></span><a href="/api/export/devices.csv">Export inventory ↗</a></div>');
 $('policy').insertAdjacentHTML('beforeend','<form id="manual-mac-form" class="dns-form"><input id="manual-mac" required placeholder="aa:bb:cc:dd:ee:ff" pattern="([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}" aria-label="MAC address"><select id="manual-mac-action" aria-label="MAC action"><option value="approve">Approve MAC</option><option value="block">Block MAC</option><option value="unblock">Clear MAC status</option></select><button class="primary">Apply</button></form><h3>Approved devices</h3><div id="approved-list" class="ip-list"></div>');
 $('manual-mac-form').onsubmit=e=>{e.preventDefault();act($('manual-mac-action').value,$('manual-mac').value.toLowerCase())};
 $('details').insertAdjacentHTML('afterbegin','<a class="text-link" href="#devices">← Device inventory</a>');
 $('rules').querySelector('.eyebrow').textContent='PERSISTENT IPV4 / IPV6 FILTER';
 $('rule-source').parentElement.firstChild.textContent='Source IP / CIDR';$('rule-destination').parentElement.firstChild.textContent='Destination IP / CIDR';
 $('rule-protocol').querySelector('[value="any"]').textContent='Any protocol';
 document.querySelector('footer span').textContent='© 2026 Aegira · Developed by Chamal H. Bandara';
 $('device-filter').onchange=filterDevices;$('device-type-filter').onchange=filterDevices;$('device-sort').onchange=filterDevices;deviceSearch.oninput=filterDevices;
 $('devices').querySelectorAll('[data-device-status]').forEach(button=>button.onclick=()=>{deviceStatusView=button.dataset.deviceStatus;filterDevices()});
 $('device-rows').closest('table').insertAdjacentHTML('afterend','<p id="device-empty" class="device-empty" hidden></p>');
 $('show-ipv6').onchange=()=>{filterDevices();if(selected&&!profileDirty)details(selected)};
 $('show-no-ip').onchange=filterDevices;
 $('event-search').oninput=renderEvents;$('event-kind').onchange=renderEvents;
 $('refresh-now').onclick=refresh;$('pause-chart').onclick=()=>{chartPaused=!chartPaused;$('pause-chart').textContent=chartPaused?'Resume chart':'Pause chart'};
 window.addEventListener('hashchange',route);route();
}
 function selectSecuritySection(id){for(const sectionId of ['ids-detections','security-incidents','dns-bypass','security','notification-settings','dos-protection']){const active=sectionId===id;$(sectionId).hidden=!active;const tab=$('security-tab-'+sectionId);tab.setAttribute('aria-selected',String(active));tab.tabIndex=active?0:-1}}
 let insightsBusy=false;
 async function refreshInsights(){
  if(insightsBusy)return;insightsBusy=true;
  try{const response=await fetch('/api/insights',{cache:'no-store'});if(!response.ok)throw Error('Insights unavailable');const data=await response.json();
   $('incident-list').innerHTML=data.incidents.map(x=>'<div class="insight-row"><div><strong>'+esc(x.signature)+'</strong><span>'+esc(x.source||'Unknown source')+' → '+esc(x.destination||'Unknown destination')+'</span></div><div><b>'+Number(x.count).toLocaleString()+' alert'+(x.count===1?'':'s')+'</b><small>'+esc(new Date(x.last).toLocaleString())+'</small></div></div>').join('')||'<div class="empty">No recent IDS incidents in the current log window.</div>';
   $('dns-bypass-list').innerHTML=data.dns_bypass.map(x=>'<div class="insight-row"><div><strong>'+esc(x.name)+'</strong><span>'+esc(x.mac)+' · '+esc(x.destination)+':'+esc(x.port)+' '+esc(x.transport)+'</span></div><div><b>'+Number(x.attempts).toLocaleString()+' attempts</b><small>'+esc(new Date(x.last_seen*1000).toLocaleString())+'</small></div></div>').join('')||'<div class="empty">No direct external DNS attempts recorded on the protected port.</div>';
  }catch(e){$('incident-list').textContent='Could not load incidents: '+e.message;$('dns-bypass-list').textContent='Could not load DNS observations: '+e.message}finally{insightsBusy=false}
 }
 async function explainConnection(event){event.preventDefault();const result=$('explain-result');result.textContent='Checking current policy.';
  const body={source:$('explain-source').value.trim(),destination:$('explain-destination').value.trim(),mac:$('explain-mac').value.trim(),direction:$('explain-direction').value,protocol:$('explain-protocol').value,port:$('explain-port').value};
  try{const response=await fetch('/api/policy/explain',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const data=await response.json();if(!response.ok)throw Error(data.error||'Policy check failed');result.innerHTML='<strong>'+esc(data.verdict.toUpperCase())+'</strong><p>'+esc(data.reason)+'</p><small>'+esc(data.scope)+'</small>'}catch(e){result.textContent=e.message}
 }
 function renderProtectionHealth(d){const health=$('protection-health');if(!health)return;const links=d.health?.links||{};
  const items=[['Bridge Firewall',!!d.services?.nftables,'nftables policy service'],['Protected Port',!!links.enp4s0?.carrier,'enp4s0 · '+(links.enp4s0?.speed_mbps||'?')+' Mbps'],['Upstream Port',!!links.enp3s0?.carrier,'enp3s0 · '+(links.enp3s0?.speed_mbps||'?')+' Mbps'],['DNS Resolver',!!d.dns_active,'dnsmasq'],['IDS Sensor',!!d.services?.['firewallcentral-ids'],'Passive Suricata'],['Capture Drops',Number(d.capture?.drops||0)===0,'Dropped: '+Number(d.capture?.drops||0).toLocaleString()]];
  health.innerHTML=items.map(([name,active,note])=>'<div class="health-check"><span class="health-indicator '+(active?'healthy':'unhealthy')+'"></span><div><strong>'+esc(name)+'</strong><small>'+esc(note)+'</small></div><b>'+((active?'Running':'Check'))+'</b></div>').join('')}
 async function refreshBackupStatus(){try{const response=await fetch('/api/backup/status',{cache:'no-store'});if(!response.ok)throw Error('Unavailable');const data=await response.json();$('backup-mount-status').textContent=data.mounted?'Network share mounted':'Network share not mounted';$('backup-schedule').textContent=(data.configured?'Passphrase configured. ':'Passphrase not configured. ')+(data.latest?'Latest backup: '+data.latest+'. ':'No scheduled backup recorded. ')+data.schedule}catch(e){$('backup-mount-status').textContent='Backup status unavailable'}}
 async function exportEncryptedBackup(event){event.preventDefault();const status=$('backup-result');const button=$('backup-export-form').querySelector('button');button.disabled=true;status.textContent='Creating encrypted backup.';
  try{const body={password:$('backup-password').value,passphrase:$('backup-passphrase').value};const response=await fetch('/api/backup/export',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});if(!response.ok){const data=await response.json();throw Error(data.error||'Backup failed')}const blob=await response.blob();const filename=/filename="([^"]+)"/.exec(response.headers.get('Content-Disposition')||'')?.[1]||'Aegira.aegbackup';const url=URL.createObjectURL(blob);const link=document.createElement('a');link.href=url;link.download=filename;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);status.textContent='Encrypted backup downloaded. Copy it to storage outside this appliance.';{$('backup-password').value='';$('backup-passphrase').value=''}
  }catch(e){status.textContent='Backup failed: '+e.message}finally{button.disabled=false}
 }
function replaceSecurityRows(list,markup){
 if(list.innerHTML===markup)return;
 const oldTop=list.scrollTop,oldHeight=list.scrollHeight;
 const firstVisible=[...list.children].find(row=>row.offsetTop+row.offsetHeight>oldTop);
 const key=firstVisible?.getAttribute('data-event-key'),offset=firstVisible?firstVisible.offsetTop-oldTop:0;
 list.innerHTML=markup;
 const anchor=key?[...list.children].find(row=>row.getAttribute('data-event-key')===key):null;
 if(anchor&&oldTop>0)list.scrollTop=anchor.offsetTop-offset;
 else if(oldTop>0)list.scrollTop=Math.max(0,oldTop+list.scrollHeight-oldHeight);
}
function route(){const parts=location.hash.slice(1).split('/');screen=screens[parts[0]]?parts[0]:'overview';document.querySelectorAll('.workspace-page').forEach(p=>p.hidden=p.id!=='page-'+screen);document.querySelectorAll('.nav').forEach(n=>{n.classList.toggle('current',n.hash==='#'+screen);if(n.hash==='#'+screen)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current')});document.querySelector('header h1').textContent=screens[screen][0];document.querySelector('header p').textContent=screens[screen][1];document.querySelector('header .eyebrow').textContent='WORKSPACE / '+screen.toUpperCase();if(screen==='devices'){let mac=parts[1];if(selected!==mac)profileDirty=false;selected=mac||null;$('devices').hidden=!!mac;$('details').hidden=!mac;if(mac&&lastState)details(mac)}if(screen==='power')refreshPower();if(screen==='security'){refreshIds();refreshInsights()}if(screen==='recovery')refreshBackupStatus();if(screen==='logs')refreshLogs();if(screen==='analytics'&&lastState)$('daily-chart').innerHTML=dailyUsageChart(lastState.daily||[]);window.scrollTo({top:0,behavior:'instant'})}
let logsEntries=[],logsBusy=false,logsShown=100,logsCoverage='';
async function refreshLogs(){
 if(logsBusy)return;
 logsBusy=true;$('logs-status').textContent='Loading events…';
 try{
  const response=await fetch('/api/logs',{cache:'no-store',signal:AbortSignal.timeout(15000)});
  if(response.status===401){location.replace('/login');return}
  const data=await response.json();if(!response.ok)throw Error(data.error||'Logs unavailable');
  logsEntries=data.entries||[];logsCoverage=data.coverage||'';
  $('logs-audit-count').textContent=(data.audit_count||0).toLocaleString();
  $('logs-ids-count').textContent=(data.ids_count||0).toLocaleString();
  $('logs-coverage').textContent=logsCoverage;
  renderLogs();
 }catch(error){$('logs-status').textContent='Unable to load logs: '+error.message}
 finally{logsBusy=false}
}
function renderLogs(){
 const q=$('logs-search').value.trim().toLowerCase();
 const source=$('logs-source').value;
 const matches=logsEntries.filter(item=>(source==='all'||item.source.toLowerCase()===source)&&
  (!q||(item.source+' '+item.kind+' '+item.detail).toLowerCase().includes(q)));
 $('logs-rows').innerHTML=matches.slice(0,logsShown).map(item=>'<tr><td><time>'+esc(item.at?new Date(item.at).toLocaleString():'Time unknown')+'</time></td><td><span class="logs-badge '+(item.source==='IDS'?'logs-ids':'')+'">'+esc(item.source)+'</span></td><td><strong>'+esc(item.kind)+'</strong></td><td class="logs-detail">'+esc(item.detail)+'</td></tr>').join('')||'<tr><td colspan="4" class="logs-empty">No events match these filters.</td></tr>';
 $('logs-status').textContent='Showing '+Math.min(matches.length,logsShown).toLocaleString()+' of '+matches.length.toLocaleString()+' matching recorded events.';
 $('logs-more').hidden=matches.length<=logsShown;
 $('logs-export').href='/api/export/logs.csv?source='+encodeURIComponent(source)+'&q='+encodeURIComponent(q);
}
let idsBusy=false;
async function refreshIds(){
 if(idsBusy)return;
 idsBusy=true;
 try{
  const r=await fetch('/api/ids',{cache:'no-store'});
  if(r.status===401){location.href='/login';return}
  const d=await r.json();if(!r.ok)throw Error(d.error||'IDS status unavailable');
  $('ids-service').textContent=d.active?'● Sensor Running':'● Sensor Stopped';
  const logStatus=d.error?d.error:!d.log_exists?'No Suricata event log found. Check the IDS service and EVE output.':!d.log_bytes?'Event log is empty. Check capture interface and Suricata configuration.':'Last log event: '+(d.last_event_at?new Date(d.last_event_at).toLocaleString():'Unknown');
  $('ids-diagnostics').textContent=(d.active?'Passive detection is running. ':'Passive detection is not running. ')+logStatus;
  $('ids-count').textContent=d.alerts.length+' recent detection'+(d.alerts.length===1?'':'s');
  replaceSecurityRows($('ids-alert-list'),d.alerts.length?d.alerts.map(x=>'<div class="event" data-event-key="'+esc([x.at,x.signature,x.src,x.dst].join('|'))+'"><span class="event-mark warning">!</span><div><b>'+esc(x.signature||'Unidentified alert')+'</b><p>'+esc(x.src||'Unknown source')+' → '+esc(x.dst||'Unknown destination')+' · '+esc(x.action||'Observed')+'</p></div><time>'+esc(x.at?new Date(x.at).toLocaleString():'Time unknown')+'</time></div>').join(''):'<div class="empty">No IDS detections in the recent log window. Review sensor status above.</div>');
 }catch(e){$('ids-diagnostics').textContent='Unable to load IDS status: '+e.message}
 finally{idsBusy=false}
}
async function refreshPower(){
 try{const r=await fetch('/api/power');if(r.status===401){location.href='/login';return}const d=await r.json();if(!r.ok)throw Error(d.error||'Power status unavailable');
 $('power-off-status').textContent=d.off?'Scheduled for '+new Date(d.off).toLocaleString():'No shutdown scheduled';
 $('power-on-status').textContent=d.on?'RTC alarm armed for '+new Date(d.on).toLocaleString():(d.rtc_available?'No wake alarm armed':'RTC wake alarm unavailable on this machine');
 $('power-on-save').disabled=!d.rtc_available;
 if(d.daily){
   $('daily-off-time').value=d.daily.off;$('daily-on-time').value=d.daily.on;
   $('daily-timezone').value=d.daily.timezone;
   $('daily-power-status').textContent='Enabled · Off '+d.daily.off+' / On '+d.daily.on+' ('+d.daily.timezone+')';
 }else $('daily-power-status').textContent='Daily timer disabled';
 $('daily-power-save').disabled=!d.rtc_available||!!d.off||!!d.on;
 $('daily-power-cancel').disabled=!d.daily;
 $('daily-power-preview').textContent=d.daily_next_off?'Next off '+new Date(d.daily_next_off).toLocaleString()+' · Next on '+new Date(d.daily_next_on).toLocaleString():(d.rtc_available?'Set both times and enable the daily timer.':'This hardware has no writable RTC wake alarm.');
 }catch(e){$('power-message').textContent=e.message}
}
function previewDailyPower(){
 $('daily-power-preview').textContent='Daily off '+$('daily-off-time').value+' · Daily on '+$('daily-on-time').value+' ('+$('daily-timezone').value+'). Save to see the exact next dates.';
}
async function powerAction(action,input){
 const password=$('power-password').value; if(!password){$('power-message').textContent='Enter your dashboard password first.';toast('Enter your dashboard password first.');return}
 let at; if(input){let value=$(input).value;if(!value){$('power-message').textContent='Choose a date and time first.';toast('Choose a date and time first.');return}at=new Date(value).toISOString()}
 const daily=action==='schedule-daily';
 if(daily&&(!$('daily-off-time').value||!$('daily-on-time').value)){$('power-message').textContent='Set both daily times.';toast('Set both daily times.');return}
 if(daily&&!await confirmGlass('Enable daily power-off and RTC wake? Test that this machine wakes from shutdown while you have physical access.'))return;
 if(action==='cancel-daily'&&!await confirmGlass('Disable the daily timer and its Aegira RTC wake alarm?'))return;
 if(['poweroff','reboot'].includes(action)&&!await confirmGlass(action==='poweroff'?'Power off the firewall now? Network access may stop until someone powers it on.':'Reboot the firewall now? Network access will be interrupted.'))return;
 const buttons=$('page-power').querySelectorAll('button');buttons.forEach(b=>b.disabled=true);
 try{const payload={action,at,password};if(daily){payload.off=$('daily-off-time').value;payload.on=$('daily-on-time').value;payload.timezone=$('daily-timezone').value}const r=await fetch('/api/power',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});const d=await r.json();if(!r.ok)throw Error(d.error||'Power action failed');$('power-message').textContent=d.message||'Schedule saved.';toast(d.message||'Schedule saved.');$('power-password').value='';if(!['poweroff','reboot'].includes(action))await refreshPower()}
 catch(e){$('power-message').textContent=e.message;toast('Power action failed: '+e.message)}
 finally{buttons.forEach(b=>b.disabled=false)}
}
function displayDeviceType(x){return x.device_type==='Desktop'?'PC':(x.device_type||'Unknown')}
async function setDevicePin(mac,pinned){
 try{
  const response=await fetch('/api/device',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'set-pin',mac,pinned})});
  const result=await response.json();
  if(!response.ok)throw Error(result.error||'Could not update pin');
  const device=lastState?.devices.find(x=>x.mac===mac);if(device)device.pinned=pinned?1:0;
  const profilePin=$('profile-pin');if(profilePin&&selected===mac){profilePin.textContent=pinned?'★ Pinned':'☆ Pin Device';profilePin.setAttribute('aria-pressed',String(pinned));profilePin.title=pinned?'Unpin this device':'Keep this device in your pinned list'}
  const rowPin=[...document.querySelectorAll('[data-pin]')].find(button=>button.dataset.pin===mac);if(rowPin){rowPin.textContent=pinned?'★':'☆';rowPin.setAttribute('aria-pressed',String(pinned));rowPin.title=pinned?'Unpin device':'Pin device'}
  filterDevices();toast(pinned?'Device pinned':'Device unpinned');
  await refresh();
 }catch(error){toast(error.message)}
}
function deviceStatusCategory(x){return String(x.status||'').toLowerCase().includes('blocked')?'blocked':x.status==='approved'?'approved':'unknown'}
function deviceIPv4(x){return x.ip&&!['0.0.0.0','255.255.255.255'].includes(x.ip)?x.ip:null}
function deviceIPv6(x){return x.ipv6&&x.ipv6!=='::'&&!x.ipv6.toLowerCase().startsWith('fe80:')?x.ipv6:null}
function filterDevices(){
 if(!lastState)return;
 let q=deviceSearch.value.toLowerCase(),filter=$('device-filter').value,kind=$('device-type-filter').value,sort=$('device-sort').value;
 let show6=$('show-ipv6').checked,showMissing=$('show-no-ip').checked;
 let rows=[...$('device-rows').rows],byMac=new Map(lastState.devices.map(x=>[x.mac,x]));
 let get=r=>byMac.get(r.querySelector('[data-device]')?.dataset.device);
  rows.sort((a,b)=>{let x=get(a),y=get(b);if(!x||!y)return 0;if(!!x.pinned!==!!y.pinned)return Number(!!y.pinned)-Number(!!x.pinned);return sort==='speed'?(y.rx_bps+y.tx_bps)-(x.rx_bps+x.tx_bps):sort==='usage'?(y.today_rx+y.today_tx)-(x.today_rx+x.today_tx):sort==='name'?(x.name||x.hostname||x.mac).localeCompare(y.name||y.hostname||y.mac):String(y.last_seen).localeCompare(x.last_seen)});
 let visible=0,counts={all:0,unknown:0,approved:0,blocked:0,pinned:0};
 for(let row of rows){
  let x=get(row);if(!x)continue;
   row.cells[3].innerHTML=`<b class="usage-down">↓ ${fmt(x.today_rx||0)}</b><br><b class="usage-up">↑ ${fmt(x.today_tx||0)}</b>`;
  let ip4=deviceIPv4(x),ip6=deviceIPv6(x),available=!!(ip4||(show6&&ip6));
  let ipv6Button=row.querySelector('.ipv6-block');if(ipv6Button)ipv6Button.hidden=!show6;
  row.cells[1].innerHTML='<span class="network-ip">'+(ip4?esc(ip4):'<span class="muted">No IPv4 observed</span>')+'</span>'+(show6&&ip6?'<span class="sub ipv6-value">'+esc(ip6)+'</span>':'')+'<b class="network-type">'+esc(displayDeviceType(x))+'</b><span class="sub">'+esc((x.type_source==='manual'?'Set manually · ':x.type_source==='inferred'?'Likely type · ':'')+(x.manufacturer||'Manufacturer unknown'))+'</span>';
  let match=[x.name,x.hostname,ip4,show6?ip6:'',x.mac,displayDeviceType(x),x.manufacturer,x.device_group].join(' ').toLowerCase().includes(q);
  const activityMatch=(filter==='all'||(filter==='online'?x.online:!x.online));
  const baseMatch=(available||showMissing)&&match&&(kind==='all'||displayDeviceType(x)===kind)&&activityMatch;
  const status=deviceStatusCategory(x);
  if(baseMatch){counts.all++;counts[status]++}
  if(x.pinned&&match&&(kind==='all'||displayDeviceType(x)===kind))counts.pinned++;
  row.hidden=deviceStatusView==='pinned'?!x.pinned||!match||(kind!=='all'&&displayDeviceType(x)!==kind):!baseMatch||(deviceStatusView!=='all'&&status!==deviceStatusView);
  if(!row.hidden)visible++;$('device-rows').append(row);
 }
 $('devices').querySelectorAll('[data-device-status]').forEach(button=>{const current=button.dataset.deviceStatus;button.setAttribute('aria-pressed',String(current===deviceStatusView));button.querySelector('[data-status-count]').textContent=counts[current].toLocaleString()});
 $('device-result-count').textContent=visible+' shown · '+lastState.devices.length+' recorded';
 const empty=$('device-empty');empty.hidden=visible!==0;empty.textContent=visible?'':counts.all===0?'No devices match the search and activity filters.':`No ${deviceStatusView==='all'?'devices':deviceStatusView+' devices'} match these filters. Try another search or filter.`;
}
function renderEvents(){
 if(!lastState)return;
 const q=$('event-search').value.toLowerCase(),kind=$('event-kind').value;
 let events=[...lastState.alerts.map(x=>({kind:'IDS · '+(x.action||'alert'),detail:x.signature,at:x.at,ids:true})),...lastState.events];
 events=events.filter(x=>(kind==='all'||(kind==='ids'?x.ids:!x.ids))&&((x.kind+' '+x.detail).toLowerCase().includes(q))).sort((a,b)=>String(b.at).localeCompare(String(a.at)));
 replaceSecurityRows($('event-list'),events.map(x=>'<div class="event" data-event-key="'+esc([x.at,x.kind,x.detail].join('|'))+'"><span class="event-mark '+(x.ids?'warning':'')+'">'+(x.ids?'!':'•')+'</span><div><b>'+esc(x.kind)+'</b><p>'+esc(x.detail)+'</p></div><time>'+esc(x.at?new Date(x.at).toLocaleString():'Time unknown')+'</time></div>').join('')||'<div class="empty">No matching events in the current event window.</div>');
}
const mbps=n=>(n*8/1e6).toFixed(2)+' Mbps';
function oldDrawLine(id,points,keys,labels,percent=false){let el=$(id);if(!el)return;if(points.length<2){el.innerHTML='<div class="empty">Waiting for two measurements…</div>';return}let w=800,h=220,p=25,max=percent?100:Math.max(1,...points.flatMap(x=>keys.map(k=>x[k]||0)))*1.15;let lines=keys.map((key,i)=>{let xy=points.map((v,j)=>[(p+j*(w-2*p)/(points.length-1)),h-p-(v[key]||0)/max*(h-2*p)]);let d=xy.map((v,j)=>(j?'L':'M')+v.join(',')).join(' ');return '<path d="'+d+' L'+(w-p)+','+(h-p)+' L'+p+','+(h-p)+' Z" fill="'+(i?'#a58bfa':'#52dfc8')+'" opacity=".06"/><path d="'+d+'" fill="none" stroke="'+(i?'#a58bfa':'#52dfc8')+'" stroke-width="2.5" vector-effect="non-scaling-stroke"/>'}).join('');el.innerHTML='<div class="chart-scale">'+(percent?'100%':mbps(max))+'</div><svg viewBox="0 0 800 220" preserveAspectRatio="none" role="img" aria-label="'+esc(labels)+'">'+[0,1,2,3].map(i=>'<line x1="25" x2="775" y1="'+(25+i*170/3)+'" y2="'+(25+i*170/3)+'" stroke="#ffffff" opacity=".06"/>').join('')+lines+'</svg><div class="chart-times"><span>'+new Date(points[0].at).toLocaleTimeString()+'</span><span>'+new Date(points.at(-1).at).toLocaleTimeString()+'</span></div>'}
function setGauge(id,value,note){const el=$(id);if(!el)return;el.style.setProperty('--value',value==null?0:Math.max(0,Math.min(100,value)));el.querySelector('strong').textContent=value==null?'—':Math.round(value)+'%';el.classList.toggle('high',value>=85);$(id+'-note').textContent=note}
function ranked(items,totalField,labelField){let max=Math.max(1,...items.map(x=>x[totalField]||0));return items.map((x,i)=>'<div class="rank-item"><span class="rank-index">'+String(i+1).padStart(2,'0')+'</span><div><div class="rank-label"><span>'+esc(x[labelField])+'</span><b>'+fmt(x[totalField])+'</b></div><div class="track"><i style="width:'+Math.max(1,(x[totalField]||0)/max*100)+'%"></i></div></div></div>').join('')||'<div class="empty">No traffic recorded yet.</div>'}
function workspaceUpdate(d,previous){for(const x of d.devices){let points=deviceHistory.get(x.mac)||[];points.push({down:x.rx_bps||0,up:x.tx_bps||0,at:d.generated_at});deviceHistory.set(x.mac,points.slice(-60))}lastGood=Date.now();$('connection-state').textContent='● Connected';$('connection-state').classList.remove('disconnected');let sec=(Date.parse(d.generated_at)-Date.parse(previous?.generated_at))/1000,now=d.interfaces?.enp4s0,old=previous?.interfaces?.enp4s0;let down=null,up=null;if(sec>0&&now&&old&&now.tx_bytes>=old.tx_bytes&&now.rx_bytes>=old.rx_bytes){down=(now.tx_bytes-old.tx_bytes)/sec;up=(now.rx_bytes-old.rx_bytes)/sec}let mem=d.health?.memory||{},memory=mem.MemTotal?100*(1-mem.MemAvailable/mem.MemTotal):null,disk=d.health?.disk_total?100*d.health.disk_used/d.health.disk_total:null;let cpu=null,a=d.health?.cpu_ticks,b=previous?.health?.cpu_ticks;if(a&&b&&a.total>b.total)cpu=100*(1-(a.idle-b.idle)/(a.total-b.total));if(!fastReady&&!chartPaused&&down!==null)livePoints.push({down,up,cpu,at:d.generated_at});livePoints=livePoints.slice(-150);
 if(fastReady){down=lastFast&&previous?down:null;cpu=null;}
 if(!fastReady){
 $('overview-down').textContent=down===null?'Sampling…':mbps(down);$('overview-up').textContent=up===null?'Sampling…':mbps(up);drawLine('overview-chart',livePoints,['down','up'],'Download and upload speed');drawLine('traffic-chart',livePoints,['down','up'],'Download and upload speed');drawLine('cpu-chart',livePoints.filter(x=>x.cpu!==null),['cpu'],'CPU utilization',true);
 setGauge('overview-cpu',cpu,'Across '+(d.health?.cpu_count||'all')+' logical CPUs');setGauge('system-cpu',cpu,'Load average '+Number(d.health?.load?.[0]||0).toFixed(2));setGauge('overview-mem',memory,fmt(mem.MemTotal-mem.MemAvailable)+' used');setGauge('system-memory',memory,fmt(mem.MemAvailable)+' available');setGauge('system-disk',disk,fmt(d.health?.disk_total-d.health?.disk_used)+' available');setGauge('overview-disk',disk,fmt(d.health?.disk_total-d.health?.disk_used)+' available');
 }
  $('hero-mode').textContent=d.policy.mode==='allowlist'?'MAC allowlist':'Observe mode';let todayUtc=d.generated_at.slice(0,10),deviceNames=new Map(d.devices.map(x=>[x.mac,x.name||x.hostname||x.mac]));let todayRank=d.daily.filter(x=>x.day===todayUtc).map(x=>({name:deviceNames.get(x.mac)||x.mac,total:x.rx+x.tx})).sort((a,b)=>b.total-a.total).slice(0,5);$('overview-top').innerHTML='<p class="muted usage-scope">Today in UTC · download + upload · protected-port traffic</p>'+ranked(todayRank,'total','name');$('overview-services').innerHTML=Object.entries(d.services||{}).map(([name,active])=>'<div class="service-row"><span>'+esc(name)+'</span><b class="'+(active?'down':'bad')+'">'+(active?'● Running':'● Inactive')+'</b></div>').join('');
 let speed=Number(d.health?.links?.enp4s0?.speed_mbps)||0;$('link-utilization').innerHTML=[['Download',down],['Upload',up]].map(([label,value])=>{let pct=speed&&value!==null?value*8/1e6/speed*100:null;return '<div class="util-row"><div><b>'+label+'</b><span>'+(pct===null?'Unavailable':pct.toFixed(1)+'% of '+speed+' Mbps')+'</span></div><div class="track"><i style="width:'+(pct===null?0:Math.min(100,pct))+'%"></i></div></div>'}).join('');
 $('bridge-map').innerHTML=['enp3s0','enp4s0'].map((n,i)=>{let l=d.health?.links?.[n]||{};return '<div class="port-card">'+icon('devices')+'<small>'+(i?'PROTECTED NETWORK':'UPSTREAM NETWORK')+'</small><h3>'+n+'</h3><b class="'+(l.carrier?'down':'bad')+'">'+(l.carrier?esc(l.speed_mbps)+' Mbps':'Link down')+'</b><p>Bridge member · br0</p></div>'}).join('<div class="bridge-connector">↔<small>br0</small></div>');
 let leaders=d.devices.map(x=>({name:x.name||x.hostname||x.mac,total:(x.rx_bps||0)+(x.tx_bps||0)})).sort((a,b)=>b.total-a.total).slice(0,10);$('bandwidth-leaders').innerHTML=ranked(leaders,'total','name').replace(/(<\/b>)/g,'/s$1');
 $('top-devices').innerHTML='<h3>TOP DEVICES · LAST 30 DAYS</h3>'+ranked(d.top,'total','name');let today=d.generated_at.slice(0,10),names=new Map(d.devices.map(x=>[x.mac,x.name||x.hostname||x.mac]));$('today-devices').innerHTML=ranked(d.daily.filter(x=>x.day===today).map(x=>({name:names.get(x.mac)||x.mac,total:x.rx+x.tx})).sort((a,b)=>b.total-a.total).slice(0,15),'total','name');let months=new Map();(d.monthly||[]).forEach(x=>months.set(x.month,(months.get(x.month)||0)+x.rx+x.tx));$('monthly-totals').innerHTML='<h3>MONTHLY OBSERVED USAGE</h3>'+ranked([...months].sort((a,b)=>b[0].localeCompare(a[0])).map(([name,total])=>({name,total})),'total','name');
 $('daily-chart').innerHTML=dailyUsageChart(d.daily||[]);
 $('domain-count').textContent=d.domains.length+' blocked domains';$('ids-service').textContent=d.services?.['firewallcentral-ids']?'● Active':'Check service';$('approved-list').innerHTML=(d.policy.approved||[]).map(mac=>'<span class="tag approved">'+esc(mac)+'</span>').join('')||'<span class="muted">No approved devices.</span>';filterDevices();renderEvents();document.querySelectorAll('[data-device]').forEach(b=>b.onclick=()=>{location.hash='devices/'+b.dataset.device});
}
function dailyUsageChart(rows){
 const days=new Map();
 for(const x of rows){
  const down=Number(x.rx),up=Number(x.tx);
  if(!/^\d{4}-\d{2}-\d{2}$/.test(x.day)||!Number.isFinite(down)||!Number.isFinite(up)||down<0||up<0)continue;
  const current=days.get(x.day)||{down:0,up:0};
  current.down+=down;current.up+=up;days.set(x.day,current);
 }
 const entries=[...days].filter(([,v])=>v.down+v.up>0).sort((a,b)=>a[0].localeCompare(b[0]));
 if(!entries.length)return '<div class="empty">No recorded traffic in the last 30 days. Check that device capture is running and producing daily records.</div>';
 const total=entries.reduce((sum,[,v])=>sum+v.down+v.up,0);
 const peak=Math.max(...entries.map(([,v])=>v.down+v.up));
 const width=Math.max(900,entries.length*112,typeof document==='undefined'?0:(document.getElementById('daily-chart')?.clientWidth||0)),left=66,right=width-25,step=(right-left)/entries.length,barWidth=Math.min(72,step*.58),base=236,plotHeight=178;
 const grid=[0,.5,1].map(part=>{const y=base-part*plotHeight;return '<line class="daily-grid" x1="'+left+'" x2="'+right+'" y1="'+y+'" y2="'+y+'"/><text class="daily-axis" x="3" y="'+(y+4)+'">'+(part?fmt(peak*part):'0 B')+'</text>'}).join('');
 const bars=entries.map(([day,v],index)=>{
  const bytes=v.down+v.up,height=Math.max(5,Math.round(bytes/peak*plotHeight));
  const upHeight=Math.round(height*v.up/bytes),downHeight=height-upHeight;
  const x=left+index*step+(step-barWidth)/2;
  const segments=(upHeight?'<rect class="daily-up" x="'+x+'" y="'+(base-upHeight)+'" width="'+barWidth+'" height="'+upHeight+'" rx="2"/>':'')+
    (downHeight?'<rect class="daily-down" x="'+x+'" y="'+(base-height)+'" width="'+barWidth+'" height="'+downHeight+'" rx="3"/>':'');
  return '<g tabindex="0" aria-label="'+esc(day+'; total '+fmt(bytes)+'; download '+fmt(v.down)+'; upload '+fmt(v.up))+'"><title>'+esc(day+' · Download '+fmt(v.down)+' · Upload '+fmt(v.up))+'</title>'+segments+
    '<text class="daily-value" x="'+(x+barWidth/2)+'" y="'+Math.max(20,base-height-9)+'" text-anchor="middle">'+fmt(bytes)+'</text>'+
    '<text class="daily-date" x="'+(x+barWidth/2)+'" y="258" text-anchor="middle">'+esc(day.slice(5))+'</text></g>';
 }).join('');
 return '<div class="daily-chart-summary"><strong>'+fmt(total)+'</strong><span>Observed across '+entries.length+' recorded UTC day'+(entries.length===1?'':'s')+' · Includes local network traffic</span></div>'+
  '<div class="daily-chart-legend"><span><i class="daily-legend-down"></i>Download</span><span><i class="daily-legend-up"></i>Upload</span><span>Hover or focus a bar for the exact split</span></div>'+
  '<svg class="daily-chart-svg" role="img" aria-label="Observed daily download and upload totals" viewBox="0 0 '+width+' 280" preserveAspectRatio="xMidYMid meet" style="min-width:'+width+'px"><title>Daily Traffic In The Last 30 UTC Days</title>'+grid+bars+'</svg>';
}
function finishSplash(){const s=$('splash');if(s){s.classList.add('done');setTimeout(()=>s.remove(),450)}}
setupWorkspace();
refresh();
setInterval(()=>{if(!document.hidden)refresh();},2000);
setInterval(()=>{if(!document.hidden&&screen==='security'){refreshIds();refreshInsights()}},10000);
setInterval(()=>{if(!document.hidden&&screen==='logs')refreshLogs();},30000);
setInterval(()=>{if(lastGood&&Date.now()-lastGood>7000){$('connection-state').textContent='● Data stale';$('connection-state').classList.add('disconnected')}},3000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh()});

// The fast feed contains only interface and resource counters. Full inventory is refreshed separately.
let fastBusy=false,lastFast=null,fastReady=false,lastFull=0;
function readFast(d){
 let p=lastFast;lastFast=d;fastReady=true;
 if(!p||!d.interfaces?.enp4s0||!p.interfaces?.enp4s0)return;
 const delta=d.at-p.at;
 if(delta<=0||delta>4)return;
 let now=d.interfaces.enp4s0,old=p.interfaces.enp4s0;
 if(now.rx_bytes<old.rx_bytes||now.tx_bytes<old.tx_bytes)return;
 let down=(now.tx_bytes-old.tx_bytes)/delta,up=(now.rx_bytes-old.rx_bytes)/delta;
 let cpu=null;if(d.cpu&&p.cpu&&d.cpu.total>p.cpu.total)cpu=Math.max(0,Math.min(100,100*(1-(d.cpu.idle-p.cpu.idle)/(d.cpu.total-p.cpu.total))));
 if(!chartPaused)livePoints.push({down,up,cpu,at:new Date(d.at*1000).toISOString()});
 livePoints=livePoints.slice(-150);
 const mem=d.memory||{},memory=mem.MemTotal?100*(1-mem.MemAvailable/mem.MemTotal):null;
 const disk=d.disk?.total?100*d.disk.used/d.disk.total:null;
 $('overview-down').textContent=mbps(down);$('overview-up').textContent=mbps(up);
 $('rate-in').textContent=mbps(up);$('rate-out').textContent=mbps(down);
 setGauge('overview-cpu',cpu,'Live CPU');setGauge('system-cpu',cpu,'Live CPU');
 setGauge('overview-mem',memory,fmt(mem.MemTotal-mem.MemAvailable)+' used');
 setGauge('system-memory',memory,fmt(mem.MemAvailable)+' available');
 setGauge('system-disk',disk,fmt(d.disk?.total-d.disk?.used)+' available');setGauge('overview-disk',disk,fmt(d.disk?.total-d.disk?.used)+' available');
 $('health-memory').textContent=memory===null?'—':Math.round(memory)+'%';
 $('health-disk').textContent=disk===null?'—':Math.round(disk)+'%';
  if(d.cpu_mhz) $('cpu-clock').textContent=(d.cpu_mhz/1000).toFixed(2)+' GHz';
  if(mem.MemTotal) $('memory-capacity').textContent=fmt(mem.MemTotal);
  if(d.disk?.total){$('disk-capacity').textContent=fmt(d.disk.total);$('disk-available').textContent=fmt(Math.max(0,d.disk.total-d.disk.used))}
 if(!chartPaused){
  if(screen==='overview')drawLine('overview-chart',livePoints,['down','up'],'Live download and upload');
  if(screen==='traffic')drawLine('traffic-chart',livePoints,['down','up'],'Live download and upload');
  if(screen==='health')drawLine('cpu-chart',livePoints.filter(x=>x.cpu!==null),['cpu'],'Live CPU utilization',true);
  if(screen==='analytics')drawLine('analytics-live',livePoints,['down','up'],'Live bandwidth');
 }
 let speed=Number(lastState?.health?.links?.enp4s0?.speed_mbps)||0;
 $('link-utilization').innerHTML=[['Download',down],['Upload',up]].map(([name,value])=>{let pct=speed?value*8/1e6/speed*100:null;return '<div class="util-row"><div><b>'+name+'</b><span>'+(pct===null?'Link speed unavailable':pct.toFixed(1)+'% of '+speed+' Mbps')+'</span></div><div class="track"><i style="width:'+Math.min(100,pct||0)+'%"></i></div></div>'}).join('');
 $('fast-status').textContent='700 ms sampling · '+new Date(d.at*1000).toLocaleTimeString();
}
async function fastPoll(){
 if(document.hidden||fastBusy)return;fastBusy=true;
 try{let r=await fetch('/api/live',{cache:'no-store',signal:AbortSignal.timeout(1600)});if(r.status===401){location.replace('/login');return}if(r.ok)readFast(await r.json())}catch(e){if(lastFast&&Date.now()-lastFast.at*1000>3000)$('fast-status').textContent='Live samples delayed'}finally{fastBusy=false}
}
function drawLine(id,points,keys,labels,percent=false){
 const el=$(id);if(!el)return;
 if(points.length<2){el.innerHTML='<div class="empty">Collecting live samples…</div>';return}
 const w=900,h=245,p=26,max=percent?100:Math.max(1,...points.flatMap(x=>keys.map(k=>x[k]||0)))*1.12;
 const gradients=['mintLine','purpleLine'];
 let lines=keys.map((key,i)=>{
  let xy=points.map((v,j)=>[p+j*(w-2*p)/(points.length-1),h-p-(v[key]||0)/max*(h-2*p)]);
  let line=xy.map((a,j)=>(j?'L':'M')+a[0].toFixed(1)+','+a[1].toFixed(1)).join(' '),last=xy.at(-1);
  return '<path d="'+line+' L'+(w-p)+','+(h-p)+' L'+p+','+(h-p)+' Z" fill="url(#'+gradients[i]+')"/><path class="chart-stroke" d="'+line+'" fill="none" stroke="'+(i?'#a58bfa':'var(--accent)')+'" stroke-width="2.7" vector-effect="non-scaling-stroke"/><circle cx="'+last[0].toFixed(1)+'" cy="'+last[1].toFixed(1)+'" r="4.3" fill="'+(i?'#ad98f6':'var(--accent)')+'"/>'
 }).join('');
 el.innerHTML='<div class="chart-scale">'+(percent?'100%':mbps(max))+'</div><svg viewBox="0 0 900 245" preserveAspectRatio="none" role="img" aria-label="'+esc(labels)+'"><defs><linearGradient id="mintLine" x1="0" y1="0" x2="0" y2="1"><stop stop-color="var(--accent)" stop-opacity=".30"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient><linearGradient id="purpleLine" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#a58bfa" stop-opacity=".15"/><stop offset="1" stop-color="#a58bfa" stop-opacity="0"/></linearGradient></defs>'+[0,1,2,3,4].map(i=>'<line x1="26" x2="874" y1="'+(26+i*193/4)+'" y2="'+(26+i*193/4)+'" stroke="#c5dfd3" opacity=".085" stroke-dasharray="4 7"/>').join('')+lines+'</svg><div class="chart-times"><span>'+new Date(points[0].at).toLocaleTimeString()+'</span><span>'+new Date(points.at(-1).at).toLocaleTimeString()+'</span></div>';
}
// Page transition and palette are local browser preferences, never firewall policy.
const themes=['mint','cobalt','violet','amber','coral'];
function setTheme(value){const theme=themes.includes(value)?value:'mint';document.documentElement.dataset.theme=theme;localStorage.setItem('fc-palette',theme);$('palette-select').value=theme}
$('palette-select').onchange=()=>setTheme($('palette-select').value);
setTheme(localStorage.getItem('fc-palette'));
// Appearance is a browser preference; it does not change firewall policy.
function setColorMode(value){
 const mode=value==='light'?'light':'dark';
 document.documentElement.dataset.mode=mode;
 const button=$('appearance-toggle');
 button.textContent=mode==='light'?'☾ Dark':'☀ Light';
 button.setAttribute('aria-label',mode==='light'?'Switch to dark mode':'Switch to light mode');
 button.setAttribute('aria-pressed',String(mode==='light'));
 button.title=mode==='light'?'Switch to dark mode':'Switch to light mode';
 try{localStorage.setItem('aegira-color-mode',mode)}catch(e){}
}
let initialColorMode='dark';
try{initialColorMode=localStorage.getItem('aegira-color-mode')||'dark'}catch(e){}
setColorMode(initialColorMode);
$('appearance-toggle').onclick=()=>setColorMode(document.documentElement.dataset.mode==='light'?'dark':'light');
$('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.replace('/login')};
fastPoll();setInterval(fastPoll,700);

// Browser-supported desktop installation. The menu instructions remain available otherwise.
let desktopInstallPrompt=null;
window.addEventListener('beforeinstallprompt',event=>{event.preventDefault();desktopInstallPrompt=event;const button=$('desktop-install');if(button)button.hidden=false});
$('desktop-install').onclick=async()=>{if(!desktopInstallPrompt)return;const prompt=desktopInstallPrompt;desktopInstallPrompt=null;$('desktop-install').hidden=true;await prompt.prompt();await prompt.userChoice};
window.addEventListener('appinstalled',()=>{$('desktop-install').hidden=true;desktopInstallPrompt=null});
