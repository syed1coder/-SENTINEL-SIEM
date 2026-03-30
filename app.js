/* ===================================================
   SENTINEL SIEM — Full Application Logic
   =================================================== */

'use strict';

// ============================================================
// DATA GENERATORS
// ============================================================
const IPs = ['192.168.1.','10.0.0.','172.16.0.','203.0.113.','198.51.100.'];
const publicIPs = ['45.33.32.156','198.51.100.23','185.220.101.34','91.108.4.38','104.244.42.1','202.87.211.5','37.120.131.210','5.188.86.172','1.179.130.2'];
const countries = [
  {name:'Russia', flag:'🇷🇺', lat:55, lon:37}, {name:'China', flag:'🇨🇳', lat:39, lon:116},
  {name:'North Korea', flag:'🇰🇵', lat:39, lon:125}, {name:'Iran', flag:'🇮🇷', lat:35, lon:51},
  {name:'Brazil', flag:'🇧🇷', lat:-15, lon:-47}, {name:'Ukraine', flag:'🇺🇦', lat:50, lon:30},
  {name:'Romania', flag:'🇷🇴', lat:44, lon:26}, {name:'Netherlands', flag:'🇳🇱', lat:52, lon:4}
];
const eventTypes = ['failed_login','port_scan','sql_injection','xss_attempt','brute_force','dns_query','file_access','privilege_escalation','lateral_movement','data_exfil','malware_detected','ransomware_activity'];
const sources = ['firewall','ids','auth','endpoint','webserver','dns'];
const sourceNames = {firewall:'Palo Alto FW-01',ids:'Snort IDS-Primary',auth:'LDAP Auth Server',endpoint:'CrowdStrike EDR',webserver:'Apache WebSrv-01',dns:'Bind DNS Server'};
const severities = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
const severityWeights = [0.05,0.15,0.3,0.3,0.2];
const messages = {
  failed_login: ['Authentication failure for user admin from', 'Invalid credentials from', 'Failed SSH login attempt from'],
  port_scan:    ['Port sweep detected from','Nmap scan signature from','TCP SYN scan from'],
  sql_injection:['SQL injection attempt on /api/users from','SQLi payload detected from','Blind SQL injection from'],
  xss_attempt:  ['Cross-site scripting attempt from','XSS payload in request from','Reflected XSS detected from'],
  brute_force:  ['Brute force attack detected from','Dictionary attack on SSH from','Multiple failed logins from'],
  dns_query:    ['Suspicious DNS query for','DNS tunneling pattern from','High-frequency DNS requests from'],
  file_access:  ['Unauthorized file access attempt','Sensitive file read by user','Critical file modified from'],
  privilege_escalation:['Privilege escalation attempt by','Sudo abuse detected from','SUID binary exploited from'],
  lateral_movement:['Lateral movement detected from','Pass-the-hash attack from','SMB scan from'],
  data_exfil:   ['Large data transfer detected from','Exfiltration to external IP','Unusual outbound traffic from'],
  malware_detected:['Malware signature detected on','Trojan activity from host','Rootkit indicators on'],
  ransomware_activity:['Ransomware encryption activity on','Mass file rename detected on','Shadow copy deletion from']
};

function randInt(a,b) { return Math.floor(Math.random()*(b-a+1))+a; }
function randEl(arr) { return arr[randInt(0,arr.length-1)]; }
function weightedSev() {
  const r = Math.random(); let s=0;
  for(let i=0;i<severityWeights.length;i++) { s+=severityWeights[i]; if(r<s) return severities[i]; }
  return 'INFO';
}
function randIP(pub=false) {
  if(pub) return randEl(publicIPs);
  return randEl(IPs)+randInt(1,254);
}
function formatTime(d) {
  return d.toISOString().replace('T',' ').substr(0,19);
}
function generateLog(i) {
  const sev = weightedSev();
  const src = randEl(sources);
  const evType = randEl(eventTypes);
  const msgs = messages[evType] || ['Security event from'];
  const srcIP = randIP();
  const dstIP = Math.random()>0.5 ? randIP(true) : randIP();
  const d = new Date(Date.now() - randInt(0, 86400000));
  return {
    id: 'EVT-'+String(i+1).padStart(6,'0'),
    timestamp: formatTime(d),
    severity: sev,
    source: src,
    sourceName: sourceNames[src],
    srcIP, dstIP,
    eventType: evType,
    message: randEl(msgs)+' '+(evType==='dns_query'?'malware-c2.evil.xyz':dstIP),
    action: sev==='CRITICAL'||sev==='HIGH' ? 'BLOCKED' : 'LOGGED',
    _ts: d.getTime()
  };
}

const allLogs = Array.from({length:500}, (_,i) => generateLog(i))
  .sort((a,b) => b._ts - a._ts);

// ============================================================
// APP STATE
// ============================================================
const state = {
  currentView: 'dashboard',
  logPage: 1,
  logsPerPage: 25,
  filteredLogs: [...allLogs],
  logSort: {col:'timestamp', dir:'desc'},
  alerts: [],
  rules: [],
  iocs: [],
  sources: [],
  realtime: true,
  charts: {},
};

// ============================================================
// CLOCK & EPS
// ============================================================
function updateClock() {
  const now = new Date();
  document.getElementById('clock').textContent =
    now.toUTCString().replace('GMT','UTC');
}
setInterval(updateClock, 1000);
updateClock();

let eps = 4832;
setInterval(() => {
  eps += randInt(-200,200);
  eps = Math.max(1000,Math.min(9999,eps));
  document.getElementById('eps-counter').textContent = eps.toLocaleString();
}, 2000);

// ============================================================
// NAVIGATION
// ============================================================
document.querySelectorAll('.nav-item').forEach(el => {
  el.addEventListener('click', e => {
    e.preventDefault();
    const view = el.dataset.view;
    switchView(view);
    document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
    el.classList.add('active');
  });
});

function switchView(view) {
  state.currentView = view;
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const el = document.getElementById('view-'+view);
  if(el) { el.classList.add('active'); }
  const titles = {
    dashboard:'SECURITY OPERATIONS CENTER',
    logs:'LOG AGGREGATION ENGINE',
    alerts:'ALERTS & INCIDENTS',
    threats:'THREAT MONITORING',
    rules:'DETECTION RULE ENGINE',
    correlation:'EVENT CORRELATION',
    reports:'SECURITY REPORTS',
    sources:'DATA SOURCES',
    settings:'SYSTEM SETTINGS'
  };
  document.getElementById('view-title').textContent = titles[view]||view.toUpperCase();
  // Lazy init
  if(view==='logs' && !state.logsInit) { initLogs(); state.logsInit=true; }
  if(view==='alerts' && !state.alertsInit) { initAlerts(); state.alertsInit=true; }
  if(view==='threats' && !state.threatsInit) { initThreats(); state.threatsInit=true; }
  if(view==='rules' && !state.rulesInit) { initRules(); state.rulesInit=true; }
  if(view==='correlation' && !state.corrInit) { initCorrelation(); state.corrInit=true; }
  if(view==='sources' && !state.sourcesInit) { initSources(); state.sourcesInit=true; }
}

// ============================================================
// DASHBOARD INIT
// ============================================================
function initDashboard() {
  initCharts();
  initLiveFeed();
  initGeoMap();
  initTopSources();
}

// CHARTS
function initCharts() {
  Chart.defaults.color = '#3d6080';
  Chart.defaults.borderColor = '#0e2236';

  // Events 24h
  const labels = Array.from({length:24},(_,i)=>{
    const h=new Date(Date.now()-((23-i)*3600000));
    return h.getHours()+':00';
  });
  const evData = Array.from({length:24},()=>randInt(5000,25000));
  state.charts.events24h = new Chart(document.getElementById('events24h'), {
    type:'line',
    data:{
      labels,
      datasets:[
        {label:'Total Events',data:evData,borderColor:'#00d4ff',backgroundColor:'rgba(0,212,255,0.05)',tension:0.4,pointRadius:2,borderWidth:1.5},
        {label:'Threats',data:evData.map(v=>Math.floor(v*0.03)),borderColor:'#ff2244',backgroundColor:'rgba(255,34,68,0.05)',tension:0.4,pointRadius:2,borderWidth:1.5}
      ]
    },
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{labels:{font:{family:'Share Tech Mono',size:9},boxWidth:10}}},scales:{x:{ticks:{font:{family:'Share Tech Mono',size:8}}},y:{ticks:{font:{family:'Share Tech Mono',size:8}}}}}
  });

  // Severity donut
  state.charts.severity = new Chart(document.getElementById('severityDist'), {
    type:'doughnut',
    data:{
      labels:['CRITICAL','HIGH','MEDIUM','LOW','INFO'],
      datasets:[{data:[250,1100,3200,4800,6500],backgroundColor:['rgba(255,34,68,0.8)','rgba(255,136,0,0.8)','rgba(255,170,0,0.8)','rgba(0,170,255,0.7)','rgba(61,96,128,0.6)'],borderWidth:0}]
    },
    options:{responsive:true,maintainAspectRatio:false,cutout:'65%',plugins:{legend:{labels:{font:{family:'Share Tech Mono',size:8},boxWidth:8}}}}
  });

  // Attack types
  const attackData = {labels:['Brute Force','SQL Inj.','Port Scan','XSS','Malware','Data Exfil','Ransomware'],data:[847,612,543,421,398,234,87]};
  state.charts.attacks = new Chart(document.getElementById('attackTypes'), {
    type:'bar',
    data:{labels:attackData.labels,datasets:[{data:attackData.data,backgroundColor:'rgba(0,212,255,0.2)',borderColor:'rgba(0,212,255,0.6)',borderWidth:1}]},
    options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{font:{family:'Share Tech Mono',size:8}}},y:{ticks:{font:{family:'Share Tech Mono',size:8}}}}}
  });

  // Chart type toggle
  document.querySelectorAll('[data-chart]').forEach(btn => {
    btn.addEventListener('click', () => {
      const chartId = btn.dataset.chart;
      const type = btn.dataset.type;
      document.querySelectorAll(`[data-chart="${chartId}"]`).forEach(b=>b.classList.remove('active'));
      btn.classList.add('active');
      const c = state.charts[chartId];
      c.config.type = type;
      c.update();
    });
  });

  // Live update charts
  setInterval(()=>{
    if(state.currentView!=='dashboard') return;
    const c = state.charts.events24h;
    c.data.datasets[0].data.shift(); c.data.datasets[0].data.push(randInt(5000,25000));
    c.data.datasets[1].data.shift(); c.data.datasets[1].data.push(randInt(100,800));
    c.update('none');
  }, 3000);
}

// LIVE FEED
const feedEl = document.getElementById('live-feed');
function addFeedItem(log) {
  const div = document.createElement('div');
  div.className = 'feed-item';
  div.innerHTML = `
    <span class="feed-time">${log.timestamp.substr(11,8)}</span>
    <span class="feed-sev sev-${log.severity}">${log.severity}</span>
    <span class="feed-msg">${log.message}</span>`;
  feedEl.insertBefore(div, feedEl.firstChild);
  if(feedEl.children.length > 50) feedEl.removeChild(feedEl.lastChild);
}
function initLiveFeed() {
  allLogs.slice(0,15).forEach(l => addFeedItem(l));
  setInterval(()=>{
    if(!state.realtime) return;
    const log = generateLog(Math.random()*9999);
    addFeedItem(log);
    // update kpi
    const kv = document.getElementById('kpi-events');
    const n = parseInt(kv.textContent.replace(/[^0-9]/g,''))+randInt(1,20);
    kv.textContent = n>999999? (n/1000).toFixed(0)+'K': n.toLocaleString();
  }, 1500);
}

document.getElementById('toggle-realtime').addEventListener('click', () => {
  state.realtime = !state.realtime;
  const dot = document.getElementById('realtime-dot');
  dot.style.background = state.realtime ? 'var(--success)' : 'var(--text-dim)';
  dot.style.boxShadow = state.realtime ? '0 0 6px var(--success)' : 'none';
  dot.style.animationName = state.realtime ? 'pulse' : 'none';
});

// GEO MAP
function initGeoMap() {
  const canvas = document.getElementById('worldMap');
  const ctx = canvas.getContext('2d');
  // Draw simple world outline
  ctx.fillStyle = '#080f1a';
  ctx.fillRect(0,0,460,260);
  // Grid lines
  ctx.strokeStyle = '#0e2236';
  ctx.lineWidth = 0.5;
  for(let x=0;x<460;x+=46) { ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,260); ctx.stroke(); }
  for(let y=0;y<260;y+=26) { ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(460,y); ctx.stroke(); }

  // Simple continent blobs
  ctx.fillStyle = '#0b1622';
  // North America
  roundedRect(ctx, 30, 40, 100, 110, 8);
  // South America
  roundedRect(ctx, 75, 160, 55, 75, 8);
  // Europe
  roundedRect(ctx, 180, 30, 50, 60, 6);
  // Africa
  roundedRect(ctx, 185, 100, 55, 90, 8);
  // Asia
  roundedRect(ctx, 240, 25, 140, 120, 8);
  // Australia
  roundedRect(ctx, 340, 165, 60, 45, 6);
  ctx.fill();

  // threat origins
  const geoHits = document.getElementById('geo-hits');
  const geoTable = document.getElementById('geo-table');
  const geoData = countries.map(c=>({...c, count:randInt(10,500)})).sort((a,b)=>b.count-a.count);

  // render table
  const maxC = geoData[0].count;
  geoTable.innerHTML = geoData.slice(0,5).map(c=>`
    <div class="geo-row">
      <span class="geo-country">${c.flag} ${c.name}</span>
      <div class="geo-bar"><div class="geo-bar-fill" style="width:${(c.count/maxC*100).toFixed(0)}%"></div></div>
      <span class="geo-count">${c.count}</span>
    </div>`).join('');

  // render dots
  function latLonToXY(lat, lon) {
    const x = (lon+180)/360*460;
    const y = (90-lat)/180*260;
    return {x,y};
  }
  function flashHit(x,y) {
    const d = document.createElement('div');
    d.className='geo-hit';
    d.style.left=x+'px'; d.style.top=y+'px';
    geoHits.appendChild(d);
    setTimeout(()=>d.remove(),1600);
  }
  geoData.forEach(c => {
    const {x,y} = latLonToXY(c.lat, c.lon);
    flashHit(x,y);
  });
  setInterval(()=>{
    const c = randEl(countries);
    const {x,y} = latLonToXY(c.lat+randInt(-5,5), c.lon+randInt(-5,5));
    flashHit(x,y);
  }, 800);
}

function roundedRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x+r,y);
  ctx.lineTo(x+w-r,y); ctx.arcTo(x+w,y,x+w,y+r,r);
  ctx.lineTo(x+w,y+h-r); ctx.arcTo(x+w,y+h,x+w-r,y+h,r);
  ctx.lineTo(x+r,y+h); ctx.arcTo(x,y+h,x,y+h-r,r);
  ctx.lineTo(x,y+r); ctx.arcTo(x,y,x+r,y,r);
  ctx.closePath();
}

// TOP SOURCES
function initTopSources() {
  const sourceStats = sources.map(s=>({name:sourceNames[s],count:randInt(500,5000)}))
    .sort((a,b)=>b.count-a.count);
  const max = sourceStats[0].count;
  const el = document.getElementById('top-sources');
  el.innerHTML = sourceStats.map((s,i)=>`
    <div class="source-row">
      <span class="source-rank">${i+1}</span>
      <span class="source-name">${s.name}</span>
      <div class="source-bar-wrap"><div class="source-bar-fill" style="width:${(s.count/max*100).toFixed(0)}%"></div></div>
      <span class="source-count">${s.count.toLocaleString()}</span>
    </div>`).join('');
}

// ============================================================
// LOGS VIEW
// ============================================================
function initLogs() {
  state.filteredLogs = [...allLogs];
  renderLogs();
  updateSeverityPills();

  document.getElementById('log-search-btn').addEventListener('click', filterLogs);
  document.getElementById('log-search').addEventListener('keydown', e=>{ if(e.key==='Enter') filterLogs(); });
  document.getElementById('filter-severity').addEventListener('change', filterLogs);
  document.getElementById('filter-source').addEventListener('change', filterLogs);
  document.getElementById('refresh-logs').addEventListener('click', filterLogs);
  document.getElementById('export-logs').addEventListener('click', exportLogs);

  document.querySelectorAll('.log-table th.sortable').forEach(th => {
    th.addEventListener('click', ()=>{
      const col = th.dataset.col;
      if(state.logSort.col===col) state.logSort.dir = state.logSort.dir==='asc'?'desc':'asc';
      else { state.logSort.col=col; state.logSort.dir='asc'; }
      sortLogs(); renderLogs();
    });
  });
}

function filterLogs() {
  const q = document.getElementById('log-search').value.toLowerCase();
  const sev = document.getElementById('filter-severity').value;
  const src = document.getElementById('filter-source').value;
  state.filteredLogs = allLogs.filter(l => {
    if(sev && l.severity!==sev) return false;
    if(src && l.source!==src) return false;
    if(q) {
      const str = JSON.stringify(l).toLowerCase();
      return str.includes(q);
    }
    return true;
  });
  state.logPage = 1;
  sortLogs();
  renderLogs();
  updateSeverityPills();
}

function sortLogs() {
  const {col,dir} = state.logSort;
  state.filteredLogs.sort((a,b)=>{
    let av=a[col]||'', bv=b[col]||'';
    if(col==='timestamp') { av=a._ts; bv=b._ts; }
    const r = av<bv?-1:av>bv?1:0;
    return dir==='asc'?r:-r;
  });
}

function renderLogs() {
  const tbody = document.getElementById('log-tbody');
  const total = state.filteredLogs.length;
  const start = (state.logPage-1)*state.logsPerPage;
  const page = state.filteredLogs.slice(start, start+state.logsPerPage);
  document.getElementById('log-count').innerHTML = `Showing <strong>${total.toLocaleString()}</strong> events`;

  tbody.innerHTML = page.map(l=>`
    <tr class="row-${l.severity.toLowerCase()}">
      <td title="${l.timestamp}">${l.timestamp.substr(11)}</td>
      <td><span class="sev-badge badge-${l.severity}">${l.severity}</span></td>
      <td>${l.sourceName}</td>
      <td>${l.srcIP}</td>
      <td>${l.dstIP}</td>
      <td>${l.eventType.replace('_',' ')}</td>
      <td title="${l.message}">${l.message.substr(0,50)}${l.message.length>50?'…':''}</td>
      <td><button class="action-btn" onclick="showLogDetail('${l.id}')">DETAIL</button></td>
    </tr>`).join('');

  renderPagination(total);
}

function renderPagination(total) {
  const pages = Math.ceil(total/state.logsPerPage);
  const pg = document.getElementById('log-pagination');
  let html = '';
  if(state.logPage>1) html+=`<button class="page-btn" onclick="goPage(${state.logPage-1})">‹</button>`;
  const start = Math.max(1,state.logPage-2);
  const end = Math.min(pages,state.logPage+2);
  if(start>1) html+=`<button class="page-btn" onclick="goPage(1)">1</button><span style="color:var(--text-dim);padding:0 4px">...</span>`;
  for(let i=start;i<=end;i++) html+=`<button class="page-btn${i===state.logPage?' active':''}" onclick="goPage(${i})">${i}</button>`;
  if(end<pages) html+=`<span style="color:var(--text-dim);padding:0 4px">...</span><button class="page-btn" onclick="goPage(${pages})">${pages}</button>`;
  if(state.logPage<pages) html+=`<button class="page-btn" onclick="goPage(${state.logPage+1})">›</button>`;
  pg.innerHTML = html;
}

window.goPage = function(p) { state.logPage=p; renderLogs(); };

function updateSeverityPills() {
  const counts = {};
  severities.forEach(s=>{ counts[s]=0; });
  state.filteredLogs.forEach(l=>counts[l.severity]=(counts[l.severity]||0)+1);
  const colors = {CRITICAL:['rgba(255,34,68,0.15)','#ff2244'],HIGH:['rgba(255,136,0,0.15)','#ff8800'],MEDIUM:['rgba(255,170,0,0.15)','#ffaa00'],LOW:['rgba(0,170,255,0.15)','#00aaff'],INFO:['rgba(61,96,128,0.2)','#3d6080']};
  document.getElementById('severity-pills').innerHTML = severities.map(s=>`
    <span class="sev-pill" style="background:${colors[s][0]};color:${colors[s][1]}" onclick="quickFilterSev('${s}')">${s}: ${counts[s]}</span>`).join('');
}

window.quickFilterSev = function(sev) {
  document.getElementById('filter-severity').value=sev;
  filterLogs();
};

window.showLogDetail = function(id) {
  const l = allLogs.find(x=>x.id===id);
  if(!l) return;
  const modal = document.getElementById('alert-modal');
  document.getElementById('modal-title').textContent = 'LOG DETAIL — '+id;
  document.getElementById('modal-body').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px;font-family:var(--font-mono);font-size:11px;line-height:2">
      ${Object.entries(l).filter(([k])=>!k.startsWith('_')).map(([k,v])=>`
        <div><span style="color:var(--text-dim)">${k.toUpperCase()}: </span><span style="color:var(--text-primary)">${v}</span></div>`).join('')}
    </div>`;
  modal.classList.remove('hidden');
};

function exportLogs() {
  const headers = ['id','timestamp','severity','source','srcIP','dstIP','eventType','message','action'];
  const csv = [headers.join(','),...state.filteredLogs.slice(0,200).map(l=>headers.map(h=>`"${l[h]||''}"`).join(','))].join('\n');
  const blob = new Blob([csv],{type:'text/csv'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'siem_logs_'+new Date().toISOString().substr(0,10)+'.csv';
  a.click();
  showToast('Exported '+Math.min(200,state.filteredLogs.length)+' logs','success');
}

// ============================================================
// ALERTS VIEW
// ============================================================
const alertTemplates = [
  {name:'SSH Brute Force Attack',sev:'CRITICAL',source:'Auth Server',type:'Brute Force',ip:'185.220.101.34',desc:'Over 500 failed SSH login attempts in 5 minutes from a single IP. Possible automated attack tool.',mitre:'T1110'},
  {name:'SQL Injection on Login Endpoint',sev:'CRITICAL',source:'Web Server',type:'Injection',ip:'91.108.4.38',desc:'SQLi payload detected in POST parameter. Database error responses observed, indicating successful extraction.',mitre:'T1190'},
  {name:'Ransomware File Encryption Pattern',sev:'CRITICAL',source:'Endpoint',type:'Ransomware',ip:'10.0.0.45',desc:'Endpoint exhibiting mass file rename with .encrypted extension. Shadow copy deletion also observed.',mitre:'T1486'},
  {name:'Lateral Movement via Pass-the-Hash',sev:'HIGH',source:'IDS',type:'Lateral Movement',ip:'192.168.1.88',desc:'NTLM hash extracted from memory and reused for lateral authentication across multiple hosts.',mitre:'T1550'},
  {name:'Data Exfiltration to External Host',sev:'HIGH',source:'Firewall',type:'Exfiltration',ip:'45.33.32.156',desc:'Anomalous outbound traffic of 2.3GB to unrecognized external IP over HTTP/443.',mitre:'T1048'},
  {name:'Privilege Escalation via SUID',sev:'HIGH',source:'Endpoint',type:'Privilege Escalation',ip:'10.0.0.12',desc:'Non-root user executed SUID binary to gain root privileges. Activity logged on production server.',mitre:'T1548'},
  {name:'DNS Tunneling Detected',sev:'HIGH',source:'DNS',type:'C2',ip:'198.51.100.23',desc:'High frequency DNS queries with unusually large TXT records consistent with C2 tunneling.',mitre:'T1071'},
  {name:'Port Scan from Internal Host',sev:'MEDIUM',source:'Firewall',type:'Reconnaissance',ip:'10.0.0.33',desc:'Internal host scanning TCP ports 1-65535 on subnet, indicating possible compromise or insider threat.',mitre:'T1046'},
  {name:'XSS Attempt on Search Endpoint',sev:'MEDIUM',source:'Web Server',type:'XSS',ip:'203.0.113.55',desc:'Reflected XSS payload in search query parameter. WAF rule triggered, request blocked.',mitre:'T1059'},
  {name:'Suspicious DNS Query for Known C2',sev:'LOW',source:'DNS',type:'IOC Match',ip:'172.16.0.54',desc:'DNS query for domain matching known C2 infrastructure IOC. Host may be infected.',mitre:'T1071'}
];

function initAlerts() {
  const now = Date.now();
  state.alerts = alertTemplates.map((t,i)=>({
    ...t,
    id:'INC-'+String(i+1).padStart(4,'0'),
    timestamp: formatTime(new Date(now - randInt(0,43200000))),
    status: i<3?'OPEN':i<6?'INVESTIGATING':'CLOSED',
    assignee: ['J.Smith','M.Chen','K.Patel','Unassigned'][randInt(0,3)],
  }));
  renderAlerts('all');

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', ()=>{
      document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
      btn.classList.add('active');
      renderAlerts(btn.dataset.filter);
    });
  });

  document.getElementById('create-alert-rule').addEventListener('click', ()=>{
    switchView('rules');
    document.querySelectorAll('.nav-item').forEach(n=>{
      if(n.dataset.view==='rules') n.classList.add('active');
      else n.classList.remove('active');
    });
  });
}

function renderAlerts(filter) {
  let list = state.alerts;
  if(filter==='critical') list = list.filter(a=>a.sev==='CRITICAL');
  if(filter==='high') list = list.filter(a=>a.sev==='HIGH');
  if(filter==='open') list = list.filter(a=>a.status==='OPEN');
  if(filter==='closed') list = list.filter(a=>a.status==='CLOSED');

  const el = document.getElementById('alerts-list');
  el.innerHTML = list.map(a=>`
    <div class="alert-item ${a.sev.toLowerCase()} ${a.status==='CLOSED'?'closed':''}"
         onclick="showAlertDetail('${a.id}')">
      <span class="alert-ts">${a.timestamp.substr(0,16)}</span>
      <span class="sev-badge badge-${a.sev}">${a.sev}</span>
      <span class="alert-name">${a.name}</span>
      <span class="alert-source">${a.source}</span>
      <span class="alert-status status-${a.status==='OPEN'?'open':a.status==='INVESTIGATING'?'inv':'closed'}">${a.status}</span>
      <span class="alert-source">${a.assignee}</span>
    </div>`).join('');
}

window.showAlertDetail = function(id) {
  const a = state.alerts.find(x=>x.id===id);
  if(!a) return;
  const modal = document.getElementById('alert-modal');
  document.getElementById('modal-title').textContent = a.id+' — '+a.name;
  document.getElementById('modal-body').innerHTML = `
    <div style="display:grid;gap:12px">
      <div style="display:flex;gap:16px;flex-wrap:wrap">
        <span class="sev-badge badge-${a.sev}">${a.sev}</span>
        <span class="alert-status status-${a.status==='OPEN'?'open':a.status==='INVESTIGATING'?'inv':'closed'}" style="display:inline-block;padding:2px 10px">${a.status}</span>
        <span style="font-family:var(--font-mono);font-size:10px;color:var(--text-dim)">${a.timestamp}</span>
      </div>
      <div style="background:var(--bg-base);padding:12px;font-family:var(--font-mono);font-size:11px;line-height:1.8">
        <div><span style="color:var(--text-dim)">INCIDENT ID: </span>${a.id}</div>
        <div><span style="color:var(--text-dim)">SOURCE IP: </span>${a.ip}</div>
        <div><span style="color:var(--text-dim)">LOG SOURCE: </span>${a.source}</div>
        <div><span style="color:var(--text-dim)">ATTACK TYPE: </span>${a.type}</div>
        <div><span style="color:var(--text-dim)">MITRE ATT&CK: </span>${a.mitre}</div>
        <div><span style="color:var(--text-dim)">ASSIGNEE: </span>${a.assignee}</div>
      </div>
      <div style="padding:12px;border:1px solid var(--border-glow)">
        <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);letter-spacing:1px;margin-bottom:6px">DESCRIPTION</div>
        <p style="line-height:1.7;color:var(--text-primary)">${a.desc}</p>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn-primary" onclick="updateAlertStatus('${a.id}','INVESTIGATING')">INVESTIGATE</button>
        <button class="btn-secondary" onclick="updateAlertStatus('${a.id}','CLOSED')">CLOSE</button>
        <button class="btn-secondary" onclick="showToast('Alert assigned','success')">ASSIGN</button>
      </div>
    </div>`;
  modal.classList.remove('hidden');
};

window.updateAlertStatus = function(id, status) {
  const a = state.alerts.find(x=>x.id===id);
  if(a) { a.status=status; showToast('Alert '+id+' → '+status,'success'); }
  document.getElementById('alert-modal').classList.add('hidden');
  renderAlerts('all');
};

// Modal close
document.querySelectorAll('.modal-close, .modal-backdrop').forEach(el=>{
  el.addEventListener('click', ()=>{
    document.querySelectorAll('.modal').forEach(m=>m.classList.add('hidden'));
  });
});

// ============================================================
// THREATS VIEW
// ============================================================
const threatActors = [
  {name:'APT28 (Fancy Bear)',origin:'🇷🇺 Russia',sev:'critical',tactics:['Spear Phishing','Credential Theft','Lateral Movement'],activity:92},
  {name:'Lazarus Group',origin:'🇰🇵 N. Korea',sev:'critical',tactics:['Supply Chain','Ransomware','Crypto Theft'],activity:78},
  {name:'APT41',origin:'🇨🇳 China',sev:'high',tactics:['Zero-Days','Espionage','Financial Crime'],activity:65},
  {name:'Cozy Bear (APT29)',origin:'🇷🇺 Russia',sev:'high',tactics:['Cloud Exploitation','OAuth Abuse'],activity:54},
  {name:'Charming Kitten',origin:'🇮🇷 Iran',sev:'high',tactics:['Phishing','Credential Harvest'],activity:41},
];

const iocDefaults = [
  {value:'185.220.101.34',type:'ip',hit:true},
  {value:'malware-c2.evil.xyz',type:'domain',hit:true},
  {value:'91.108.4.38',type:'ip',hit:false},
  {value:'d41d8cd98f00b204e9800998ecf8427e',type:'hash',hit:false},
];

const tiFeed = [
  {title:'New Ransomware Campaign Targeting Financial Sector',sev:'critical',source:'CISA',date:'2h ago',desc:'Active deployment of LockBit 3.0 variant with updated evasion techniques.'},
  {title:'APT28 Phishing Wave Using OAuth Token Theft',sev:'high',source:'MISP',date:'5h ago',desc:'Spear phishing campaign observed targeting government contractors.'},
  {title:'Critical CVE-2025-1234 in Apache HTTP Server',sev:'critical',source:'NVD',date:'12h ago',desc:'RCE vulnerability actively exploited in the wild. Patch immediately.'},
  {title:'DNS Hijacking Campaign by Threat Actor TA453',sev:'high',source:'Recorded Future',date:'1d ago',desc:'Mass DNS record manipulation targeting ISPs and telecom providers.'},
  {title:'New Cobalt Strike C2 Indicators Published',sev:'medium',source:'AlienVault OTX',date:'2d ago',desc:'22 new C2 domains and 14 IP addresses added to threat intelligence feed.'},
];

const mitreTactics = ['Recon','Resource Dev','Initial Access','Execution','Persistence','Priv Esc','Defense Evade','Cred Access','Discovery','Lateral Move','Exfiltration'];

function initThreats() {
  // Threat actors
  const taEl = document.getElementById('threat-actors-list');
  taEl.innerHTML = threatActors.map(t=>`
    <div class="threat-actor-item">
      <div style="flex:1">
        <div class="ta-name">${t.name}</div>
        <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim)">${t.tactics.join(' • ')}</div>
      </div>
      <div class="ta-origin">${t.origin}</div>
      <div class="ta-threat ${t.sev}">${t.sev.toUpperCase()}</div>
      <div style="font-family:var(--font-mono);font-size:10px;color:var(--accent);margin-left:8px">${t.activity}%</div>
    </div>`).join('');

  // MITRE matrix
  const mm = document.getElementById('mitre-matrix');
  mm.innerHTML = mitreTactics.map((t,i)=>`
    <div class="mitre-tactic">
      <div class="mitre-label">${t}</div>
      ${Array.from({length:5},(_,j)=>{
        const triggered = Math.random()<0.15;
        const covered = !triggered && Math.random()<0.6;
        return `<div class="mitre-cell${triggered?' triggered':covered?' covered':''}" title="${t} Technique ${j+1}"></div>`;
      }).join('')}
    </div>`).join('');

  // IOCs
  state.iocs = [...iocDefaults];
  renderIOCs();
  document.getElementById('add-ioc').addEventListener('click', addIOC);

  // TI Feed
  const tiEl = document.getElementById('ti-feed');
  tiEl.innerHTML = tiFeed.map(t=>`
    <div class="ti-item">
      <div class="ti-title">${t.title}</div>
      <div class="ti-meta">
        <span class="ti-severity ${t.sev}">${t.sev.toUpperCase()}</span>
        <span>${t.source}</span>
        <span>${t.date}</span>
      </div>
      <div style="font-size:11px;color:var(--text-muted);margin-top:3px">${t.desc}</div>
    </div>`).join('');
}

function renderIOCs() {
  const el = document.getElementById('ioc-list');
  el.innerHTML = state.iocs.map((ioc,i)=>`
    <div class="ioc-item">
      <span class="ioc-type-badge">${ioc.type.toUpperCase()}</span>
      <span class="ioc-value">${ioc.value}</span>
      <span class="ioc-status ${ioc.hit?'hit':'clean'}">${ioc.hit?'⚠ HIT':'✓ CLEAN'}</span>
      <span class="ioc-delete" onclick="removeIOC(${i})">✕</span>
    </div>`).join('');
}

function addIOC() {
  const val = document.getElementById('ioc-input').value.trim();
  const type = document.getElementById('ioc-type').value;
  if(!val) return;
  state.iocs.unshift({value:val, type, hit: Math.random()>0.7});
  document.getElementById('ioc-input').value='';
  renderIOCs();
  showToast('IOC added: '+val,'success');
}

window.removeIOC = function(i) {
  state.iocs.splice(i,1);
  renderIOCs();
};

// ============================================================
// RULE ENGINE
// ============================================================
const defaultRules = [
  {id:'R001',name:'Brute Force Detection',sev:'CRITICAL',category:'Brute Force',query:'event_type="failed_login" | stats count by src_ip | where count > 5 | within 5m',threshold:5,window:'5 minutes',action:'Alert + Block',desc:'Detects SSH/RDP brute force attacks',enabled:true},
  {id:'R002',name:'SQL Injection',sev:'HIGH',category:'Injection',query:'event_type="sql_injection" OR payload contains "UNION SELECT" | alert immediate',threshold:1,window:'1 minute',action:'Alert + Block',desc:'Detects SQL injection attempts on web endpoints',enabled:true},
  {id:'R003',name:'Data Exfiltration',sev:'HIGH',category:'Exfiltration',query:'dst_bytes > 100MB AND dst_ip=external | within 1h',threshold:1,window:'1 hour',action:'Alert + Notify',desc:'Detects large data transfers to external IPs',enabled:true},
  {id:'R004',name:'Privilege Escalation',sev:'HIGH',category:'Privilege Escalation',query:'event_type="sudo" AND user != "admin" AND result="success" | within 10m',threshold:3,window:'15 minutes',action:'Alert + Isolate',desc:'Detects unauthorized privilege escalation attempts',enabled:false},
  {id:'R005',name:'Lateral Movement',sev:'MEDIUM',category:'Lateral Movement',query:'event_type="smb_auth" AND src_ip=internal | stats distinct(dst_ip) | where count > 5',threshold:5,window:'15 minutes',action:'Alert Only',desc:'Detects pass-the-hash and SMB lateral movement',enabled:true},
  {id:'R006',name:'DNS Tunneling',sev:'MEDIUM',category:'C2',query:'dns.query.length > 100 OR dns.query_count > 100 | by src_ip | within 1m',threshold:100,window:'1 minute',action:'Alert + Notify',desc:'Detects DNS tunneling used for C2 communication',enabled:true},
];

function initRules() {
  state.rules = [...defaultRules];
  renderRulesList();
  document.getElementById('new-rule-btn').addEventListener('click', newRule);
  document.getElementById('save-rule-btn').addEventListener('click', saveRule);
  document.getElementById('test-rule-btn').addEventListener('click', testRule);
}

function renderRulesList() {
  const el = document.getElementById('rules-list');
  el.innerHTML = state.rules.map(r=>`
    <div class="rule-item${r===state.selectedRule?' active':''}" onclick="selectRule('${r.id}')">
      <div class="rule-toggle ${r.enabled?'on':''}" onclick="event.stopPropagation();toggleRule('${r.id}')"></div>
      <div class="rule-item-name">${r.name}</div>
      <div class="rule-item-meta">
        <span class="sev-badge badge-${r.sev}" style="font-size:8px">${r.sev}</span>
        <span>${r.category}</span>
        <span>${r.window}</span>
      </div>
    </div>`).join('');
}

window.selectRule = function(id) {
  const r = state.rules.find(x=>x.id===id);
  if(!r) return;
  state.selectedRule = r;
  document.getElementById('rule-editor-title').textContent = 'EDITING: '+r.id;
  document.getElementById('rule-name').value = r.name;
  document.getElementById('rule-severity').value = r.sev;
  document.getElementById('rule-category').value = r.category;
  document.getElementById('rule-query').value = r.query;
  document.getElementById('rule-threshold').value = r.threshold;
  document.getElementById('rule-window').value = r.window;
  document.getElementById('rule-action').value = r.action;
  document.getElementById('rule-desc').value = r.desc;
  renderRulesList();
};

window.toggleRule = function(id) {
  const r = state.rules.find(x=>x.id===id);
  if(r) { r.enabled=!r.enabled; showToast('Rule '+id+' '+(r.enabled?'enabled':'disabled'),r.enabled?'success':''); renderRulesList(); }
};

function newRule() {
  const id = 'R'+String(state.rules.length+1).padStart(3,'0');
  const r = {id,name:'New Rule',sev:'MEDIUM',category:'Brute Force',query:'',threshold:5,window:'5 minutes',action:'Alert Only',desc:'',enabled:false};
  state.rules.push(r);
  selectRule(id);
  renderRulesList();
}

function saveRule() {
  if(!state.selectedRule) return;
  const r = state.selectedRule;
  r.name = document.getElementById('rule-name').value || r.name;
  r.sev = document.getElementById('rule-severity').value;
  r.category = document.getElementById('rule-category').value;
  r.query = document.getElementById('rule-query').value;
  r.threshold = parseInt(document.getElementById('rule-threshold').value)||5;
  r.window = document.getElementById('rule-window').value;
  r.action = document.getElementById('rule-action').value;
  r.desc = document.getElementById('rule-desc').value;
  r.enabled = true;
  renderRulesList();
  showToast('Rule '+r.id+' saved','success');
}

function testRule() {
  const query = document.getElementById('rule-query').value;
  if(!query) { showToast('Enter a query first','error'); return; }
  const out = document.getElementById('rule-test-output');
  out.classList.remove('hidden');
  out.innerHTML = '> Running rule test against last 24h events...\n> ';
  setTimeout(()=>{
    const matches = randInt(2,50);
    const fps = randInt(0,3);
    out.innerHTML += `QUERY COMPILED SUCCESSFULLY\n` +
      `> Scanning ${allLogs.length} events...\n` +
      `> ✓ MATCHES FOUND: ${matches}\n` +
      `> ✓ FALSE POSITIVES (est.): ${fps}\n` +
      `> ✓ PERFORMANCE: ${randInt(12,95)}ms avg\n` +
      `> SAMPLE MATCHES:\n` +
      allLogs.filter(l=>l.eventType.includes(query.split('"')[1]||'login')).slice(0,3)
        .map(l=>`  - [${l.timestamp}] ${l.srcIP} → ${l.eventType}`).join('\n') +
      `\n> TEST COMPLETE`;
  },800);
}

// ============================================================
// CORRELATION VIEW
// ============================================================
const corrChains = [
  {name:'APT28 Kill Chain',events:['Spear Phishing Email','Macro Execution','Credential Dumping','Lateral Movement to DC','Data Staging','Exfiltration'],severity:'critical'},
  {name:'Ransomware Attack Chain',events:['Initial Compromise','C2 Beacon','Privilege Escalation','Shadow Copy Deletion','Mass Encryption'],severity:'critical'},
  {name:'Insider Threat Sequence',events:['Off-hours Login','Mass Data Access','Large Upload to Cloud','Account Lockout Bypass'],severity:'high'},
  {name:'Web App Attack Chain',events:['Port Scan','SQL Injection','Admin Shell Access','Backdoor Installation'],severity:'high'},
];

function initCorrelation() {
  const el = document.getElementById('corr-chains');
  el.innerHTML = corrChains.map(c=>`
    <div class="chain-item" onclick="showChainDetail(this)">
      <div class="chain-name">${c.name}</div>
      <div class="chain-events">${c.events.length} correlated events</div>
      <div class="chain-timeline">
        ${c.events.map((_,i)=>`
          <div class="chain-node${i===0||i===c.events.length-1?' triggered':''}"></div>
          ${i<c.events.length-1?'<div class="chain-link"></div>':''}`).join('')}
      </div>
      <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);margin-top:6px">${c.events.join(' → ')}</div>
    </div>`).join('');

  // Correlation timeline
  const labels = Array.from({length:12},(_,i)=>i+'h');
  new Chart(document.getElementById('corrTimeline'), {
    type:'line',
    data:{labels,datasets:[
      {label:'Events',data:Array.from({length:12},()=>randInt(100,2000)),borderColor:'#00d4ff',backgroundColor:'rgba(0,212,255,0.05)',tension:0.4,pointRadius:2},
      {label:'Correlations',data:Array.from({length:12},()=>randInt(5,50)),borderColor:'#ff6b2b',backgroundColor:'rgba(255,107,43,0.05)',tension:0.4,pointRadius:2}
    ]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{labels:{font:{family:'Share Tech Mono',size:9},boxWidth:10}}},scales:{x:{ticks:{font:{family:'Share Tech Mono',size:8}}},y:{ticks:{font:{family:'Share Tech Mono',size:8}}}}}
  });

  // Entity graph
  drawEntityGraph();
}

function drawEntityGraph() {
  const canvas = document.getElementById('entityGraph');
  if(!canvas) return;
  const ctx = canvas.getContext('2d');
  const nodes = [
    {x:250,y:150,label:'Attacker IP',color:'#ff2244'},
    {x:120,y:80,label:'WebServer',color:'#00d4ff'},
    {x:380,y:80,label:'Auth Server',color:'#00d4ff'},
    {x:120,y:220,label:'Database',color:'#ffaa00'},
    {x:380,y:220,label:'Workstation',color:'#00ff9d'},
    {x:250,y:40,label:'Firewall',color:'#3d6080'},
  ];
  const edges = [[0,1],[0,2],[1,3],[2,4],[5,1],[5,2],[1,2]];

  ctx.fillStyle='#080f1a';
  ctx.fillRect(0,0,500,300);

  // Draw edges
  edges.forEach(([a,b])=>{
    ctx.beginPath();
    ctx.moveTo(nodes[a].x,nodes[a].y);
    ctx.lineTo(nodes[b].x,nodes[b].y);
    ctx.strokeStyle='rgba(14,34,54,0.8)';
    ctx.lineWidth=1;
    ctx.stroke();
  });

  // Draw nodes
  nodes.forEach(n=>{
    ctx.beginPath();
    ctx.arc(n.x,n.y,14,0,Math.PI*2);
    ctx.fillStyle=n.color+'33';
    ctx.fill();
    ctx.strokeStyle=n.color;
    ctx.lineWidth=1.5;
    ctx.stroke();
    ctx.fillStyle=n.color;
    ctx.font='9px Share Tech Mono';
    ctx.textAlign='center';
    ctx.fillText(n.label,n.x,n.y+26);
  });
}

window.showChainDetail = function(el) {
  el.style.borderColor='var(--accent)';
  setTimeout(()=>el.style.borderColor='',2000);
};

// ============================================================
// REPORTS
// ============================================================
window.generateReport = function(type) {
  const out = document.getElementById('report-output');
  out.classList.remove('hidden');
  const reports = {
    executive: `
      <div class="report-h1">EXECUTIVE SECURITY SUMMARY</div>
      <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);margin-bottom:16px">Generated: ${new Date().toISOString()} | Period: Last 30 Days | Classification: CONFIDENTIAL</div>
      <div class="report-section">
        <div class="report-h2">SECURITY POSTURE OVERVIEW</div>
        <div class="report-row"><span>Overall Risk Score</span><span class="report-val" style="color:#ffaa00">ELEVATED (67/100)</span></div>
        <div class="report-row"><span>Critical Incidents</span><span class="report-val" style="color:#ff2244">3 Active</span></div>
        <div class="report-row"><span>Total Events Analyzed</span><span class="report-val">8,472,391</span></div>
        <div class="report-row"><span>Threats Blocked</span><span class="report-val" style="color:#00ff9d">1,247</span></div>
        <div class="report-row"><span>Mean Time to Detect</span><span class="report-val">4.2 minutes</span></div>
        <div class="report-row"><span>Mean Time to Respond</span><span class="report-val">18.7 minutes</span></div>
      </div>
      <div class="report-section">
        <div class="report-h2">TOP THREATS THIS PERIOD</div>
        <div class="report-row"><span>1. Brute Force Attacks</span><span class="report-val">847 detected, 847 blocked</span></div>
        <div class="report-row"><span>2. SQL Injection Attempts</span><span class="report-val">612 detected, 610 blocked</span></div>
        <div class="report-row"><span>3. Ransomware Activity</span><span class="report-val">3 incidents, 2 contained</span></div>
        <div class="report-row"><span>4. Data Exfiltration</span><span class="report-val">1 confirmed, under investigation</span></div>
      </div>`,
    compliance: `
      <div class="report-h1">COMPLIANCE STATUS REPORT</div>
      <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);margin-bottom:16px">Generated: ${new Date().toISOString()} | Frameworks: SOC2, ISO27001, PCI-DSS, GDPR</div>
      <div class="report-section">
        <div class="report-h2">SOC 2 TYPE II</div>
        <div class="report-row"><span>Security (CC6)</span><span class="report-val" style="color:#00ff9d">✓ COMPLIANT</span></div>
        <div class="report-row"><span>Availability (A1)</span><span class="report-val" style="color:#00ff9d">✓ COMPLIANT</span></div>
        <div class="report-row"><span>Confidentiality (C1)</span><span class="report-val" style="color:#ffaa00">⚠ PARTIAL</span></div>
      </div>
      <div class="report-section">
        <div class="report-h2">PCI-DSS v4.0</div>
        <div class="report-row"><span>Requirement 10 (Logging)</span><span class="report-val" style="color:#00ff9d">✓ COMPLIANT</span></div>
        <div class="report-row"><span>Requirement 11 (Testing)</span><span class="report-val" style="color:#00ff9d">✓ COMPLIANT</span></div>
        <div class="report-row"><span>Requirement 12 (Policy)</span><span class="report-val" style="color:#ff2244">✗ GAP IDENTIFIED</span></div>
      </div>`,
    incidents: `
      <div class="report-h1">INCIDENT ANALYSIS REPORT</div>
      <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);margin-bottom:16px">Generated: ${new Date().toISOString()} | Active Incidents: 3 | Closed This Period: 7</div>
      ${state.alerts.slice(0,5).map(a=>`
      <div class="report-section" style="border-left:2px solid ${a.sev==='CRITICAL'?'#ff2244':a.sev==='HIGH'?'#ff8800':'#ffaa00'};padding-left:12px">
        <div class="report-h2">${a.id}: ${a.name}</div>
        <div class="report-row"><span>Severity</span><span class="report-val">${a.sev}</span></div>
        <div class="report-row"><span>Status</span><span class="report-val">${a.status}</span></div>
        <div class="report-row"><span>Source IP</span><span class="report-val">${a.ip}</span></div>
        <div class="report-row"><span>MITRE ATT&CK</span><span class="report-val">${a.mitre}</span></div>
        <div style="margin-top:6px;color:var(--text-muted)">${a.desc}</div>
      </div>`).join('')}`,
    threat: `
      <div class="report-h1">THREAT INTELLIGENCE REPORT</div>
      <div style="font-family:var(--font-mono);font-size:9px;color:var(--text-dim);margin-bottom:16px">Generated: ${new Date().toISOString()} | IOCs Tracked: ${state.iocs.length} | Active Threats: ${threatActors.length}</div>
      <div class="report-section">
        <div class="report-h2">ACTIVE THREAT ACTORS</div>
        ${threatActors.map(t=>`
        <div class="report-row"><span>${t.name}</span><span class="report-val">${t.origin} — Activity: ${t.activity}%</span></div>`).join('')}
      </div>
      <div class="report-section">
        <div class="report-h2">IOC SUMMARY</div>
        <div class="report-row"><span>Total IOCs Monitored</span><span class="report-val">${state.iocs.length}</span></div>
        <div class="report-row"><span>Active Hits</span><span class="report-val" style="color:#ff2244">${state.iocs.filter(i=>i.hit).length}</span></div>
        ${state.iocs.filter(i=>i.hit).map(i=>`
        <div class="report-row"><span>${i.type.toUpperCase()}: ${i.value}</span><span class="report-val" style="color:#ff2244">⚠ ACTIVE HIT</span></div>`).join('')}
      </div>`
  };
  out.innerHTML = reports[type] || '<p>Report type not found</p>';
  showToast('Report generated','success');
};

// ============================================================
// DATA SOURCES VIEW
// ============================================================
const defaultSources = [
  {name:'Palo Alto FW-01',type:'Firewall',protocol:'Syslog (UDP)',host:'192.168.1.1',status:'online',eps:2341,events_today:284091,last_seen:'Just now'},
  {name:'Snort IDS Primary',type:'IDS/IPS',protocol:'Syslog (TCP)',host:'192.168.1.5',status:'online',eps:892,events_today:108234,last_seen:'2s ago'},
  {name:'LDAP Auth Server',type:'Auth Server',protocol:'Syslog (UDP)',host:'192.168.1.10',status:'online',eps:312,events_today:37891,last_seen:'5s ago'},
  {name:'CrowdStrike EDR',type:'Endpoint',protocol:'REST API',host:'api.crowdstrike.com',status:'online',eps:1204,events_today:146231,last_seen:'1s ago'},
  {name:'Apache WebSrv-01',type:'Web Server',protocol:'File',host:'192.168.2.10',status:'warn',eps:445,events_today:54120,last_seen:'1m ago'},
  {name:'Bind DNS Server',type:'DNS',protocol:'Syslog (UDP)',host:'192.168.1.2',status:'online',eps:688,events_today:83421,last_seen:'3s ago'},
  {name:'AWS CloudTrail',type:'Cloud',protocol:'REST API',host:'cloudtrail.amazonaws.com',status:'online',eps:234,events_today:28411,last_seen:'10s ago'},
  {name:'MySQL DB Server',type:'Database',protocol:'Syslog (TCP)',host:'192.168.3.1',status:'offline',eps:0,events_today:0,last_seen:'2h ago'},
];

const typeIcons = {Firewall:'🔥',IDS:'🛡️','IDS/IPS':'🛡️',Auth:'🔐','Auth Server':'🔐',Endpoint:'💻',Cloud:'☁️','Web Server':'🌐',DNS:'🌍',Database:'🗄️'};

function initSources() {
  state.sources = [...defaultSources];
  renderSources();

  document.getElementById('add-source-btn').addEventListener('click', ()=>{
    document.getElementById('add-source-modal').classList.remove('hidden');
  });
  document.querySelectorAll('#add-source-modal .modal-close, #add-source-modal .modal-backdrop').forEach(el=>{
    el.addEventListener('click', ()=>document.getElementById('add-source-modal').classList.add('hidden'));
  });
  document.getElementById('save-source-btn').addEventListener('click', ()=>{
    const name = document.getElementById('src-name').value.trim();
    if(!name) return;
    state.sources.push({
      name, type:document.getElementById('src-type').value,
      protocol:document.getElementById('src-protocol').value,
      host:document.getElementById('src-host').value,
      status:'online', eps:randInt(100,1000),
      events_today:randInt(10000,100000), last_seen:'Just now'
    });
    renderSources();
    document.getElementById('add-source-modal').classList.add('hidden');
    showToast('Source added: '+name,'success');
  });
}

function renderSources() {
  const el = document.getElementById('sources-grid');
  el.innerHTML = state.sources.map((s,i)=>`
    <div class="source-card">
      <div class="source-status-bar ${s.status}"></div>
      <div class="source-card-header">
        <span class="source-type-icon">${typeIcons[s.type]||'📡'}</span>
        <div>
          <div class="source-card-name">${s.name}</div>
          <div class="source-card-type">${s.type} • ${s.protocol}</div>
        </div>
      </div>
      <div class="source-metrics">
        <div class="sm-item"><div class="sm-label">STATUS</div><div class="sm-val" style="color:${s.status==='online'?'var(--success)':s.status==='warn'?'var(--warning)':'var(--critical)'}">${s.status.toUpperCase()}</div></div>
        <div class="sm-item"><div class="sm-label">EPS</div><div class="sm-val">${s.eps.toLocaleString()}</div></div>
        <div class="sm-item"><div class="sm-label">EVENTS TODAY</div><div class="sm-val">${s.events_today.toLocaleString()}</div></div>
        <div class="sm-item"><div class="sm-label">LAST SEEN</div><div class="sm-val" style="font-size:10px;color:var(--text-muted)">${s.last_seen}</div></div>
      </div>
      <div class="source-actions">
        <button class="btn-secondary small" onclick="showToast('Testing connection to ${s.name}...','')">TEST</button>
        <button class="btn-secondary small" onclick="removeSource(${i})">REMOVE</button>
      </div>
    </div>`).join('');
}

window.removeSource = function(i) {
  const name = state.sources[i].name;
  state.sources.splice(i,1);
  renderSources();
  showToast('Source removed: '+name,'');
};

// ============================================================
// TOAST
// ============================================================
window.showToast = function(msg, type='') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast '+type;
  setTimeout(()=>el.classList.add('hidden'),3000);
};

// ============================================================
// THREAT LEVEL CYCLING
// ============================================================
const threatLevels = ['NORMAL','ELEVATED','HIGH','CRITICAL'];
const tlColors = ['normal','elevated','elevated','critical'];
let tlIdx = 1;
setInterval(()=>{
  if(Math.random()<0.05) {
    tlIdx = (tlIdx+1)%threatLevels.length;
    const el = document.getElementById('threat-level-badge').querySelector('.tl-value');
    el.textContent = threatLevels[tlIdx];
    el.className = 'tl-value '+tlColors[tlIdx];
  }
}, 10000);

// ============================================================
// INIT
// ============================================================
initDashboard();
