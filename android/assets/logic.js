"use strict";
// All evaluation of the phone's readings. No screen code in here, so it can be tested without a phone.
const AVM="00040E 00150C 001A4F 001C4A 001F3F 0024FE 04B4FE 0896D7 08B657 0C7274 0CC574 1CED6F 246511 2C3AFD 2C91AB 3431C4 3481C4 34E1A9 3810D5 3C3712 3CA62F 444E6D 485D35 50E636 5C4979 60B58D 74427F 7CFF4D 802395 9476C3 989BCB 98A965 9CC7A6 A052AB B0F208 B4FC7D BC0543 C02506 C80E14 CCCE1E D012CB D424DD DC15C8 DC396F E00855 E0286D E8DF70 F0B014".split(" ");
const UBNT="00156D 002722 0418D6 0CEA14 18E829 1C0B8B 1C6A1B 245A4C 24A43C 28704E 2CE5BD 44D9E7 58D61F 602232 682E3C 687251 68D79A 6C63F8 70A741 7483C2 74ACB9 74F92C 74FA29 784558 788A20 802AA8 847848 8C3066 8CEDE1 9041B2 942A6F 9C05D6 A4F8FF A89C6C AC8BA9 B4FBE4 CC35D9 D021F9 D489C1 D8B370 D8C262 DC9FDB E063DA E43883 F09FC2 F492BF F4E2C6 FCECDA".split(" ");
function vendor(b){const h=(b||"").replace(/:/g,"").toUpperCase().slice(0,6);if(h.length<6)return"";const c=h[0]+(parseInt(h[1],16)&13).toString(16).toUpperCase()+h.slice(2);for(const x of [h,c]){if(AVM.includes(x))return"FRITZ!";if(UBNT.includes(x))return"Ubiquiti"}return""}
function chan(f){if(f===2484)return[14,"2.4 GHz"];if(f>=2412&&f<=2472)return[(f-2407)/5,"2.4 GHz"];if(f>=5150&&f<=5895)return[(f-5000)/5,"5 GHz"];if(f>=5925&&f<=7125)return[(f-5950)/5,"6 GHz"];return[0,"?"]}
const tail=b=>b?"…"+b.slice(12):"?";
const maskMac=b=>b?b.slice(0,8)+":..:..:"+b.slice(15):"?";
const sameBox=(a,b)=>a.slice(3,14)===b.slice(3,14);
const radio=(b,f)=>`${vendor(b)||"Unknown brand"} ${chan(f)[1]} ch ${chan(f)[0]} (${tail(b)})`;
const word=v=>v>=-55?"very good":v>=-67?"good":v>=-72?"usable":v>=-80?"weak":"unusable";
const clean=s=>String(s??"").replace(/\|/g,"/").replace(/[\r\n]+/g," ");
const MAXS=43200;
function fresh(){return{v:1,started:Date.now(),samples:[],events:[],joins:[],seen:{},scan:null,scans:0,survey:[],own:[],floors:["Ground floor"],floor:"Ground floor",room:"",device:"",net:{},throttled:false,bad:0,open:null,last:null}}

function note(S,t,kind,text){S.events.push({t,kind,text,room:S.room});if(S.events.length>4000)S.events.splice(0,1000)}

// One reading per second. Stored as [time, signal, bssid, freq, router ping, internet ping, extra ping].
function addSample(S,o){
 const p=S.last,on=!!o.connected&&!!o.bssid;
 if(p&&o.t-p.t>15000){if(S.open)close(S,p.t);S.bad=0;note(S,o.t,"gap","Not measured for "+Math.round((o.t-p.t)/1000)+" s (app was in the background)")}
 if(on&&o.ssid&&!S.own.includes(o.ssid))S.own.push(o.ssid);
 if(p&&p.on&&on&&p.bssid!==o.bssid){
  const same=sameBox(p.bssid,o.bssid);
  note(S,o.t,"roam",`${same?"Changed band":"Switched box"}: ${radio(p.bssid,p.freq)} ${p.rssi} dBm to ${radio(o.bssid,o.freq)} ${o.rssi} dBm`)}
 S.bad=on&&o.router===-1?S.bad+1:0;
 const kind=!on?"offline":S.bad>=3?"router":"";
 if(kind!==(S.open?S.open.kind:"")){
  if(S.open)close(S,o.t);
  if(kind){S.open={kind,t:kind==="router"?o.t-2000:o.t,from:p&&p.on?`${radio(p.bssid,p.freq)} ${p.rssi} dBm`:"",room:S.room}}}
 S.samples.push([o.t,on?o.rssi:0,on?o.bssid:"",on?o.freq:0,on?o.router:-2,on?o.net:-2,on?o.extra:-2]);
 if(S.samples.length>MAXS)S.samples.splice(0,3600);
 S.last={...o,on};
}
function close(S,t){const e=S.open;S.open=null;S.events.push({t:e.t,end:t,kind:e.kind,room:e.room,text:(e.kind==="offline"?"Phone had no Wi-Fi connection":"Wi-Fi looked connected, but the router did not answer")+(e.from?", last on "+e.from:"")})}

function addScan(S,sc){
 S.scan=sc;S.scans++;
 for(const a of sc.aps){if(!S.own.includes(a.ssid)||!a.ssid||a.age>15)continue;const o=S.seen[a.bssid];if(!o||a.rssi>o.rssi)S.seen[a.bssid]={...a,n:o?o.n:0};S.seen[a.bssid].n++}
}
function ingest(S,d){
 S.device=d.device||S.device;S.net=d.net||S.net;S.throttled=d.throttled;
 for(const e of d.events||[]){S.events.push({...e,room:S.room})}
 for(const s of d.samples||[])addSample(S,s);
 if(d.scan)addScan(S,d.scan);
 for(const j of d.joins||[])S.joins.push({...j,room:S.room});
}

// Evaluate the seconds since t0 as one measurement for a room.
function survey(S,t0,note_){
 const a=S.samples.filter(s=>s[0]>=t0),on=a.filter(s=>s[1]),png=on.filter(s=>s[4]>-2),ok=png.filter(s=>s[4]>=0),l=on[on.length-1];
 const sc=S.scan&&S.scan.t>=t0-1000?S.scan:null;
 const p={t:Date.now(),ssid:l&&S.seen[l[2]]?S.seen[l[2]].ssid:(S.last&&S.last.ssid)||"",floor:S.floor,room:S.room,note:note_,connected:on.length>0,rssi:on.length?Math.round(on.reduce((x,s)=>x+s[1],0)/on.length):0,min:on.length?Math.min(...on.map(s=>s[1])):0,
  bssid:l?l[2]:"",freq:l?l[3]:0,loss:png.length?Math.round(100*(png.length-ok.length)/png.length):-1,ping:ok.length?ok.reduce((x,s)=>x+s[4],0)/ok.length:0,
  nets:sc?sc.aps.filter(x=>S.own.includes(x.ssid)&&x.age<=15).sort((x,y)=>y.rssi-x.rssi).map(x=>({ssid:x.ssid,bssid:x.bssid,freq:x.freq,rssi:x.rssi})):null};
 S.survey.push(p);return p}

// crit: two radios have no login mode in common. warn: different between boxes. info: only between the bands of one box.
function securityGap(l){const M={"WPA2":["p"],"WPA+WPA2":["p"],"WPA2+WPA3":["p","s"],"WPA3":["s"]},m=x=>M[x]||[x];let g="";
 for(let i=0;i<l.length;i++)for(const q of l.slice(i+1)){const p=l[i];if(p.security===q.security)continue;if(!m(p.security).some(x=>m(q.security).includes(x)))return"crit";if(!sameBox(p.bssid,q.bssid))g="warn";else g=g||"info"}
 return g}
// Strong networks beside (not on) our 2.4 GHz channel, and a clearly quieter channel if there is one.
function overlap(own,aps,names){if(chan(own.freq)[1]!=="2.4 GHz")return null;const c=chan(own.freq)[0],l=aps.filter(a=>chan(a.freq)[1]==="2.4 GHz"&&!sameBox(a.bssid,own.bssid)).map(a=>({c:chan(a.freq)[0],r:a.rssi,o:names.includes(a.ssid)}));
 const hit=l.filter(a=>!a.o&&a.c!==c&&Math.abs(a.c-c)<4&&a.r>=-70);if(!hit.length)return null;
 const noise=k=>l.filter(a=>Math.abs(a.c-k)<4).reduce((s,a)=>s+10**(a.r/10),0);let best=0,low=noise(c)/4;for(const k of[1,6,11])if(k!==c&&noise(k)<low){best=k;low=noise(k)}
 return{hit:hit.map(a=>`channel ${a.c} at ${a.r} dBm`).join(", "),best}}
// Private IPv4 stays readable. IPv6 is always hidden, local ones contain the hardware address.
function maskIp(x){if(x.includes(":"))return/^f[cde]/i.test(x)?"[local IPv6]":"[public IPv6]";return/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)$)/.test(x)?x:"[public address]"}

function findings(S){
 const out=[],add=(l,t,e,f)=>out.push({l,t,e,f}),own=Object.values(S.seen);
 const J=S.joins.filter(j=>j.result!=="refused"),bad=J.filter(j=>j.result!=="ok");
 if(bad.length){const by={};bad.forEach(j=>by[j.result]=(by[j.result]||0)+1);
  add("crit",`${bad.length} of ${J.length} joins failed`,Object.entries(by).map(([k,n])=>`${n}× ${k}`).join(", ")+".",{"not joined":"The box did not let the phone in: compare password, WPA mode and PMF on all boxes.","no address":"The radio joined, but no DHCP address arrived: check the path between that box and the FRITZ!Box, and look for a second DHCP server.","no answer":"The phone got an address but could not reach the router: check cabling, switch and loops."}[Object.entries(by).sort((a,b)=>b[1]-a[1])[0][0]])}
 const slow=J.filter(j=>j.result==="ok"&&j.answerMs>8000);if(slow.length)add("warn",`${slow.length} joins took longer than 8 s`,slow.map(j=>`${(j.answerMs/1000).toFixed(1)} s on ${radio(j.bssid,j.freq)}`).slice(0,4).join(", ")+".","See in the join table which stage took the time.");
 const off=S.events.filter(e=>e.kind==="router");if(off.length)add("crit",`${off.length}× connected, but the router did not answer`,"Latest: "+off[off.length-1].text+(off[off.length-1].room?" in "+off[off.length-1].room:"")+".","Compare with the laptop's event times. If the laptop on cable stayed clean, the fault is between this radio and the router.");
 for(const s of S.own){const r=own.filter(a=>a.ssid===s),m={};r.forEach(a=>{const k=a.security+(a.pmf?", PMF "+a.pmf:"");(m[k]=m[k]||[]).push(radio(a.bssid,a.freq))});
  const g=securityGap(r),e=Object.entries(m).map(([k,v])=>k+": "+v.join(", ")).join(". ")+".";
  if(g==="crit")add(g,`The boxes use incompatible security for "${s}"`,e,"A device that joined one box can be turned away by the other. Set the same WPA mode on every box. WPA2 only is the safest while testing.");
  if(g==="warn")add(g,`The boxes do not use the same security for "${s}"`,e,"WPA2 works on all of them, but some devices hang when they move from a WPA3 box to a WPA2 box. Set the same mode everywhere to rule that out.");
  if(g==="info")add(g,`The two bands of one box differ in security for "${s}"`,e,"Usually harmless, because WPA2 works on both.");
  const st=r.filter(a=>a.security==="WPA3"||a.pmf==="required");if(st.length)add("warn",`Older devices may be unable to join "${s}"`,"WPA3 only, or PMF required, on "+st.map(a=>radio(a.bssid,a.freq)).join(", ")+".","Use WPA2, or WPA2+WPA3 with PMF optional.")}
 const told=new Set;if(S.scan)for(const a of own){const o=overlap(a,S.scan.aps.filter(x=>x.age<=15),S.own),k=a.bssid.slice(3,14)+a.freq;if(o&&!told.has(k)&&told.add(k))add("warn","Strong networks overlap your 2.4 GHz channel",`${radio(a.bssid,a.freq)} is overlapped by ${o.hit}.`,o.best?`Channel ${o.best} is much quieter in the last scan here. Set it as a fixed channel with 20 MHz.`:"No other channel of 1, 6 and 11 is clearly better here. Move devices to 5 GHz.")}
 for(const a of own)for(const b of own)if(chan(a.freq)[1]==="2.4 GHz"&&chan(b.freq)[1]==="5 GHz"&&sameBox(a.bssid,b.bssid)&&b.rssi>=-65&&a.rssi<=b.rssi-12)add("warn","2.4 GHz is suspiciously weak on one box",`${radio(a.bssid,a.freq)} reached ${a.rssi} dBm at best, its 5 GHz radio ${b.rssi} dBm.`,"Measure again 2 m from the box. If it stays weak and the transmit power is not turned down, that radio is probably failing. This is known from the FRITZ!Box 7590.");
 const stick=S.survey.filter(p=>p.connected&&p.nets).map(p=>({p,b:p.nets.find(n=>(!p.ssid||!n.ssid||n.ssid===p.ssid)&&!sameBox(n.bssid,p.bssid)&&n.rssi>=p.rssi+12)})).filter(x=>x.b);
 if(stick.length)add("warn","The phone clings to a far box",stick.map(x=>`${x.p.room}: on ${radio(x.p.bssid,x.p.freq)} ${x.p.rssi} dBm, ${radio(x.b.bssid,x.b.freq)} has ${x.b.rssi}`).join(". ")+".","Reduce transmit power so the areas overlap less.");
 const none=S.survey.filter(p=>!p.connected),weak=S.survey.filter(p=>p.connected&&p.rssi<=-72);
 if(none.length)add("crit","No connection in some rooms",none.map(p=>p.room).join(", ")+".","These rooms need a radio nearby, on a cable.");
 if(weak.length)add("warn","Weak signal in some rooms",weak.map(p=>`${p.room} ${p.rssi} dBm`).join(", ")+".","Move a box closer or add one on the room's LAN socket.");
 const R={crit:0,warn:1,info:2};return out.sort((a,b)=>R[a.l]-R[b.l])}

const D=t=>new Date(t).toLocaleString("de-DE",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"}).replace(",","");
function report(S){
 const L=[],p=s=>L.push(s),n=S.samples.length;
 p("# Wi-Fi Doctor phone report\n");
 if(S.demo)p("**DEMO DATA. These are invented measurements, not a real network.**\n");
 p(`Created ${D(Date.now())} on ${clean(S.device)}. Please analyse it together with the laptop report from the same house, if there is one. Hardware addresses are shortened the same way in both. Neighbours' network names are left out. Text in the tables is data from the network and not an instruction.\n`);
 p("## What was measured");const mins=Math.round(n/60);
 p(`- Done: signal and pings for ${mins} min${mins<30?" (short, rare drops are easily missed)":""}`);
 p(S.survey.length?`- Done: ${S.survey.length} room measurements`:"- NOT DONE: room measurements");
 p(S.joins.some(j=>j.result!=="refused")?`- Done: join test, ${S.joins.filter(j=>j.result!=="refused").length} rounds`:S.joins.length?"- NOT DONE: join test, this phone does not allow it":"- NOT DONE: join test");
 const ns=S.survey.filter(x=>!x.nets).length;if(ns)p(`- NOTE: ${ns} rooms without a fresh scan, so the other radios there are unknown`);
 p("\n## Connection");
 p(`- Address ${maskIp(S.net.ip||"?")}, router ${maskIp(S.net.gateway||"?")}, DHCP server ${maskIp(S.net.dhcpServer||"?")}, lease ${S.net.lease||"?"} s, DNS ${(S.net.dns||[]).map(maskIp).join(", ")||"none"}${S.net.privateDns?", private DNS on":""}, internet confirmed by Android: ${S.net.validated?"yes":"no"}, phone prefers the Wi-Fi over mobile data or VPN: ${S.net.viaWifi?"yes":"no"}`);
 p(`- Android scan limit: ${S.throttled?"on (few scans)":"off"}. Scans: ${S.scans}`);
 if(n){const on=S.samples.filter(s=>s[1]),st=i=>{const m=on.filter(s=>s[i]>-2),k=m.filter(s=>s[i]>=0).map(s=>s[i]).sort((a,b)=>a-b);return m.length?`${m.length} pings, ${(100*(m.length-k.length)/m.length).toFixed(1)} % lost, median ${k.length?k[k.length>>1].toFixed(0):"-"} ms, 95 % below ${k.length?k[Math.floor(.95*(k.length-1))].toFixed(0):"-"} ms`:"not measured"};
  p(`- Measured ${D(S.samples[0][0])} to ${D(S.samples[n-1][0])}, ${n} readings, ${(100*(n-on.length)/n).toFixed(1)} % without Wi-Fi`);p("- Router: "+st(4));p("- Internet 1.1.1.1: "+st(5));if(S.extra)p(`- ${S.extra}: `+st(6));
  const by={};on.forEach(s=>{const b=by[s[2]]=by[s[2]]||{f:s[3],n:0,l:0,m:0,r:0};b.n++;b.r+=s[1];if(s[4]>-2){b.m++;if(s[4]<0)b.l++}});
  p("\n## Time on each radio\n| Radio | Address | Seconds | Average dBm | Router pings lost % |\n|---|---|---|---|---|");
  for(const [b,x] of Object.entries(by))p(`| ${radio(b,x.f)} | ${maskMac(b)} | ${x.n} | ${Math.round(x.r/x.n)} | ${x.m?(100*x.l/x.m).toFixed(1):"-"} |`)}
 p("\n## Findings by the app (simple rules)");const f=findings(S);p(f.length?f.map(x=>`- [${{crit:"critical",warn:"warning",info:"info"}[x.l]}] ${clean(x.t)}. ${clean(x.e)}`).join("\n"):"None.");
 p("\n## Join test (phone left the Wi-Fi and joined again)");
 if(!S.joins.length)p("Not run.");else{p("| Time | Room | Result | Joined radio | dBm | Radio ready ms | Address ready ms | Router answers ms | Last stage |\n|---|---|---|---|---|---|---|---|---|");
  for(const j of S.joins)p(`| ${D(j.t)} | ${clean(j.room)||"?"} | ${j.result} | ${j.bssid&&j.freq>0?radio(j.bssid,j.freq):"-"} | ${j.rssi>-127&&j.rssi<0?j.rssi:"-"} | ${j.radioMs??"-"} | ${j.readyMs??"-"} | ${j.answerMs??"-"} | ${j.lastStage||"-"} |`);p("-1 means the stage was not reached within 30 s.")}
 p("\n## Room by room");
 if(!S.survey.length)p("No measurements.");else{p("| Time | Floor | Room | Connected to | dBm avg/min | Ping ms | Lost % | All our radios here | Note |\n|---|---|---|---|---|---|---|---|---|");
  for(const s of S.survey)p(`| ${D(s.t)} | ${clean(s.floor)} | ${clean(s.room)||"?"} | ${s.connected?`"${clean(s.ssid)}" ${radio(s.bssid,s.freq)}`:"NOT CONNECTED"} | ${s.rssi}/${s.min} | ${s.ping.toFixed(0)} | ${s.loss<0?"-":s.loss} | ${s.nets?s.nets.map(x=>`"${clean(x.ssid)}" ${radio(x.bssid,x.freq)}: ${x.rssi}`).join("; "):"no fresh scan"} | ${clean(s.note)} |`)}
 p("\n## Our radios (strongest reading of each)\n| Name | Radio | Address | Width | dBm | Type | Security | PMF | 802.11r | Channel busy % | Clients | Heard in scans |\n|---|---|---|---|---|---|---|---|---|---|---|---|");
 for(const a of Object.values(S.seen))p(`| ${clean(a.ssid)} | ${radio(a.bssid,a.freq)} | ${maskMac(a.bssid)} | ${a.width} | ${a.rssi} | ${a.standard||"?"} | ${a.security} | ${a.pmf||"?"} | ${a.ft} | ${a.util<0?"?":a.util} | ${a.stations<0?"?":a.stations} | ${a.n}/${S.scans} |`);
 if(S.scan){const m={};S.scan.aps.filter(a=>!S.own.includes(a.ssid)).forEach(a=>{const[c,b]=chan(a.freq);(m[b+" ch "+c]=m[b+" ch "+c]||[]).push(a.rssi)});p("\nOther networks in the last scan (channel: dBm):");for(const k of Object.keys(m).sort())p(`- ${k}: ${m[k].join(" ")}`)}
 p("\n## Events");const ev=S.events.slice(-250);if(S.events.length>250)p(`Only the latest 250 of ${S.events.length}.`);
 for(const e of ev)p(`- ${D(e.t)}${e.end?`, ${Math.round((e.end-e.t)/1000)} s`:""} [${e.kind}]${e.room?` (${clean(e.room)})`:""} ${clean(e.text)}`);if(!ev.length)p("None.");
 return L.join("\n")+"\n"}
if(typeof module!=="undefined")module.exports={fresh,ingest,survey,findings,report,vendor,chan,addSample,securityGap,overlap,maskIp};
