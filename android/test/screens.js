// Runs the page in Chrome with a made-up phone behind it.
const {chromium}=require('playwright'),path=require('path');
const fake=()=>{const U5="f4:92:bf:00:00:11",U2="f4:92:bf:00:00:10",F5="b4:fc:7d:00:00:20",F2="b4:fc:7d:00:00:21";let k=0,scan=1,run=0,log=[];
 const ap=(ssid,bssid,freq,rssi,security)=>({ssid,bssid,freq,rssi:rssi+Math.round(Math.random()*3),security,pmf:"optional",width:freq>5000?80:20,util:31,stations:6,standard:"Wi-Fi 6",ft:false,age:1});
 window.LOG=log;window.Phone={load:()=>localStorage.x||"",save:s=>{localStorage.x=s;return true},scan(){scan=1;log.push("scan");return true},setExtraTarget(){},open:w=>log.push("open "+w),copy:t=>{window.COPIED=t},share:t=>{window.SHARED=t},stopJoinTest(){run=0},joinTest(n){run=n;return""},
 poll(){k++;const b=k%60<30?[U5,5500,-66]:[F5,5180,-52],o={permission:window.PERM!==false,locationOn:true,wifiOn:true,wifiUp:true,throttled:!!window.THR,device:"Test phone, Android 15",join:run?"Round 1 of "+run:"",events:k===3?[{t:Date.now(),kind:"state",text:"Network: OBTAINING_IPADDR"}]:[],joins:[],net:{ip:"192.168.178.50",gateway:"192.168.178.1",dhcpServer:"192.168.178.1",lease:864000,dns:["192.168.178.1"],validated:true,viaWifi:true},
  samples:[{t:Date.now(),connected:true,ssid:"Home",bssid:b[0],freq:b[1],rssi:b[2]-k%4,speed:400,tx:400,rx:380,router:4,net:15,extra:-2}]};
  if(run&&k%2){run--;o.joins=[{t:Date.now(),round:1,result:run%2?"ok":"no address",bssid:U5,freq:5500,rssi:-66,radioMs:600,readyMs:run%2?1500:-1,answerMs:run%2?1600:-1,lastStage:"COMPLETED"}]}
  if(scan){scan=0;o.scan={t:Date.now(),fresh:true,aps:[ap("Home",U5,5500,-66,"WPA2"),ap("Home",U2,2437,-60,"WPA2"),ap("Home",F5,5180,-52,"WPA2+WPA3"),ap("Home",F2,2437,-49,"WPA2+WPA3"),ap("Next <b>door",'02:00:00:00:00:05',2412,-71,"WPA2")]}}
  return JSON.stringify(o)}}};
(async()=>{const b=await chromium.launch({channel:'chrome',args:['--no-sandbox']}),p=await b.newPage({viewport:{width:390,height:800}}),errs=[];
p.on('pageerror',e=>errs.push(e.message));p.on('console',m=>m.type()==='error'&&errs.push(m.text()));await p.addInitScript(fake);
await p.goto('file://'+path.resolve(__dirname,'../assets/index.html'));await p.waitForTimeout(4200);const shot=n=>p.screenshot({path:`/tmp/p-${n}.png`,fullPage:true}),go=t=>p.click(`[data-t=${t}]`);
await shot('live');await go('rooms');await p.fill('#room','Office');await p.click('#bM');await p.waitForFunction(()=>/Saved/.test(document.querySelector('#mMsg').textContent),null,{timeout:20000});await p.click('#bBad');await shot('rooms');
await go('join');await p.selectOption('#rounds','3');await p.click('#bJ');await p.waitForTimeout(7500);await shot('join');await go('nets');await shot('nets');await go('rep');await p.click('#bC');await p.click('#bV');await p.waitForTimeout(300);await shot('rep');
const c=await p.evaluate(()=>COPIED);console.log(c.length,c.includes('Office'),!c.includes('door'),await p.evaluate(()=>document.documentElement.scrollWidth));require('fs').writeFileSync('/tmp/phone.md',c);
await p.evaluate(()=>{saveNow();});await p.reload();await p.waitForTimeout(300);await go('rooms');console.log('restored',(await p.textContent('#sv')).includes('Office'));
await p.evaluate(()=>{PERM=false;THR=true});await p.waitForTimeout(1300);await p.click('#warn button');console.log(await p.evaluate(()=>LOG.filter(x=>/open/.test(x))),'errors',errs);await b.close()})()
