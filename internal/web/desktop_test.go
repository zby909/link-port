package web

import (
	"bytes"
	"os/exec"
	"testing"
)

// Exercise the shipped script with controlled fetch completions. Node is
// optional for Go-only environments and never part of the application build.
func TestDesktopSessionRotationAndPublisherActions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	const scenario = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const [qrSource, source] = require('node:fs').readFileSync(0, 'utf8').split('\0');
function element(tagName) {
  return { tagName, children: [], attributes: {}, classList: { toggle() {} }, reset() {},
    querySelector: () => null, querySelectorAll: () => [],
    setAttribute(name,value) { this.attributes[name]=String(value); },
    getAttribute(name) { return this.attributes[name] ?? null; },
    appendChild(node) { this.children.push(node); return node; },
    append(...nodes) { this.children.push(...nodes); }, replaceChildren(...nodes) { this.children = nodes; } };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const expired = {code:'DESK_SESSION_EXPIRED'};
const nodes = e => [e, ...e.children.flatMap(nodes)];
async function exercise(hostname) {
  const elements = new Map();
  const get = id => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); };
  let secret = 'old', confirmed = 0, svgCount = 0;
  const requests = [], copied = [], intervals = [];
  const ctx = vm.createContext({
    navigator: { clipboard: { writeText:async text=>{ copied.push(text); } } },
    document: { body: element(), getElementById:get, createElement:element, querySelector:get, querySelectorAll:()=>[],
      createElementNS(namespaceURI, tag) {
        if (tag==='svg') svgCount++;
        return Object.assign(element(tag), {namespaceURI});
      } },
    FormData: class { *[Symbol.iterator]() { yield ['bindPort',get('connectBindPort').value]; } },
    location: { hostname, search:'', origin:'https://'+hostname }, URL, URLSearchParams, TextEncoder,
    sessionStorage: { getItem:()=>secret, setItem:(key,v)=>{ secret=v }, removeItem:()=>{ secret='' } },
    setInterval(fn){intervals.push(fn)},clearInterval(){},setTimeout(){},clearTimeout(){},confirm(){confirmed++;return false},
    fetch: (path, opts) => new Promise(resolve => requests.push({ path, opts,
      reply: (status, data) => resolve({ok:status===200, status, json:async()=>data}) })),
  });
  ctx.window = ctx;
  const run = code => vm.runInContext(code, ctx);
  const find = label => nodes(get('list')).find(e=>e.textContent===label);
  run(qrSource);
  run(source);
  const dialog = get('dialog');
  dialog.showModal = () => { dialog.open=true; };
  dialog.close = () => { dialog.open=false; dialog.onclose(); };
  const root = 'https://lp-alice-docs.example.com/';
  const web = {id:'docs',alias:'docs',owner:'alice',shared:true,protocol:'http',port:8080,url:root};
  const webState = {me:{name:'alice'},services:[web]};
  const db = {id:'db',alias:'reports',owner:'bob',shared:true,protocol:'tcp',port:5433,online:true};
  const submitTcp = () => get('connectTcp').onsubmit({preventDefault(){}});
  function scan() {
    const before = svgCount;
    assert.ok(find('扫码'));
    find('扫码').onclick();
    assert.ok(dialog.open && !get('qrView').hidden && get('diagnoseView').hidden);
    assert.equal(get('qrTitle').textContent,web.alias);
    assert.equal(get('qrUrl').textContent,root);
    assert.equal(get('copyQrUrl').disabled,false);
    assert.equal(svgCount,before+1);
    assert.equal(get('qrBox').children.length,1);
    const svg = get('qrBox').children[0];
    assert.equal(svg.namespaceURI,'http://www.w3.org/2000/svg');
    assert.ok(svg.tagName==='svg' && svg.children.length>0);
    return svg;
  }
  function assertQrCleared() {
    assert.ok(get('qrView').hidden && get('copyQrUrl').disabled);
    assert.equal(get('qrBox').children.length,0);
    assert.equal(get('qrTitle').textContent,'');
    assert.equal(get('qrUrl').textContent,'');
  }
  if (hostname!=='127.0.0.1') {
    // Shared Web services also support scanning on the public portal.
    const boot = requests.shift();
    assert.equal(boot.path,'/api/state');
    boot.reply(200,{me:{name:'bob'},services:[web,db]});
    await tick();
    get('tabs').children.find(e=>e.textContent.startsWith('远程 TCP 接入')).onclick();
    assert.ok(find('reports'));
    assert.equal(find('建立本地映射'),undefined);
    await submitTcp();
    assert.equal(requests.length,0);
    get('tabs').children.find(e=>e.textContent.startsWith('团队共享')).onclick();
    assert.equal(svgCount,0);
    scan();
    await get('copyQrUrl').onclick();
    assert.deepEqual(copied,[root]);
    const leaving = get('logout').onclick();
    assertQrCleared();
    assert.equal(dialog.open,false);
    const signout = requests.shift();
    assert.equal(signout.path,'/api/logout');
    signout.reply(200,{});
    await leaving;
    assert.equal(requests.length,0);
    return;
  }
  // Bootstrap requested /local. An additional poll completes after rotation.
  const early = requests.shift();
  const late = run('api("local").catch(() => {})');
  const lateRequest = requests.shift();
  const logout = get('logout').onclick();
  const rotate = requests.shift();
  assert.equal(rotate.path,'/api/logout');
  early.reply(403, expired);
  await tick();
  assert.equal(run('disposed'),false);
  assert.equal(requests.length,0);
  rotate.reply(200,{token:'new'});
  await tick();
  const refreshed = requests.shift();
  assert.equal(refreshed.opts.headers['X-Desk'],'new');
  refreshed.reply(200,{});
  await logout;
  lateRequest.reply(403,expired);
  await late;
  assert.equal(run('disposed'),false);
  assert.equal(secret,'new');
  assert.equal(get('welcome').hidden,false);
  const svc = {id:'svc', alias:'web',owner:'alice',port:8080,active:true,publisherDeviceId:'remote',publisherDeviceName:'Office'};
  const local = {deviceId:'local',deviceBound:true,pubs:{svc:{running:true}},bindingWarning:'temporary login'};
  ctx.show({me:{name:'alice'},services:[svc]},local);
  assert.ok(find('由 Office 发布'));
  assert.equal(find('诊断'),undefined);
  assert.equal(find('加入后台自启'),undefined);
  assert.match(get('deskBarInfo').textContent,/temporary login/);
  await find('停止').onclick();
  assert.equal(confirmed,1);
  assert.equal(requests.length,0);
  svc.publisherDeviceId='local';
  ctx.show({me:{name:'alice'},services:[svc]},local);
  assert.ok(find('本机发布') && find('加入后台自启'));
  const own = {me:{name:'alice'},services:[svc]};
  const result = get('diagnoseResult');
  const resultText = () => nodes(result).map(n=>n.textContent).join(' ');
  const warning = '请先启动本机应用，LinkPort 将自动重新检测';
  const pub = local.pubs.svc;
  for (const [state,label,cls] of [
    ['checking','检测中','idle'],['reachable','端口可达',''],
    ['refused','端口未监听','warn'],['unreachable','目标暂不可达','warn'],
  ]) {
    pub.target={state};
    ctx.show(own,local);
    assert.equal(find(label).className,cls?'tag '+cls:'tag');
    assert.equal(Boolean(find(warning)),cls==='warn');
  }
  const details = {authenticated:true,deviceBound:true,autoStart:true,running:true,online:true,
    startedAt:1000,lastHeartbeatAt:1050,heartbeatObserved:true,heartbeatOnline:false,
    phase:'运行中',port:8080,protocol:'http',target:{state:'reachable',latencyMs:4,checkedAt:1051},
    advice:'请等待心跳',summaryText:'LinkPort 脱敏摘要'};
  const open = find('诊断').onclick();
  const first = requests.shift();
  assert.equal(first.path,'/api/diagnose');
  assert.deepEqual(JSON.parse(first.opts.body),{id:'svc'});
  assert.equal(first.opts.headers['X-Desk'],'new');
  assert.ok(dialog.open && !get('diagnoseView').hidden && get('diagnoseRetry').disabled);
  await get('diagnoseRetry').onclick();
  for (const fn of intervals) fn();
  assert.equal(requests.length,0);
  first.reply(200,details);
  await open;
  for (const word of ['控制台认证','隧道状态','心跳状态','离线','127.0.0.1:8080','4 ms','检测时间','请等待心跳']) {
    assert.ok(resultText().includes(word),word);
  }
  const beforeRefresh = resultText();
  ctx.show(own,local);
  assert.ok(dialog.open && resultText()===beforeRefresh);
  await get('diagnoseCopy').onclick();
  assert.deepEqual(copied,[details.summaryText]);
  const retry = get('diagnoseRetry').onclick();
  assert.ok(get('diagnoseCopy').disabled);
  requests.shift().reply(409,{error:'映射端口冲突'});
  await retry;
  assert.match(resultText(),/映射端口冲突/);
  assert.ok(get('diagnoseCopy').disabled && !get('diagnoseRetry').disabled);
  const delayed = get('diagnoseRetry').onclick();
  const stale = requests.shift();
  get('close').onclick();
  assert.ok(!dialog.open && get('diagnoseView').hidden && run('diagnosis===null'));
  assert.equal(result.children.length,0);
  const fresh = find('诊断').onclick();
  requests.shift().reply(200,{...details,summaryText:'新结果',advice:'新建议'});
  await fresh;
  stale.reply(200,details);
  await delayed;
  assert.match(resultText(),/新建议/);
  await get('diagnoseCopy').onclick();
  assert.deepEqual(copied,[details.summaryText,'新结果']);
  ctx.show({me:{name:'bob'},services:[]},{user:'bob'});
  assert.ok(!dialog.open && run('diagnosis===null') && result.children.length===0);
  ctx.show({...own,services:[{...svc,protocol:'tcp'}]},local);
  assert.ok(find('诊断') && !find(warning) && !find('目标暂不可达'));
  svc.active=false;
  local.pubs.svc.running=false;
  for (const enabled of [false,true]) {
    local.pubs.svc.autoStart=enabled;
    ctx.show({me:{name:'alice'},services:[svc]},local);
    assert.equal(Boolean(find('诊断')),enabled);
    const start = find(enabled?'启动发布':'启动发布（仅本次）').onclick();
    const call = requests.shift();
    assert.equal(JSON.parse(call.opts.body).autoStart,enabled);
    call.reply(409,{error:'test'});
    await start;
  }
  ctx.show({...own,services:[{...svc,active:true,publisherDeviceId:''}]},local);
  assert.equal(find('诊断'),undefined);
  ctx.show(own,{...local,user:'bob'});
  assert.equal(find('诊断'),undefined);
  ctx.show(own,{...local,deviceBound:false});
  const logoutPending = find('诊断').onclick();
  const pendingCheck = requests.shift();
  const logoutAgain = get('logout').onclick();
  assert.ok(!dialog.open && run('diagnosis===null'));
  pendingCheck.reply(200,details);
  await logoutPending;
  assert.equal(result.children.length,0);
  requests.shift().reply(200,{token:'updated'});
  await tick();
  requests.shift().reply(200,{});
  await logoutAgain;

  // Invalid addresses and TCP rows never offer a QR action. Rendering is lazy.
  for (const url of ['', 'not a URL', 'javascript:void(0)', root+'path', root+'?q=1', root+'#part']) {
    ctx.show({...webState,services:[{...web,url}]},local);
    assert.equal(find('扫码'),undefined,url);
  }
  ctx.show({...webState,services:[{...web,protocol:'tcp'}]},local);
  assert.equal(find('扫码'),undefined);
  ctx.show(webState,local);
  assert.equal(svgCount,0);

  // A poll started before the click may finish while the QR dialog is open.
  const polling = run('reload()');
  const pollLocal = requests.shift();
  assert.equal(pollLocal.path,'/api/local');
  const firstSvg = scan();
  for (const fn of intervals) fn();
  assert.equal(requests.length,0);
  pollLocal.reply(200,local);
  await tick();
  const pollState = requests.shift();
  assert.equal(pollState.path,'/api/state');
  pollState.reply(200,{...webState,services:[{...web,online:true}]});
  await polling;
  assert.equal(requests.length,0);
  assert.ok(dialog.open && !get('qrView').hidden);
  assert.equal(get('qrBox').children[0],firstSvg);
  assert.equal(svgCount,1);
  await get('copyQrUrl').onclick();
  assert.equal(copied[copied.length-1],root);
  get('close').onclick();
  assertQrCleared();
  const count = copied.length;
  await get('copyQrUrl').onclick();
  assert.equal(copied.length,count);
  assert.notEqual(scan(),firstSvg);
  dialog.close();
  assertQrCleared();
  scan();
  get('changePwd').onclick();
  assertQrCleared();
  assert.ok(dialog.open && !get('passwordForm').hidden);
  get('close').onclick();
  scan();
  ctx.show({me:{name:'bob'},services:[]},{user:'bob'});
  assertQrCleared();
  assert.equal(dialog.open,false);

  async function replyTcpRefresh(localData, serviceData) {
    await tick();
    const snapshot = requests.shift();
    assert.equal(snapshot.path,'/api/local');
    snapshot.reply(200,localData);
    await tick();
    const update = requests.shift();
    assert.equal(update.path,'/api/state');
    update.reply(200,serviceData);
  }

  // Review a changed TCP target without silently restoring the mapping.
  const visitor = {deviceBound:true,visitors:{db:{needsApproval:true,autoStart:true}}};
  const state = {me:{name:'alice'},services:[db]};
  ctx.show(state,visitor);
  const tcpTab = get('tabs').children.find(e=>e.textContent.startsWith('远程 TCP 接入'));
  assert.ok(tcpTab);
  tcpTab.onclick();
  assert.ok(find('配置变更待确认'));
  assert.equal(find('自动恢复'),undefined);
  assert.equal(find('建立本地映射'),undefined);
  const review = find('核对并重新建立映射');
  assert.ok(review && !review.disabled);
  const reviewing = review.onclick();
  await tick();
  assert.equal(dialog.open,true);
  assert.equal(get('connectTcp').hidden,false);
  assert.match(get('connectSummary').textContent,/@bob \/ reports（127\.0\.0\.1:5433）/);
  assert.equal(get('connectAutoStart').checked,false);
  get('close').onclick();

  // Only the button's normal refresh should run. The same online service is now WEB.
  await replyTcpRefresh(visitor,{...state,services:[{...db,protocol:'http'}]});
  await reviewing;
  assert.equal(requests.length,0);
  assert.ok(find('reports') && find('已改为 WEB'));
  assert.ok(find('配置变更待确认'));
  assert.equal(find('核对并重新建立映射'),undefined);
  assert.equal(find('建立本地映射'),undefined);

  // A refresh changes the original service object after the target was displayed.
  db.ownerHandle='team';
  ctx.show(state,{deviceBound:true});
  const opening = find('建立本地映射').onclick();
  const displayed = get('connectSummary').textContent;
  assert.match(displayed,/@team \/ reports（127\.0\.0\.1:5433）/);
  db.port=6433;
  db.controlRevision=7;
  await replyTcpRefresh({deviceBound:true},state);
  await opening;
  assert.equal(get('connectSummary').textContent,displayed);
  get('connectBindPort').value='15433';
  get('connectBindPort').oninput();
  get('connectAutoStart').checked=true;
  const submitting = submitTcp();
  const connect = requests.shift();
  assert.equal(connect.path,'/api/connect');
  assert.equal(connect.opts.method,'POST');
  assert.deepEqual(JSON.parse(connect.opts.body),{
    id:'db',bindPort:15433,autoStart:true,expectedOwner:'bob',expectedPort:5433,
    expectedProtocol:'tcp',expectedControlRevision:0,
  });
  connect.reply(409,{code:'CONFIG_CHANGED'});
  await replyTcpRefresh(visitor,state);
  await submitting;
  assert.match(get('toast').textContent,/刷新.*重新确认/);
  assert.ok(!dialog.open && get('connectTcp').hidden && run('connectingService===null'));
  assert.equal(get('connectSummary').textContent,'');
  assert.equal(requests.length,0);

  // Only a fresh, explicit confirmation may submit the new target.
  const rechecking = find('核对并重新建立映射').onclick();
  await replyTcpRefresh(visitor,state);
  await rechecking;
  assert.ok(dialog.open && !get('connectTcp').hidden);
  assert.match(get('connectSummary').textContent,/127\.0\.0\.1:6433/);
  assert.equal(get('connectBindPort').value,'');
  assert.equal(get('connectAutoStart').checked,false);
  assert.equal(requests.length,0);
  const confirmedConnect = submitTcp();
  const confirmedRequest = requests.shift();
  assert.equal(confirmedRequest.path,'/api/connect');
  assert.deepEqual(JSON.parse(confirmedRequest.opts.body),{
    id:'db',bindPort:0,autoStart:false,expectedOwner:'bob',expectedPort:6433,
    expectedProtocol:'tcp',expectedControlRevision:7,
  });
  const bindAddr = '127.0.0.1:16433';
  confirmedRequest.reply(200,{bindAddr});
  await replyTcpRefresh({deviceBound:true,visitors:{db:{running:true,online:true,bindAddr}}},state);
  await confirmedConnect;
  assert.ok(!dialog.open && find('已映射 '+bindAddr));
  assert.equal(requests.length,0);

  ctx.show(webState,local);
  get('tabs').children.find(e=>e.textContent.startsWith('我的服务')).onclick();
  scan();
  const refresh = run('reload()');
  requests.shift().reply(403,expired);
  await refresh;
  assertQrCleared();
  assert.equal(secret,'');
  assert.equal(run('disposed'),true);
  assert.match(ctx.document.body.textContent,/重新打开/);
  assert.equal(requests.length,0);
}
(async()=>{
  await exercise('127.0.0.1');
  await exercise('portal.example.com');
  console.log('completed');
})().catch(err=>{console.error(err);process.exitCode=1});
`
	cmd := exec.CommandContext(t.Context(), node, "-e", scenario)
	// Run the two deferred scripts separately, in the same order as index.html.
	cmd.Stdin = bytes.NewReader(bytes.Join([][]byte{
		renderTemplateAsset("ui/qr.js"),
		renderTemplateAsset("ui/app.js"),
	}, []byte{0}))
	if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("completed")) {
		t.Fatalf("desktop UI: %v\n%s", err, out)
	}
}
