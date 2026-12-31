// Cloudflare Worker: KV short link subscription + access token protection
// Requires:
// - KV namespace binding: SUB_STORE
// - Secret/Variable: SUB_ACCESS_TOKEN
// Optional:
// - Secret/Variable: SUB_LINK_SECRET (legacy long-token compatibility)

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'content-type',
    },
  });
}

function text(body, status = 200, contentType = 'text/plain; charset=utf-8') {
  return new Response(body, {
    status,
    headers: {
      'content-type': contentType,
      'access-control-allow-origin': '*',
    },
  });
}

function b64EncodeUtf8(str) {
  return btoa(unescape(encodeURIComponent(str)));
}

function b64DecodeUtf8(str) {
  return decodeURIComponent(escape(atob(str)));
}

function escapeYaml(str = '') {
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, ' ');
}

function parsePreferredEndpoints(input) {
  return String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [raw, remark = ''] = line.split('#');
      const value = raw.trim();
      const hashRemark = remark.trim();
      const match = value.match(/^(.*?)(?::(\d+))?$/);
      return {
        server: match?.[1] || value,
        port: match?.[2] ? Number(match[2]) : undefined,
        remark: hashRemark,
      };
    });
}

function parseVmess(link) {
  const raw = link.slice('vmess://'.length).trim();
  const obj = JSON.parse(b64DecodeUtf8(raw));
  return {
    type: 'vmess',
    name: obj.ps || 'vmess',
    server: obj.add,
    port: Number(obj.port || 443),
    uuid: obj.id,
    cipher: obj.scy || 'auto',
    network: obj.net || 'ws',
    tls: obj.tls === 'tls',
    host: obj.host || '',
    path: obj.path || '/',
    sni: obj.sni || obj.host || '',
    alpn: obj.alpn || '',
    fp: obj.fp || '',
  };
}

function parseUrlLike(link, type) {
  const u = new URL(link);
  return {
    type,
    name: decodeURIComponent(u.hash.replace(/^#/, '')) || type,
    server: u.hostname,
    port: Number(u.port || 443),
    password: type === 'trojan' ? decodeURIComponent(u.username) : undefined,
    uuid: type === 'vless' ? decodeURIComponent(u.username) : undefined,
    network: u.searchParams.get('type') || 'tcp',
    tls: (u.searchParams.get('security') || '').toLowerCase() === 'tls',
    host: u.searchParams.get('host') || u.searchParams.get('sni') || '',
    path: u.searchParams.get('path') || '/',
    sni: u.searchParams.get('sni') || u.searchParams.get('host') || '',
    fp: u.searchParams.get('fp') || '',
    alpn: u.searchParams.get('alpn') || '',
    flow: u.searchParams.get('flow') || '',
  };
}

function parseRawLinks(input) {
  const lines = String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const result = [];
  for (const line of lines) {
    if (line.startsWith('vmess://')) {
      result.push(parseVmess(line));
      continue;
    }
    if (line.startsWith('vless://')) {
      result.push(parseUrlLike(line, 'vless'));
      continue;
    }
    if (line.startsWith('trojan://')) {
      result.push(parseUrlLike(line, 'trojan'));
      continue;
    }
    try {
      const decoded = b64DecodeUtf8(line);
      if (/^(vmess|vless|trojan):\/\//m.test(decoded)) {
        result.push(...parseRawLinks(decoded));
      }
    } catch {}
  }
  return result;
}

function buildNodes(baseNodes, preferredEndpoints, options = {}) {
  const output = [];
  const prefix = (options.namePrefix || '').trim();
  let counter = 0;
  for (const node of baseNodes) {
    for (const ep of preferredEndpoints) {
      counter += 1;
      const nameParts = [];
      if (node.name) nameParts.push(node.name);
      if (prefix) nameParts.push(prefix);
      if (ep.remark) nameParts.push(ep.remark);
      else nameParts.push(String(counter));
      output.push({
        ...node,
        name: nameParts.join(' | '),
        server: ep.server,
        port: ep.port || node.port,
        host: options.keepOriginalHost ? node.host : '',
        sni: options.keepOriginalHost ? node.sni : '',
      });
    }
  }
  return output;
}

function encodeVmess(node) {
  const obj = {
    v: '2',
    ps: node.name,
    add: node.server,
    port: String(node.port),
    id: node.uuid,
    aid: '0',
    scy: node.cipher || 'auto',
    net: node.network || 'ws',
    type: 'none',
    host: node.host || '',
    path: node.path || '/',
    tls: node.tls ? 'tls' : '',
    sni: node.sni || '',
    alpn: node.alpn || '',
    fp: node.fp || '',
  };
  return 'vmess://' + b64EncodeUtf8(JSON.stringify(obj));
}

function encodeVless(node) {
  const url = new URL(`vless://${encodeURIComponent(node.uuid)}@${node.server}:${node.port}`);
  url.searchParams.set('type', node.network || 'ws');
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  if (node.flow) url.searchParams.set('flow', node.flow);
  url.hash = node.name;
  return url.toString();
}

function encodeTrojan(node) {
  const url = new URL(`trojan://${encodeURIComponent(node.password)}@${node.server}:${node.port}`);
  if (node.network) url.searchParams.set('type', node.network);
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  url.hash = node.name;
  return url.toString();
}

function renderRaw(nodes) {
  const lines = nodes
    .map((node) => {
      if (node.type === 'vmess') return encodeVmess(node);
      if (node.type === 'vless') return encodeVless(node);
      if (node.type === 'trojan') return encodeTrojan(node);
      return '';
    })
    .filter(Boolean);
  return b64EncodeUtf8(lines.join('\n'));
}

// 677 条分流规则（来自用户 cdn.yaml：节点选择 180 / DIRECT 448 / REJECT 27，MATCH 垫底）
// 生成的 Clash 订阅直接自带这套规则，不再只有一条 MATCH。
const CLASH_RULES = [
  "DOMAIN-SUFFIX,push.apple.com,节点选择",
  "DOMAIN-SUFFIX,apps.apple.com,节点选择",
  "DOMAIN-SUFFIX,itunes.apple.com,节点选择",
  "DOMAIN-SUFFIX,blobstore.apple.com,节点选择",
  "DOMAIN,developer.apple.com,节点选择",
  "DOMAIN,ocsp.apple.com,节点选择",
  "DOMAIN-SUFFIX,apple-dns.net,节点选择",
  "DOMAIN,testflight.apple.com,节点选择",
  "DOMAIN,cvws.icloud-content.com,节点选择",
  "DOMAIN-SUFFIX,steamcontent.com,DIRECT",
  "DOMAIN-SUFFIX,steamstatic.com,DIRECT",
  "DOMAIN-SUFFIX,steamserver.net,DIRECT",
  "DOMAIN-SUFFIX,test.steampowered.com,DIRECT",
  "DOMAIN-SUFFIX,api.steampowered.com,DIRECT",
  "DOMAIN-SUFFIX,rmbgame.net,DIRECT",
  "PROCESS-NAME,EpicWebHelper.exe,DIRECT",
  "PROCESS-NAME,YuanShen.exe,DIRECT",
  "DOMAIN-KEYWORD,apple,DIRECT",
  "DOMAIN-KEYWORD,icloud,DIRECT",
  "DOMAIN-KEYWORD,itunes,DIRECT",
  "DOMAIN-SUFFIX,binance.com,DIRECT",
  "DOMAIN-SUFFIX,binancezh.com,DIRECT",
  "DOMAIN-SUFFIX,binance.net,DIRECT",
  "DOMAIN-SUFFIX,binance.us,DIRECT",
  "DOMAIN-SUFFIX,binance.org,DIRECT",
  "DOMAIN-SUFFIX,binance.cloud,DIRECT",
  "GEOSITE,bytedance,DIRECT",
  "DOMAIN-SUFFIX,lf-douyin.com,DIRECT",
  "DOMAIN-SUFFIX,pstatp.com,DIRECT",
  "DOMAIN-SUFFIX,byteimg.com,DIRECT",
  "DOMAIN-SUFFIX,douyinstatic.com,DIRECT",
  "DOMAIN-SUFFIX,kuaishou.com,DIRECT",
  "DOMAIN-SUFFIX,kwai.com,DIRECT",
  "DOMAIN-SUFFIX,gifshow.com,DIRECT",
  "DOMAIN-SUFFIX,kuaishou.cn,DIRECT",
  "DOMAIN-SUFFIX,pinduoduo.com,DIRECT",
  "DOMAIN-SUFFIX,yangkeduo.com,DIRECT",
  "DOMAIN-SUFFIX,didiglobal.com,DIRECT",
  "DOMAIN-SUFFIX,xiaojukeji.com,DIRECT",
  "DOMAIN-SUFFIX,ctrip.com,DIRECT",
  "DOMAIN-SUFFIX,qunar.com,DIRECT",
  "DOMAIN-SUFFIX,elong.com,DIRECT",
  "DOMAIN-SUFFIX,amap.com,DIRECT",
  "DOMAIN-SUFFIX,mgtv.com,DIRECT",
  "DOMAIN-SUFFIX,hunantv.com,DIRECT",
  "DOMAIN-SUFFIX,kugou.com,DIRECT",
  "DOMAIN-SUFFIX,kuwo.cn,DIRECT",
  "DOMAIN-SUFFIX,douban.com,DIRECT",
  "DOMAIN-SUFFIX,ximalaya.com,DIRECT",
  "DOMAIN-SUFFIX,hupu.com,DIRECT",
  "DOMAIN-SUFFIX,vivo.com,DIRECT",
  "DOMAIN-SUFFIX,oppo.com,DIRECT",
  "DOMAIN-SUFFIX,10010.com,DIRECT",
  "DOMAIN-SUFFIX,sf-express.com,DIRECT",
  "DOMAIN-SUFFIX,cainiao.com,DIRECT",
  "DOMAIN-SUFFIX,vip.com,DIRECT",
  "DOMAIN-SUFFIX,suning.com,DIRECT",
  "DOMAIN-SUFFIX,ly.com,DIRECT",
  "DOMAIN-SUFFIX,tongcheng.com,DIRECT",
  "DOMAIN-SUFFIX,fliggy.com,DIRECT",
  "DOMAIN-SUFFIX,ele.me,DIRECT",
  "DOMAIN-SUFFIX,dewu.com,DIRECT",
  "DOMAIN-SUFFIX,zhuanzhuan.com,DIRECT",
  "DOMAIN-SUFFIX,ke.com,DIRECT",
  "DOMAIN-SUFFIX,lianjia.com,DIRECT",
  "DOMAIN-SUFFIX,zhipin.com,DIRECT",
  "DOMAIN-SUFFIX,zhaopin.com,DIRECT",
  "DOMAIN-SUFFIX,51job.com,DIRECT",
  "DOMAIN-SUFFIX,lagou.com,DIRECT",
  "GEOSITE,alibaba,DIRECT",
  "GEOSITE,baidu,DIRECT",
  "GEOSITE,bilibili,DIRECT",
  "GEOSITE,tencent,DIRECT",
  "GEOSITE,xiaomi,DIRECT",
  "GEOSITE,jd,DIRECT",
  "GEOSITE,meituan,DIRECT",
  "GEOSITE,netease,DIRECT",
  "DOMAIN-SUFFIX,qq.com,DIRECT",
  "DOMAIN-SUFFIX,tencent.com,DIRECT",
  "DOMAIN-SUFFIX,tencentcloud.com,DIRECT",
  "DOMAIN-SUFFIX,lightvela.com,DIRECT",
  "DOMAIN-SUFFIX,alipay.com,DIRECT",
  "DOMAIN-SUFFIX,taobao.com,DIRECT",
  "DOMAIN-SUFFIX,tmall.com,DIRECT",
  "DOMAIN-SUFFIX,aliyun.com,DIRECT",
  "DOMAIN-SUFFIX,baidu.com,DIRECT",
  "DOMAIN-SUFFIX,bilibili.com,DIRECT",
  "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
  "DOMAIN-SUFFIX,163.com,DIRECT",
  "DOMAIN-SUFFIX,netease.com,DIRECT",
  "DOMAIN-SUFFIX,jd.com,DIRECT",
  "DOMAIN-SUFFIX,weibo.com,DIRECT",
  "DOMAIN-SUFFIX,zhihu.com,DIRECT",
  "DOMAIN-SUFFIX,xiaohongshu.com,DIRECT",
  "DOMAIN-SUFFIX,iqiyi.com,DIRECT",
  "DOMAIN-SUFFIX,youku.com,DIRECT",
  "DOMAIN-SUFFIX,meituan.com,DIRECT",
  "DOMAIN-SUFFIX,dianping.com,DIRECT",
  "DOMAIN-SUFFIX,xiaomi.com,DIRECT",
  "DOMAIN-SUFFIX,mi.com,DIRECT",
  "DOMAIN-SUFFIX,snssdk.com,DIRECT",
  "DOMAIN-SUFFIX,douyincdn.com,DIRECT",
  "DOMAIN-SUFFIX,bytecdn.com,DIRECT",
  "DOMAIN-SUFFIX,ibytecdn.com,DIRECT",
  "DOMAIN-SUFFIX,bytedance.com,DIRECT",
  "DOMAIN-SUFFIX,bytegecko.com,DIRECT",
  "DOMAIN-SUFFIX,microsoft.com,DIRECT",
  "DOMAIN-SUFFIX,nvidia.com,DIRECT",
  "DOMAIN-SUFFIX,geforce.com,DIRECT",
  "DOMAIN-SUFFIX,bing.net,DIRECT",
  "DOMAIN-SUFFIX,github.com,节点选择",
  "DOMAIN-SUFFIX,epicgames.com,DIRECT",
  "DOMAIN-SUFFIX,epicgames.dev,DIRECT",
  "DOMAIN-SUFFIX,epicgamescdn.com,DIRECT",
  "DOMAIN-SUFFIX,unrealengine.com,DIRECT",
  "DOMAIN-SUFFIX,scorecardresearch.com,DIRECT",
  "DOMAIN-SUFFIX,adbutler.com,DIRECT",
  "DOMAIN-SUFFIX,nelreports.net,DIRECT",
  "DOMAIN-KEYWORD,admarvel,REJECT",
  "DOMAIN-KEYWORD,admaster,REJECT",
  "DOMAIN-KEYWORD,adsage,REJECT",
  "DOMAIN-KEYWORD,adsmogo,REJECT",
  "DOMAIN-KEYWORD,adsrvmedia,REJECT",
  "DOMAIN-KEYWORD,adwords,REJECT",
  "DOMAIN-KEYWORD,adservice,REJECT",
  "DOMAIN-KEYWORD,domob,REJECT",
  "DOMAIN-KEYWORD,duomeng,REJECT",
  "DOMAIN-KEYWORD,dwtrack,REJECT",
  "DOMAIN-KEYWORD,guanggao,REJECT",
  "DOMAIN-KEYWORD,lianmeng,REJECT",
  "DOMAIN-KEYWORD,omgmta,REJECT",
  "DOMAIN-KEYWORD,openx,REJECT",
  "DOMAIN-KEYWORD,partnerad,REJECT",
  "DOMAIN-KEYWORD,supersonicads,REJECT",
  "DOMAIN-KEYWORD,umeng,REJECT",
  "DOMAIN-KEYWORD,zjtoolbar,REJECT",
  "DOMAIN-SUFFIX,appsflyer.com,REJECT",
  "DOMAIN-SUFFIX,doubleclick.net,REJECT",
  "DOMAIN-SUFFIX,mmstat.com,REJECT",
  "DOMAIN-KEYWORD,mopub,REJECT",
  "DOMAIN-KEYWORD,pingfore,REJECT",
  "DOMAIN-KEYWORD,uedas,REJECT",
  "DOMAIN-SUFFIX,vungle.com,REJECT",
  "DOMAIN-KEYWORD,wlmonitor,REJECT",
  "DOMAIN-SUFFIX,services.googleapis.cn,节点选择",
  "DOMAIN-SUFFIX,googleapis.cn,节点选择",
  "DOMAIN-SUFFIX,google.cn,节点选择",
  "DOMAIN-SUFFIX,cn,DIRECT",
  "DOMAIN-KEYWORD,google,节点选择",
  "DOMAIN-SUFFIX,gvt0.com,节点选择",
  "DOMAIN-SUFFIX,gvt1.com,节点选择",
  "DOMAIN-SUFFIX,gvt2.com,节点选择",
  "DOMAIN-SUFFIX,ggpht.com,节点选择",
  "DOMAIN-SUFFIX,android.com,节点选择",
  "DOMAIN-SUFFIX,gstatic.com,节点选择",
  "DOMAIN-SUFFIX,githubusercontent.com,节点选择",
  "DOMAIN-SUFFIX,xn--ngstr-lra8j.com,节点选择",
  "DOMAIN-SUFFIX,chatgpt.com,节点选择",
  "DOMAIN-SUFFIX,claude.ai,节点选择",
  "DOMAIN-SUFFIX,oaistatic.com,节点选择",
  "DOMAIN-SUFFIX,oaiusercontent.com,节点选择",
  "DOMAIN-SUFFIX,sora.com,节点选择",
  "DOMAIN-SUFFIX,x.ai,节点选择",
  "DOMAIN-SUFFIX,perplexity.ai,节点选择",
  "DOMAIN-SUFFIX,poe.com,节点选择",
  "DOMAIN-SUFFIX,nflxvideo.net,节点选择",
  "DOMAIN-SUFFIX,nflximg.net,节点选择",
  "DOMAIN-SUFFIX,disneyplus.com,节点选择",
  "DOMAIN-SUFFIX,dssott.com,节点选择",
  "DOMAIN-SUFFIX,bamgrid.com,节点选择",
  "DOMAIN-SUFFIX,t.me,节点选择",
  "DOMAIN-SUFFIX,signal.org,节点选择",
  "DOMAIN-SUFFIX,4kvm.cc,节点选择",
  "DOMAIN-SUFFIX,xbox.com,DIRECT",
  "DOMAIN-SUFFIX,xboxlive.com,DIRECT",
  "DOMAIN-SUFFIX,cmbchina.com,DIRECT",
  "DOMAIN-SUFFIX,pingan.com.cn,DIRECT",
  "DOMAIN-SUFFIX,icbc.com.cn,DIRECT",
  "DOMAIN-SUFFIX,ccb.com,DIRECT",
  "DOMAIN-SUFFIX,abchina.com,DIRECT",
  "DOMAIN-SUFFIX,boc.cn,DIRECT",
  "DOMAIN-SUFFIX,bankcomm.com,DIRECT",
  "DOMAIN-SUFFIX,psbc.com,DIRECT",
  "DOMAIN-SUFFIX,spdb.com.cn,DIRECT",
  "DOMAIN-SUFFIX,cib.com.cn,DIRECT",
  "DOMAIN-SUFFIX,cmbc.com.cn,DIRECT",
  "DOMAIN-SUFFIX,cebbank.com,DIRECT",
  "DOMAIN-SUFFIX,hxb.com.cn,DIRECT",
  "DOMAIN-SUFFIX,cgbchina.com.cn,DIRECT",
  "DOMAIN-SUFFIX,citicbank.com,DIRECT",
  "DOMAIN-SUFFIX,10086.cn,DIRECT",
  "DOMAIN-SUFFIX,chinamobile.com,DIRECT",
  "DOMAIN-SUFFIX,chinamobileltd.com,DIRECT",
  "DOMAIN-SUFFIX,chinaunicom.cn,DIRECT",
  "DOMAIN-SUFFIX,189.cn,DIRECT",
  "DOMAIN-SUFFIX,chinatelecom.com.cn,DIRECT",
  "GEOSITE,CN,DIRECT",
  "IP-CIDR,120.232.181.162/32,节点选择,no-resolve",
  "IP-CIDR,120.241.147.226/32,节点选择,no-resolve",
  "IP-CIDR,120.253.253.226/32,节点选择,no-resolve",
  "IP-CIDR,120.253.255.162/32,节点选择,no-resolve",
  "IP-CIDR,120.253.255.34/32,节点选择,no-resolve",
  "IP-CIDR,120.253.255.98/32,节点选择,no-resolve",
  "IP-CIDR,180.163.150.162/32,节点选择,no-resolve",
  "IP-CIDR,180.163.150.34/32,节点选择,no-resolve",
  "IP-CIDR,180.163.151.162/32,节点选择,no-resolve",
  "IP-CIDR,180.163.151.34/32,节点选择,no-resolve",
  "IP-CIDR,203.208.39.0/24,节点选择,no-resolve",
  "IP-CIDR,203.208.40.0/24,节点选择,no-resolve",
  "IP-CIDR,203.208.41.0/24,节点选择,no-resolve",
  "IP-CIDR,203.208.43.0/24,节点选择,no-resolve",
  "IP-CIDR,203.208.50.0/24,节点选择,no-resolve",
  "IP-CIDR,220.181.174.162/32,节点选择,no-resolve",
  "IP-CIDR,220.181.174.226/32,节点选择,no-resolve",
  "IP-CIDR,220.181.174.34/32,节点选择,no-resolve",
  "GEOIP,CN,DIRECT,no-resolve",
  "DOMAIN-SUFFIX,haotu.kingtrans.net,DIRECT",
  "DOMAIN-SUFFIX,www.weiyun001.com,DIRECT",
  "DOMAIN-SUFFIX,cnguoyi.com,DIRECT",
  "DOMAIN,hhh.097482.xyz,DIRECT",
  "DOMAIN-SUFFIX,local,DIRECT",
  "DOMAIN-SUFFIX,localhost,DIRECT",
  "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,17.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
  "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,198.18.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
  "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
  "DOMAIN-SUFFIX,mzstatic.com,DIRECT",
  "DOMAIN-SUFFIX,aaplimg.com,DIRECT",
  "DOMAIN-SUFFIX,akadns.net,DIRECT",
  "DOMAIN-KEYWORD,baidu,DIRECT",
  "DOMAIN-KEYWORD,alibaba,DIRECT",
  "DOMAIN-KEYWORD,alicdn,DIRECT",
  "DOMAIN-KEYWORD,alipay,DIRECT",
  "DOMAIN-KEYWORD,taobao,DIRECT",
  "DOMAIN-KEYWORD,tencent,DIRECT",
  "DOMAIN-KEYWORD,bilibili,DIRECT",
  "DOMAIN-KEYWORD,weibo,DIRECT",
  "DOMAIN-KEYWORD,douyin,DIRECT",
  "DOMAIN-KEYWORD,bytedance,DIRECT",
  "DOMAIN-KEYWORD,xiaomi,DIRECT",
  "DOMAIN-KEYWORD,huawei,DIRECT",
  "DOMAIN-KEYWORD,netease,DIRECT",
  "DOMAIN-KEYWORD,meituan,DIRECT",
  "DOMAIN-KEYWORD,pinduoduo,DIRECT",
  "DOMAIN-KEYWORD,kuaishou,DIRECT",
  "DOMAIN-KEYWORD,jingdong,DIRECT",
  "DOMAIN-KEYWORD,officecdn,DIRECT",
  "DOMAIN-SUFFIX,weixin.com,DIRECT",
  "DOMAIN-SUFFIX,wechat.com,DIRECT",
  "DOMAIN-SUFFIX,gtimg.com,DIRECT",
  "DOMAIN-SUFFIX,qcloud.com,DIRECT",
  "DOMAIN-SUFFIX,myqcloud.com,DIRECT",
  "DOMAIN-SUFFIX,tenpay.com,DIRECT",
  "DOMAIN-SUFFIX,360buyimg.com,DIRECT",
  "DOMAIN-SUFFIX,ykimg.com,DIRECT",
  "DOMAIN-SUFFIX,tudou.com,DIRECT",
  "DOMAIN-SUFFIX,acfun.tv,DIRECT",
  "DOMAIN-SUFFIX,hdslb.com,DIRECT",
  "DOMAIN-SUFFIX,sohu.com,DIRECT",
  "DOMAIN-SUFFIX,sogou.com,DIRECT",
  "DOMAIN-SUFFIX,zhimg.com,DIRECT",
  "DOMAIN-SUFFIX,doubanio.com,DIRECT",
  "DOMAIN-SUFFIX,126.com,DIRECT",
  "DOMAIN-SUFFIX,126.net,DIRECT",
  "DOMAIN-SUFFIX,127.net,DIRECT",
  "DOMAIN-SUFFIX,yeah.net,DIRECT",
  "DOMAIN-SUFFIX,sina.com,DIRECT",
  "DOMAIN-SUFFIX,xmcdn.com,DIRECT",
  "DOMAIN-SUFFIX,csdn.net,DIRECT",
  "DOMAIN-SUFFIX,gitee.com,DIRECT",
  "DOMAIN-SUFFIX,jianshu.com,DIRECT",
  "DOMAIN-SUFFIX,cnblogs.com,DIRECT",
  "DOMAIN-SUFFIX,oschina.net,DIRECT",
  "DOMAIN-SUFFIX,autonavi.com,DIRECT",
  "DOMAIN-SUFFIX,miui.com,DIRECT",
  "DOMAIN-SUFFIX,ifeng.com,DIRECT",
  "DOMAIN-SUFFIX,youdao.com,DIRECT",
  "DOMAIN-SUFFIX,iciba.com,DIRECT",
  "DOMAIN-SUFFIX,xunlei.com,DIRECT",
  "DOMAIN-SUFFIX,smzdm.com,DIRECT",
  "DOMAIN-SUFFIX,sspai.com,DIRECT",
  "DOMAIN-SUFFIX,36kr.com,DIRECT",
  "DOMAIN-SUFFIX,speedtest.net,DIRECT",
  "DOMAIN-SUFFIX,microsoftonline.com,DIRECT",
  "DOMAIN-SUFFIX,office.com,DIRECT",
  "DOMAIN-SUFFIX,office365.com,DIRECT",
  "DOMAIN-SUFFIX,windows.com,DIRECT",
  "DOMAIN-SUFFIX,windowsupdate.com,DIRECT",
  "DOMAIN-SUFFIX,live.com,DIRECT",
  "DOMAIN-SUFFIX,msn.com,DIRECT",
  "DOMAIN-KEYWORD,gmail,节点选择",
  "DOMAIN-KEYWORD,youtube,节点选择",
  "DOMAIN-KEYWORD,facebook,节点选择",
  "DOMAIN-KEYWORD,twitter,节点选择",
  "DOMAIN-KEYWORD,instagram,节点选择",
  "DOMAIN-KEYWORD,whatsapp,节点选择",
  "DOMAIN-KEYWORD,telegram,节点选择",
  "DOMAIN-KEYWORD,github,节点选择",
  "DOMAIN-KEYWORD,blogspot,节点选择",
  "DOMAIN-KEYWORD,dropbox,节点选择",
  "DOMAIN-KEYWORD,wikipedia,节点选择",
  "DOMAIN-KEYWORD,pinterest,节点选择",
  "DOMAIN-KEYWORD,discord,节点选择",
  "DOMAIN-KEYWORD,openai,节点选择",
  "DOMAIN-KEYWORD,anthropic,节点选择",
  "DOMAIN-KEYWORD,netflix,节点选择",
  "DOMAIN-KEYWORD,spotify,节点选择",
  "DOMAIN-KEYWORD,amazon,节点选择",
  "DOMAIN-KEYWORD,-cn,DIRECT",
  "DOMAIN-SUFFIX,t.co,节点选择",
  "DOMAIN-SUFFIX,x.com,节点选择",
  "DOMAIN-SUFFIX,twimg.com,节点选择",
  "DOMAIN-SUFFIX,fb.me,节点选择",
  "DOMAIN-SUFFIX,fbcdn.net,节点选择",
  "DOMAIN-SUFFIX,youtu.be,节点选择",
  "DOMAIN-SUFFIX,ytimg.com,节点选择",
  "DOMAIN-SUFFIX,v2ex.com,DIRECT",
  "DOMAIN-SUFFIX,medium.com,节点选择",
  "DOMAIN-SUFFIX,reddit.com,节点选择",
  "DOMAIN-SUFFIX,redd.it,节点选择",
  "DOMAIN-SUFFIX,imgur.com,节点选择",
  "DOMAIN-SUFFIX,pixiv.net,节点选择",
  "DOMAIN-SUFFIX,nytimes.com,节点选择",
  "DOMAIN-SUFFIX,nyt.com,节点选择",
  "DOMAIN-SUFFIX,bbc.com,节点选择",
  "DOMAIN-SUFFIX,bbc.co.uk,节点选择",
  "DOMAIN-SUFFIX,steamcommunity.com,节点选择",
  "DOMAIN-SUFFIX,twitch.tv,节点选择",
  "DOMAIN-SUFFIX,vimeo.com,节点选择",
  "DOMAIN-SUFFIX,tumblr.com,节点选择",
  "DOMAIN-SUFFIX,linkedin.com,节点选择",
  "DOMAIN-SUFFIX,licdn.com,节点选择",
  "DOMAIN-SUFFIX,mega.nz,DIRECT",
  "DOMAIN-SUFFIX,archive.org,DIRECT",
  "DOMAIN-SUFFIX,wikimedia.org,节点选择",
  "DOMAIN-SUFFIX,soundcloud.com,节点选择",
  "IP-CIDR,91.108.4.0/22,节点选择,no-resolve",
  "IP-CIDR,91.108.8.0/21,节点选择,no-resolve",
  "IP-CIDR,91.108.16.0/22,节点选择,no-resolve",
  "IP-CIDR,91.108.56.0/22,节点选择,no-resolve",
  "IP-CIDR,149.154.160.0/20,节点选择,no-resolve",
  "IP-CIDR6,2001:67c:4e8::/48,节点选择,no-resolve",
  "IP-CIDR6,2001:b28:f23d::/48,节点选择,no-resolve",
  "IP-CIDR6,2001:b28:f23f::/48,节点选择,no-resolve",
  "IP-CIDR,1.1.1.1/32,节点选择,no-resolve",
  "IP-CIDR,8.8.8.8/32,节点选择,no-resolve",
  "DOMAIN-SUFFIX,digicert.com,DIRECT",
  "DOMAIN,ocsp.comodoca.com,DIRECT",
  "DOMAIN,ocsp.usertrust.com,DIRECT",
  "DOMAIN,ocsp.sectigo.com,DIRECT",
  "DOMAIN,ocsp.verisign.net,DIRECT",
  "DOMAIN-SUFFIX,me.com,DIRECT",
  "DOMAIN-SUFFIX,cdn20.com,DIRECT",
  "DOMAIN-SUFFIX,akamaiedge.net,DIRECT",
  "DOMAIN-SUFFIX,edgekey.net,DIRECT",
  "DOMAIN-SUFFIX,mwcloudcdn.com,DIRECT",
  "DOMAIN-SUFFIX,mwcname.com,DIRECT",
  "DOMAIN,cn.bing.com,DIRECT",
  "DOMAIN-SUFFIX,air-matters.com,DIRECT",
  "DOMAIN-SUFFIX,aixifan.com,DIRECT",
  "DOMAIN-SUFFIX,bdimg.com,DIRECT",
  "DOMAIN-SUFFIX,bdstatic.com,DIRECT",
  "DOMAIN-SUFFIX,caiyunapp.com,DIRECT",
  "DOMAIN-SUFFIX,clouddn.com,DIRECT",
  "DOMAIN-SUFFIX,cnbeta.com,DIRECT",
  "DOMAIN-SUFFIX,cnbetacdn.com,DIRECT",
  "DOMAIN-SUFFIX,cootekservice.com,DIRECT",
  "DOMAIN-SUFFIX,dgtle.com,DIRECT",
  "DOMAIN-SUFFIX,duokan.com,DIRECT",
  "DOMAIN-SUFFIX,easou.com,DIRECT",
  "DOMAIN-SUFFIX,feng.com,DIRECT",
  "DOMAIN-SUFFIX,fir.im,DIRECT",
  "DOMAIN-SUFFIX,frdic.com,DIRECT",
  "DOMAIN-SUFFIX,g-cores.com,DIRECT",
  "DOMAIN-SUFFIX,godic.net,DIRECT",
  "DOMAIN,cdn.hockeyapp.net,DIRECT",
  "DOMAIN-SUFFIX,hongxiu.com,DIRECT",
  "DOMAIN-SUFFIX,hxcdn.net,DIRECT",
  "DOMAIN-SUFFIX,ifengimg.com,DIRECT",
  "DOMAIN-SUFFIX,ipip.net,DIRECT",
  "DOMAIN-SUFFIX,knewone.com,DIRECT",
  "DOMAIN-SUFFIX,le.com,DIRECT",
  "DOMAIN-SUFFIX,lecloud.com,DIRECT",
  "DOMAIN-SUFFIX,lemicp.com,DIRECT",
  "DOMAIN-SUFFIX,luoo.net,DIRECT",
  "DOMAIN-SUFFIX,miaopai.com,DIRECT",
  "DOMAIN-SUFFIX,miwifi.com,DIRECT",
  "DOMAIN-SUFFIX,mob.com,DIRECT",
  "DOMAIN-SUFFIX,ppsimg.com,DIRECT",
  "DOMAIN-SUFFIX,qdaily.com,DIRECT",
  "DOMAIN-SUFFIX,qdmm.com,DIRECT",
  "DOMAIN-SUFFIX,qhimg.com,DIRECT",
  "DOMAIN-SUFFIX,qhres.com,DIRECT",
  "DOMAIN-SUFFIX,qidian.com,DIRECT",
  "DOMAIN-SUFFIX,qihucdn.com,DIRECT",
  "DOMAIN-SUFFIX,qiniu.com,DIRECT",
  "DOMAIN-SUFFIX,qiniucdn.com,DIRECT",
  "DOMAIN-SUFFIX,qiyipic.com,DIRECT",
  "DOMAIN-SUFFIX,qqurl.com,DIRECT",
  "DOMAIN-SUFFIX,rarbg.to,节点选择",
  "DOMAIN-SUFFIX,ruguoapp.com,DIRECT",
  "DOMAIN-SUFFIX,segmentfault.com,DIRECT",
  "DOMAIN-SUFFIX,sinaapp.com,DIRECT",
  "DOMAIN-SUFFIX,snapdrop.net,DIRECT",
  "DOMAIN-SUFFIX,sogoucdn.com,DIRECT",
  "DOMAIN-SUFFIX,soku.com,DIRECT",
  "DOMAIN-SUFFIX,tianyancha.com,DIRECT",
  "DOMAIN-SUFFIX,umetrip.com,DIRECT",
  "DOMAIN-SUFFIX,upaiyun.com,DIRECT",
  "DOMAIN-SUFFIX,upyun.com,DIRECT",
  "DOMAIN-SUFFIX,veryzhun.com,DIRECT",
  "DOMAIN-SUFFIX,weather.com,DIRECT",
  "DOMAIN-SUFFIX,xiami.com,DIRECT",
  "DOMAIN-SUFFIX,xiami.net,DIRECT",
  "DOMAIN-SUFFIX,yhd.com,DIRECT",
  "DOMAIN-SUFFIX,yihaodianimg.com,DIRECT",
  "DOMAIN-SUFFIX,yinxiang.com,DIRECT",
  "DOMAIN-SUFFIX,zealer.com,DIRECT",
  "DOMAIN-SUFFIX,zimuzu.tv,DIRECT",
  "DOMAIN-SUFFIX,zoho.com,DIRECT",
  "DOMAIN-SUFFIX,9to5mac.com,DIRECT",
  "DOMAIN-SUFFIX,abpchina.org,节点选择",
  "DOMAIN-SUFFIX,adblockplus.org,节点选择",
  "DOMAIN-SUFFIX,adobe.com,DIRECT",
  "DOMAIN-SUFFIX,akamaized.net,节点选择",
  "DOMAIN-SUFFIX,alfredapp.com,DIRECT",
  "DOMAIN-SUFFIX,amplitude.com,DIRECT",
  "DOMAIN-SUFFIX,ampproject.org,节点选择",
  "DOMAIN-SUFFIX,angularjs.org,节点选择",
  "DOMAIN-SUFFIX,aolcdn.com,DIRECT",
  "DOMAIN-SUFFIX,apkpure.com,DIRECT",
  "DOMAIN-SUFFIX,appshopper.com,DIRECT",
  "DOMAIN-SUFFIX,appspot.com,节点选择",
  "DOMAIN-SUFFIX,arcgis.com,DIRECT",
  "DOMAIN-SUFFIX,armorgames.com,DIRECT",
  "DOMAIN-SUFFIX,aspnetcdn.com,节点选择",
  "DOMAIN-SUFFIX,att.com,DIRECT",
  "DOMAIN-SUFFIX,awsstatic.com,节点选择",
  "DOMAIN-SUFFIX,azureedge.net,节点选择",
  "DOMAIN-SUFFIX,azurewebsites.net,节点选择",
  "DOMAIN-SUFFIX,bing.com,DIRECT",
  "DOMAIN-SUFFIX,bintray.com,节点选择",
  "DOMAIN-SUFFIX,bit.com,节点选择",
  "DOMAIN-SUFFIX,bit.ly,DIRECT",
  "DOMAIN-SUFFIX,bitbucket.org,DIRECT",
  "DOMAIN-SUFFIX,bjango.com,DIRECT",
  "DOMAIN-SUFFIX,bkrtx.com,节点选择",
  "DOMAIN-SUFFIX,blog.com,DIRECT",
  "DOMAIN-SUFFIX,blogcdn.com,DIRECT",
  "DOMAIN-SUFFIX,blogger.com,节点选择",
  "DOMAIN-SUFFIX,blogsmithmedia.com,DIRECT",
  "DOMAIN-SUFFIX,bloomberg.com,节点选择",
  "DOMAIN-SUFFIX,box.com,DIRECT",
  "DOMAIN-SUFFIX,box.net,DIRECT",
  "DOMAIN-SUFFIX,cachefly.net,节点选择",
  "DOMAIN-SUFFIX,chromium.org,节点选择",
  "DOMAIN-SUFFIX,cl.ly,DIRECT",
  "DOMAIN-SUFFIX,cloudflare.com,DIRECT",
  "DOMAIN-SUFFIX,cloudfront.net,节点选择",
  "DOMAIN-SUFFIX,cloudmagic.com,DIRECT",
  "DOMAIN-SUFFIX,cmail19.com,节点选择",
  "DOMAIN-SUFFIX,cnet.com,DIRECT",
  "DOMAIN-SUFFIX,cocoapods.org,DIRECT",
  "DOMAIN-SUFFIX,comodoca.com,DIRECT",
  "DOMAIN-SUFFIX,crashlytics.com,节点选择",
  "DOMAIN-SUFFIX,culturedcode.com,DIRECT",
  "DOMAIN-SUFFIX,d.pr,DIRECT",
  "DOMAIN-SUFFIX,danilo.to,DIRECT",
  "DOMAIN-SUFFIX,dayone.me,DIRECT",
  "DOMAIN-SUFFIX,db.tt,DIRECT",
  "DOMAIN-SUFFIX,deskconnect.com,DIRECT",
  "DOMAIN-SUFFIX,disq.us,节点选择",
  "DOMAIN-SUFFIX,disqus.com,节点选择",
  "DOMAIN-SUFFIX,disquscdn.com,节点选择",
  "DOMAIN-SUFFIX,dnsimple.com,DIRECT",
  "DOMAIN-SUFFIX,docker.com,DIRECT",
  "DOMAIN-SUFFIX,dribbble.com,DIRECT",
  "DOMAIN-SUFFIX,droplr.com,DIRECT",
  "DOMAIN-SUFFIX,duckduckgo.com,DIRECT",
  "DOMAIN-SUFFIX,dueapp.com,DIRECT",
  "DOMAIN-SUFFIX,dytt8.net,DIRECT",
  "DOMAIN-SUFFIX,edgecastcdn.net,节点选择",
  "DOMAIN-SUFFIX,edgesuite.net,节点选择",
  "DOMAIN-SUFFIX,engadget.com,DIRECT",
  "DOMAIN-SUFFIX,entrust.net,DIRECT",
  "DOMAIN-SUFFIX,eurekavpt.com,节点选择",
  "DOMAIN-SUFFIX,evernote.com,DIRECT",
  "DOMAIN-SUFFIX,fabric.io,节点选择",
  "DOMAIN-SUFFIX,fast.com,节点选择",
  "DOMAIN-SUFFIX,fastly.net,节点选择",
  "DOMAIN-SUFFIX,fc2.com,节点选择",
  "DOMAIN-SUFFIX,feedburner.com,节点选择",
  "DOMAIN-SUFFIX,feedly.com,DIRECT",
  "DOMAIN-SUFFIX,feedsportal.com,节点选择",
  "DOMAIN-SUFFIX,fiftythree.com,DIRECT",
  "DOMAIN-SUFFIX,firebaseio.com,节点选择",
  "DOMAIN-SUFFIX,flexibits.com,DIRECT",
  "DOMAIN-SUFFIX,flickr.com,节点选择",
  "DOMAIN-SUFFIX,flipboard.com,DIRECT",
  "DOMAIN-SUFFIX,g.co,节点选择",
  "DOMAIN-SUFFIX,gabia.net,DIRECT",
  "DOMAIN-SUFFIX,geni.us,DIRECT",
  "DOMAIN-SUFFIX,gfx.ms,DIRECT",
  "DOMAIN-SUFFIX,ghostnoteapp.com,DIRECT",
  "DOMAIN-SUFFIX,git.io,节点选择",
  "DOMAIN-SUFFIX,globalsign.com,DIRECT",
  "DOMAIN-SUFFIX,gmodules.com,节点选择",
  "DOMAIN-SUFFIX,godaddy.com,DIRECT",
  "DOMAIN-SUFFIX,golang.org,节点选择",
  "DOMAIN-SUFFIX,gongm.in,节点选择",
  "DOMAIN-SUFFIX,goo.gl,节点选择",
  "DOMAIN-SUFFIX,goodreaders.com,DIRECT",
  "DOMAIN-SUFFIX,goodreads.com,DIRECT",
  "DOMAIN-SUFFIX,gravatar.com,DIRECT",
  "DOMAIN-SUFFIX,hockeyapp.net,DIRECT",
  "DOMAIN-SUFFIX,hotmail.com,DIRECT",
  "DOMAIN-SUFFIX,icons8.com,DIRECT",
  "DOMAIN-SUFFIX,ifixit.com,DIRECT",
  "DOMAIN-SUFFIX,ift.tt,DIRECT",
  "DOMAIN-SUFFIX,ifttt.com,DIRECT",
  "DOMAIN-SUFFIX,iherb.com,DIRECT",
  "DOMAIN-SUFFIX,imageshack.us,DIRECT",
  "DOMAIN-SUFFIX,img.ly,节点选择",
  "DOMAIN-SUFFIX,imore.com,DIRECT",
  "DOMAIN-SUFFIX,instapaper.com,DIRECT",
  "DOMAIN-SUFFIX,ipn.li,DIRECT",
  "DOMAIN-SUFFIX,is.gd,DIRECT",
  "DOMAIN-SUFFIX,issuu.com,DIRECT",
  "DOMAIN-SUFFIX,itgonglun.com,DIRECT",
  "DOMAIN-SUFFIX,itun.es,DIRECT",
  "DOMAIN-SUFFIX,ixquick.com,DIRECT",
  "DOMAIN-SUFFIX,j.mp,DIRECT",
  "DOMAIN-SUFFIX,js.revsci.net,DIRECT",
  "DOMAIN-SUFFIX,jshint.com,DIRECT",
  "DOMAIN-SUFFIX,jtvnw.net,节点选择",
  "DOMAIN-SUFFIX,justgetflux.com,DIRECT",
  "DOMAIN-SUFFIX,kat.cr,节点选择",
  "DOMAIN-SUFFIX,klip.me,节点选择",
  "DOMAIN-SUFFIX,libsyn.com,DIRECT",
  "DOMAIN-SUFFIX,line-apps.com,节点选择",
  "DOMAIN-SUFFIX,linode.com,DIRECT",
  "DOMAIN-SUFFIX,lithium.com,DIRECT",
  "DOMAIN-SUFFIX,littlehj.com,DIRECT",
  "DOMAIN-SUFFIX,live.net,DIRECT",
  "DOMAIN-SUFFIX,livefilestore.com,DIRECT",
  "DOMAIN-SUFFIX,llnwd.net,节点选择",
  "DOMAIN-SUFFIX,macid.co,DIRECT",
  "DOMAIN-SUFFIX,macromedia.com,DIRECT",
  "DOMAIN-SUFFIX,macrumors.com,DIRECT",
  "DOMAIN-SUFFIX,mashable.com,DIRECT",
  "DOMAIN-SUFFIX,mathjax.org,DIRECT",
  "DOMAIN-SUFFIX,mega.co.nz,DIRECT",
  "DOMAIN-SUFFIX,megaupload.com,节点选择",
  "DOMAIN-SUFFIX,microsofttranslator.com,DIRECT",
  "DOMAIN-SUFFIX,mindnode.com,DIRECT",
  "DOMAIN-SUFFIX,mobile01.com,DIRECT",
  "DOMAIN-SUFFIX,modmyi.com,DIRECT",
  "DOMAIN-SUFFIX,msedge.net,DIRECT",
  "DOMAIN-SUFFIX,myfontastic.com,DIRECT",
  "DOMAIN-SUFFIX,name.com,DIRECT",
  "DOMAIN-SUFFIX,nextmedia.com,DIRECT",
  "DOMAIN-SUFFIX,nsstatic.net,节点选择",
  "DOMAIN-SUFFIX,nssurge.com,节点选择",
  "DOMAIN-SUFFIX,omnigroup.com,DIRECT",
  "DOMAIN-SUFFIX,onedrive.com,DIRECT",
  "DOMAIN-SUFFIX,onenote.com,DIRECT",
  "DOMAIN-SUFFIX,ooyala.com,DIRECT",
  "DOMAIN-SUFFIX,openvpn.net,节点选择",
  "DOMAIN-SUFFIX,openwrt.org,DIRECT",
  "DOMAIN-SUFFIX,orkut.com,节点选择",
  "DOMAIN-SUFFIX,osxdaily.com,DIRECT",
  "DOMAIN-SUFFIX,outlook.com,DIRECT",
  "DOMAIN-SUFFIX,ow.ly,DIRECT",
  "DOMAIN-SUFFIX,paddleapi.com,DIRECT",
  "DOMAIN-SUFFIX,parallels.com,DIRECT",
  "DOMAIN-SUFFIX,parse.com,DIRECT",
  "DOMAIN-SUFFIX,pdfexpert.com,DIRECT",
  "DOMAIN-SUFFIX,periscope.tv,节点选择",
  "DOMAIN-SUFFIX,pinboard.in,DIRECT",
  "DOMAIN-SUFFIX,pixelmator.com,DIRECT",
  "DOMAIN-SUFFIX,playpcesor.com,节点选择",
  "DOMAIN-SUFFIX,playstation.com,DIRECT",
  "DOMAIN-SUFFIX,playstation.com.hk,DIRECT",
  "DOMAIN-SUFFIX,playstation.net,DIRECT",
  "DOMAIN-SUFFIX,playstationnetwork.com,DIRECT",
  "DOMAIN-SUFFIX,pushwoosh.com,DIRECT",
  "DOMAIN-SUFFIX,rime.im,DIRECT",
  "DOMAIN-SUFFIX,servebom.com,节点选择",
  "DOMAIN-SUFFIX,sfx.ms,DIRECT",
  "DOMAIN-SUFFIX,shadowsocks.org,节点选择",
  "DOMAIN-SUFFIX,sharethis.com,DIRECT",
  "DOMAIN-SUFFIX,shazam.com,DIRECT",
  "DOMAIN-SUFFIX,skype.com,DIRECT",
  "DOMAIN-SUFFIX,smartmailcloud.com,节点选择",
  "DOMAIN-SUFFIX,sndcdn.com,节点选择",
  "DOMAIN-SUFFIX,sony.com,DIRECT",
  "DOMAIN-SUFFIX,sourceforge.net,DIRECT",
  "DOMAIN-SUFFIX,squarespace.com,DIRECT",
  "DOMAIN-SUFFIX,sstatic.net,DIRECT",
  "DOMAIN-SUFFIX,st.luluku.pw,节点选择",
  "DOMAIN-SUFFIX,stackoverflow.com,DIRECT",
  "DOMAIN-SUFFIX,startpage.com,DIRECT",
  "DOMAIN-SUFFIX,staticflickr.com,节点选择",
  "DOMAIN-SUFFIX,symauth.com,DIRECT",
  "DOMAIN-SUFFIX,symcb.com,DIRECT",
  "DOMAIN-SUFFIX,symcd.com,DIRECT",
  "DOMAIN-SUFFIX,tapbots.com,DIRECT",
  "DOMAIN-SUFFIX,tapbots.net,DIRECT",
  "DOMAIN-SUFFIX,tdesktop.com,节点选择",
  "DOMAIN-SUFFIX,techcrunch.com,DIRECT",
  "DOMAIN-SUFFIX,techsmith.com,DIRECT",
  "DOMAIN-SUFFIX,thepiratebay.org,节点选择",
  "DOMAIN-SUFFIX,theverge.com,DIRECT",
  "DOMAIN-SUFFIX,time.com,DIRECT",
  "DOMAIN-SUFFIX,timeinc.net,DIRECT",
  "DOMAIN-SUFFIX,tiny.cc,DIRECT",
  "DOMAIN-SUFFIX,tinypic.com,节点选择",
  "DOMAIN-SUFFIX,tmblr.co,节点选择",
  "DOMAIN-SUFFIX,todoist.com,DIRECT",
  "DOMAIN-SUFFIX,trello.com,DIRECT",
  "DOMAIN-SUFFIX,trustasiassl.com,DIRECT",
  "DOMAIN-SUFFIX,tumblr.co,节点选择",
  "DOMAIN-SUFFIX,tweetdeck.com,节点选择",
  "DOMAIN-SUFFIX,tweetmarker.net,节点选择",
  "DOMAIN-SUFFIX,txmblr.com,节点选择",
  "DOMAIN-SUFFIX,typekit.net,DIRECT",
  "DOMAIN-SUFFIX,ubertags.com,节点选择",
  "DOMAIN-SUFFIX,ublock.org,DIRECT",
  "DOMAIN-SUFFIX,ubnt.com,DIRECT",
  "DOMAIN-SUFFIX,ulyssesapp.com,DIRECT",
  "DOMAIN-SUFFIX,urchin.com,节点选择",
  "DOMAIN-SUFFIX,usertrust.com,DIRECT",
  "DOMAIN-SUFFIX,v.gd,DIRECT",
  "DOMAIN-SUFFIX,vimeocdn.com,节点选择",
  "DOMAIN-SUFFIX,vine.co,节点选择",
  "DOMAIN-SUFFIX,vivaldi.com,DIRECT",
  "DOMAIN-SUFFIX,vox-cdn.com,DIRECT",
  "DOMAIN-SUFFIX,vsco.co,DIRECT",
  "DOMAIN-SUFFIX,vultr.com,DIRECT",
  "DOMAIN-SUFFIX,w.org,DIRECT",
  "DOMAIN-SUFFIX,w3schools.com,DIRECT",
  "DOMAIN-SUFFIX,webtype.com,DIRECT",
  "DOMAIN-SUFFIX,wikiwand.com,节点选择",
  "DOMAIN-SUFFIX,wikileaks.org,节点选择",
  "DOMAIN-SUFFIX,windows.net,DIRECT",
  "DOMAIN-SUFFIX,wire.com,DIRECT",
  "DOMAIN-SUFFIX,wordpress.com,DIRECT",
  "DOMAIN-SUFFIX,workflowy.com,DIRECT",
  "DOMAIN-SUFFIX,wp.com,DIRECT",
  "DOMAIN-SUFFIX,wsj.com,节点选择",
  "DOMAIN-SUFFIX,wsj.net,节点选择",
  "DOMAIN-SUFFIX,xda-developers.com,DIRECT",
  "DOMAIN-SUFFIX,xeeno.com,节点选择",
  "DOMAIN-SUFFIX,xiti.com,DIRECT",
  "DOMAIN-SUFFIX,yahoo.com,DIRECT",
  "DOMAIN-SUFFIX,yimg.com,DIRECT",
  "DOMAIN-SUFFIX,ying.com,节点选择",
  "DOMAIN-SUFFIX,yoyo.org,节点选择",
  "DOMAIN-SUFFIX,telegra.ph,节点选择",
  "DOMAIN,injections.adguard.org,DIRECT",
  "DOMAIN,local.adguard.org,DIRECT",
  "GEOIP,PRIVATE,DIRECT,no-resolve",
  "MATCH,节点选择",
];

function renderClash(nodes) {
  const proxies = nodes
    .map((node) => {
      if (node.type === 'vmess') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vmess`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    alterId: 0`,
          `    cipher: ${node.cipher || 'auto'}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${node.network || 'ws'}`,
        ];

        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }

        if ((node.network || 'ws') === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        return lines.join('\n');
      }

      if (node.type === 'vless') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vless`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${node.network || 'ws'}`,
        ];

        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }

        if ((node.network || 'ws') === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        return lines.join('\n');
      }

      if (node.type === 'trojan') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: trojan`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    password: "${escapeYaml(node.password || '')}"`,
          `    udp: true`,
        ];

        if (node.sni) {
          lines.push(`    sni: "${escapeYaml(node.sni)}"`);
        }

        if (node.tls !== false) {
          lines.push(`    tls: true`);
        }

        if (node.network) {
          lines.push(`    network: ${node.network}`);
        }

        if (node.network === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        return lines.join('\n');
      }

      return '';
    })
    .filter(Boolean);

  const proxyNames = nodes.map(
    (node) => `      - "${escapeYaml(node.name)}"`
  );

  const allGroupMembers = [
    `      - "自动选择"`,
    ...proxyNames,
    `      - DIRECT`,
  ];

  const autoGroupMembers = proxyNames.length ? proxyNames : [`      - DIRECT`];

  return [
    `mixed-port: 7890`,
    `allow-lan: false`,
    `mode: rule`,
    `unified-delay: true`,
    `tcp-concurrent: true`,
    `dns:`,
    `  enable: true`,
    `  ipv6: true`,
    `  default-nameserver:`,
    `  - 223.5.5.5`,
    `  - 119.29.29.29`,
    `  - 114.114.114.114`,
    `  enhanced-mode: fake-ip`,
    `  fake-ip-range: 198.18.0.1/16`,
    `  fake-ip-filter:`,
    `  - '+.cmbchina.com'`,
    `  - '+.pingan.com.cn'`,
    `  - '+.icbc.com.cn'`,
    `  - '+.ccb.com'`,
    `  - '+.abchina.com'`,
    `  - '+.boc.cn'`,
    `  - '+.bankcomm.com'`,
    `  - '+.psbc.com'`,
    `  - '+.spdb.com.cn'`,
    `  - '+.cib.com.cn'`,
    `  - '+.cmbc.com.cn'`,
    `  - '+.cebbank.com'`,
    `  - '+.hxb.com.cn'`,
    `  - '+.cgbchina.com.cn'`,
    `  - '+.citicbank.com'`,
    `  - '+.alipay.com'`,
    `  - '+.tenpay.com'`,
    `  - '+.chinatelecom.com.cn'`,
    `  - '+.189.cn'`,
    `  - '+.chinaunicom.cn'`,
    `  - '+.10010.com'`,
    `  - '+.chinamobileltd.com'`,
    `  - '+.chinamobile.com'`,
    `  - '+.10086.cn'`,
    `  use-hosts: true`,
    `  respect-rules: true`,
    `  proxy-server-nameserver:`,
    `  - 223.5.5.5`,
    `  - 119.29.29.29`,
    `  - 114.114.114.114`,
    `  nameserver:`,
    `  - 223.5.5.5`,
    `  - 119.29.29.29`,
    `  - 114.114.114.114`,
    `  fallback:`,
    `  - 1.1.1.1`,
    `  - 8.8.8.8`,
    `  fallback-filter:`,
    `    geoip: true`,
    `    geoip-code: CN`,
    `    geosite:`,
    `    - gfw`,
    `    ipcidr:`,
    `    - 240.0.0.0/4`,
    `    domain:`,
    `    - +.google.com`,
    `    - +.facebook.com`,
    `    - +.youtube.com`,
    `log-level: info`,
    `ipv6: true`,
    ``,
    `proxies:`,
    ...(proxies.length ? proxies : []),
    ``,
    `proxy-groups:`,
    `  - name: "自动选择"`,
    `    type: url-test`,
    `    url: "http://www.gstatic.com/generate_204"`,
    `    interval: 300`,
    `    tolerance: 50`,
    `    proxies:`,
    ...autoGroupMembers,
    ``,
    `  - name: "节点选择"`,
    `    type: select`,
    `    proxies:`,
    ...allGroupMembers,
    ``,
    `rules:`,
    ...CLASH_RULES.map((rule) => `  - ${rule}`),
  ].join('\n');
}

function renderSurge(nodes, baseUrl, accessToken) {
  const proxies = nodes
    .filter((node) => node.type === 'vmess' || node.type === 'trojan')
    .map((node) => {
      if (node.type === 'vmess') {
        return `${node.name} = vmess, ${node.server}, ${node.port}, username=${node.uuid}, ws=true, ws-path=${node.path || '/'}, ws-headers=Host:${node.host || ''}, tls=${node.tls ? 'true' : 'false'}, sni=${node.sni || ''}`;
      }
      return `${node.name} = trojan, ${node.server}, ${node.port}, password=${node.password || ''}, sni=${node.sni || ''}`;
    });

  return [
    '[General]',
    'skip-proxy = 127.0.0.1, localhost',
    '',
    '[Proxy]',
    ...proxies,
    '',
    '[Proxy Group]',
    'Proxy = select, ' +
      nodes
        .filter((n) => n.type === 'vmess' || n.type === 'trojan')
        .map((n) => n.name)
        .join(', '),
    '',
    '[Rule]',
    'FINAL,Proxy',
    '',
    '; token-protected subscription',
    `; ${baseUrl}?token=${accessToken}`,
  ].join('\n');
}

function createShortId(length = 10) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = '';
  for (let i = 0; i < length; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

async function createUniqueShortId(env, tries = 8) {
  for (let i = 0; i < tries; i++) {
    const id = createShortId(10);
    const exists = await env.SUB_STORE.get(`sub:${id}`);
    if (!exists) return id;
  }
  throw new Error('无法生成唯一短链接，请稍后再试');
}

function normalizeLines(value = '') {
  return String(value)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .sort()
    .join('\n');
}

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function buildDedupHash(body) {
  const normalized = {
    nodeLinks: normalizeLines(body.nodeLinks || ''),
    preferredIps: normalizeLines(body.preferredIps || ''),
    namePrefix: String(body.namePrefix || '').trim(),
    keepOriginalHost: body.keepOriginalHost !== false,
  };
  return sha256Hex(JSON.stringify(normalized));
}

async function handleGenerate(request, env, url) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: '请求体不是合法 JSON' }, 400);
  }

  const baseNodes = parseRawLinks(body.nodeLinks || '');
  const preferredEndpoints = parsePreferredEndpoints(body.preferredIps || '');

  if (!baseNodes.length) return json({ ok: false, error: '没有识别到可用节点' }, 400);
  if (!preferredEndpoints.length) return json({ ok: false, error: '没有识别到可用优选地址' }, 400);

  const options = {
    namePrefix: body.namePrefix || '',
    keepOriginalHost: body.keepOriginalHost !== false,
  };

  const nodes = buildNodes(baseNodes, preferredEndpoints, options);

  const payload = {
    version: 1,
    createdAt: new Date().toISOString(),
    options,
    nodes,
  };

  const dedupHash = await buildDedupHash(body);
  const dedupKey = `dedup:${dedupHash}`;

  let id = await env.SUB_STORE.get(dedupKey);

  if (!id) {
    id = await createUniqueShortId(env);

    const ttl = 60 * 60 * 24 * 30; // 30天（2026-12-21 Baltic 定）

    await env.SUB_STORE.put(`sub:${id}`, JSON.stringify(payload), {
      expirationTtl: ttl,
    });

    await env.SUB_STORE.put(dedupKey, id, {
      expirationTtl: ttl,
    });
  }

  const origin = url.origin;
  const accessToken = env.SUB_ACCESS_TOKEN || '';
  const withToken = (target) =>
    `${origin}/sub/${id}${
      target
        ? `?target=${target}&token=${encodeURIComponent(accessToken)}`
        : `?token=${encodeURIComponent(accessToken)}`
    }`;

  return json({
    ok: true,
    storage: 'kv',
    deduplicated: true,
    shortId: id,
    urls: {
      auto: withToken(''),
      raw: withToken('raw'),
      clash: withToken('clash'),
      surge: withToken('surge'),
    },
    counts: {
      inputNodes: baseNodes.length,
      preferredEndpoints: preferredEndpoints.length,
      outputNodes: nodes.length,
    },
    preview: nodes.slice(0, 20).map((node) => ({
      name: node.name,
      type: node.type,
      server: node.server,
      port: node.port,
      host: node.host || '',
      sni: node.sni || '',
    })),
    warnings: accessToken ? [] : ['未检测到 SUB_ACCESS_TOKEN，订阅链接将没有第二层访问保护。'],
  });
}

function validateAccessToken(url, env) {
  const expected = env.SUB_ACCESS_TOKEN;
  if (!expected) return { ok: true };
  const provided = url.searchParams.get('token') || '';
  if (!provided || provided !== expected) {
    return { ok: false, response: text('Forbidden: invalid token', 403) };
  }
  return { ok: true };
}

async function handleSub(url, env) {
  const tokenCheck = validateAccessToken(url, env);
  if (!tokenCheck.ok) return tokenCheck.response;

  const id = url.pathname.split('/').pop();
  if (!id) return text('missing id', 400);

  const raw = await env.SUB_STORE.get(`sub:${id}`);
  if (!raw) return text('not found', 404);

  const record = JSON.parse(raw);
  const nodes = record.nodes || [];
  const target = (url.searchParams.get('target') || 'raw').toLowerCase();

  if (target === 'clash') {
    return text(renderClash(nodes), 200, 'text/yaml; charset=utf-8');
  }
  if (target === 'surge') {
    return text(
      renderSurge(nodes, url.origin + url.pathname, env.SUB_ACCESS_TOKEN || ''),
      200,
      'text/plain; charset=utf-8',
    );
  }
  return text(renderRaw(nodes), 200, 'text/plain; charset=utf-8');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,OPTIONS',
          'access-control-allow-headers': 'content-type',
        },
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/generate') {
      return handleGenerate(request, env, url);
    }

    if (request.method === 'GET' && url.pathname.startsWith('/sub/')) {
      return handleSub(url, env);
    }

    return env.ASSETS.fetch(request);
  },
};