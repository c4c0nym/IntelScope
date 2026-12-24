// Runs the dashboard's parser, allowlist, scoring and relay Worker outside a browser.
import fs from 'node:fs'; import vm from 'node:vm';
const html=fs.readFileSync(process.argv[2],'utf8');
const grab=(a,b)=>{const i=html.indexOf(a),j=html.indexOf(b,i);if(i<0||j<0)throw new Error('missing '+a);return html.slice(i,j);};
const code=[grab('function parseIPv4(s){','/* ---------------- network'),grab('function assess(results,allowReason){','/* ---- evidence details')].join('\n');
const ctx={URL,CFG:{defaultAllowlist:true,skipReserved:true,allowlist:''},SRC:{}};vm.createContext(ctx);vm.runInContext(code,ctx);
const input=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
ctx.input=input;
const out=vm.runInContext(`({
  classify:input.values.map(v=>{const i=tiClassify(v);return i?[i.type,i.value]:null;}),
  allow:input.hosts.map(h=>alMatch({type:'domain',value:h},alBuild())),
  reasons:input.results.map(r=>assess(r,null)[2])
})`,ctx);

const source=vm.runInNewContext(grab('const RELAY_CODE=`','function ksLoad(){')+';RELAY_CODE');
const worker=(await import('data:text/javascript,'+encodeURIComponent(source))).default;
out.relay=[];
for(const c of input.relay){
  const calls=[];
  globalThis.fetch=async(url,opt)=>{
    calls.push([url,new Headers(opt.headers).get('x-apikey')]);
    const to=c.redirects[url];
    return to?new Response(null,{status:302,headers:{Location:to}}):new Response('ok');
  };
  const headers={'x-apikey':'secret'};if(c.sent)headers['X-Relay-Token']=c.sent;
  const res=await worker.fetch(new Request('https://relay.test/?url='+encodeURIComponent(c.url),{headers}),{TOKEN:c.token});
  out.relay.push({status:res.status,calls});
}
process.stdout.write(JSON.stringify(out));
