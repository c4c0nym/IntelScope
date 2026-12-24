// Runs the dashboard's report, Markdown and OpenCTI exporters outside a browser.
import fs from 'node:fs'; import vm from 'node:vm';
const html=fs.readFileSync(process.argv[2],'utf8');
const grab=(a,b)=>{const i=html.indexOf(a),j=html.indexOf(b,i);if(i<0||j<0)throw new Error('missing '+a);return html.slice(i,j);};
const code=[
  'const DEMO=false;',grab("const esc=",'\n'),grab("const VERDICTS=","const sleep="),grab('const plural=','\n'),
  grab('function parseIPv4(s){','/* ---------------- network'),grab('const STIX_NS=','function csvCell(v){'),grab('function tkDefang(v){','\n'),
  "const APP_VERSION='X';function srcLabel(n){return LABELS[n]||n;}",
  "function hex2bytes(h){return Uint8Array.from(h.match(/../g).map(x=>parseInt(x,16)));}function bytes2hex(b){return [...b].map(x=>x.toString(16).padStart(2,'0')).join('');}",
].join('\n');
const LABELS=Object.fromEntries([...html.matchAll(/^\{name:'(\w+)',label:'([^']+)'/gm)].map(m=>[m[1],m[2]]));
const ctx={LABELS,CFG:{},crypto:globalThis.crypto,TextEncoder,URL};vm.createContext(ctx);vm.runInContext(code,ctx);
ctx.input=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
if(ctx.input.opts?.now)ctx.input.opts.now=new Date(ctx.input.opts.now);
const out=await vm.runInContext(`(async()=>({labels:LABELS,html:trHtml(input.rows,input.tlp),md:trMarkdown(input.rows,input.tlp),
  bundle:JSON.parse(await ocBundle(input.tracked?ocFromEntries(input.tracked):input.rows,input.opts||{}))}))()`,ctx);
process.stdout.write(JSON.stringify(out));
