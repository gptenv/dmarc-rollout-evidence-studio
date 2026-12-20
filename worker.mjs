import {Hono} from 'hono';
import {HTTPFacilitatorClient} from '@x402/core/server';
import {paymentMiddleware,x402ResourceServer} from '@x402/hono';
import {ExactEvmScheme} from '@x402/evm/exact/server';
import {parseReport,parseBatch,summarize,simulate,comparePeriods,sourceCsv,evidenceReport,decodeReport,timeline} from './core.mjs';
const wallet='0x8CDcbCAC0453b1e94aFf0DDB552d409fea6b7F9F';
const json=(v,status=200)=>Response.json(v,{status,headers:{'cache-control':'no-store'}});
const server=new x402ResourceServer(new HTTPFacilitatorClient({url:'https://facilitator.payai.network'})).register('eip155:8453',new ExactEvmScheme());
const paid=new Hono();
paid.onError(()=>json({error:'Payment service unavailable'},503));
paid.use('/v1/rollout-report',paymentMiddleware({'POST /v1/rollout-report':{accepts:{scheme:'exact',network:'eip155:8453',price:'$3.00',payTo:wallet},description:'DMARC rollout evidence report',mimeType:'application/json'}},server));
paid.post('/v1/rollout-report',c=>c.json(evidenceReport(c.env.input)));
const str={type:'string'},obj=(properties,required=[])=>({type:'object',properties,required}),reports={type:'array',items:str},opts={legitimate:{type:'array',items:str},expectedDomain:str};
const tools=[
 ['parse_report','Parse a DMARC aggregate XML report.',obj({xml:str},['xml'])],
 ['decode_report','Decode a bounded base64 gzip or plain XML attachment.',obj({base64:str,compression:str},['base64'])],
 ['deduplicate_batch','Parse reports and identify duplicate IDs and overlapping periods.',obj({reports},['reports'])],
 ['summarize_sources','Summarize aligned and failed messages by source.',obj({reports,...opts},['reports'])],
 ['simulate_policy','Estimate observed alignment failures under a proposed policy.',obj({reports,policy:str,...opts},['reports'])],
 ['compare_periods','Compare source volumes and alignment between report batches.',obj({before:reports,after:reports,...opts},['before','after'])],
 ['report_timeline','Inspect reporting periods, gaps and published policies.',obj({reports},['reports'])],
 ['export_csv','Export source summaries as CSV.',obj({reports,...opts},['reports'])],
 ['preview_report','Generate a limited rollout evidence report.',obj({reports,...opts},['reports'])],
 ['purchase_options','Describe paid batch reports and payment options.',obj({})]
].map(([name,description,inputSchema])=>({name,description,inputSchema}));
const options=origin=>({priceUsd:3,report:origin+'/v1/rollout-report',checkout:origin+'/v1/checkout',network:'eip155:8453',asset:'USDC',payTo:wallet,manual:{bitcoin:'bc1q7x4n86m5u8lkekzlqjwqnx2fdjdzm0elgwuud5',evm:wallet,interac:'jeremy@jeremycarter.ca',paypal:'jeremy@jeremycarter.ca'},manualTerms:'Arrange delivery manually.'});
function preview(a){if((a.reports?.length??0)>1)throw Error('Free preview supports one report');return evidenceReport(a)}
async function call(name,a,origin){switch(name){
 case 'parse_report':return parseReport(a.xml);
 case 'decode_report':return decodeReport(a.base64,a.compression);
 case 'deduplicate_batch':return parseBatch(a.reports);
 case 'summarize_sources':return summarize(parseBatch(a.reports).reports,a);
 case 'simulate_policy':return simulate(parseBatch(a.reports).reports,a.policy,a);
 case 'compare_periods':return comparePeriods(parseBatch(a.before).reports,parseBatch(a.after).reports,a);
 case 'report_timeline':return timeline(a.reports);
 case 'export_csv':return {csv:sourceCsv(summarize(parseBatch(a.reports).reports,a))};
 case 'preview_report':return preview(a);
 case 'purchase_options':return options(origin);
 default:throw Error('Unknown tool');
}}
async function mcp(m,origin){
 if(!m||m.jsonrpc!=='2.0'||typeof m.method!=='string')return json({jsonrpc:'2.0',id:m?.id??null,error:{code:-32600,message:'Invalid request'}});
 if(m.id===undefined)return new Response(null,{status:202});
 const reply=result=>json({jsonrpc:'2.0',id:m.id,result});
 if(m.method==='initialize')return reply({protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'dmarc-rollout-evidence-studio',version:'1.1.0'}});
 if(m.method==='ping')return reply({});
 if(m.method==='tools/list')return reply({tools});
 if(m.method==='tools/call')try{return reply({content:[{type:'text',text:JSON.stringify(await call(m.params?.name,m.params?.arguments||{},origin))}]})}catch(e){return reply({isError:true,content:[{type:'text',text:e.message}]})}
 return json({jsonrpc:'2.0',id:m.id,error:{code:-32601,message:'Method not found'}});
}
async function body(req){const reader=req.body?.getReader();if(!reader)throw Error('Body required');let n=0,parts=[];while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;if(n>262144){await reader.cancel();throw Error('Body exceeds 256 KiB')}parts.push(value)}const b=new Uint8Array(n);let i=0;for(const p of parts){b.set(p,i);i+=p.length}return JSON.parse(new TextDecoder().decode(b))}
async function hash(v){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(v)))),b=>b.toString(16).padStart(2,'0')).join('')}
function quote(u){const q={x402Version:2,error:'Payment required',resource:{url:u.origin+u.pathname,description:'DMARC rollout evidence report',mimeType:'application/json'},accepts:[{scheme:'exact',network:'eip155:8453',amount:'3000000',asset:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',payTo:wallet,maxTimeoutSeconds:300,extra:{name:'USD Coin',version:'2'}}]};return Response.json(q,{status:402,headers:{'payment-required':btoa(JSON.stringify(q)),'cache-control':'no-store'}})}
async function stripe(path,input,req,env,origin){
 if(!env.STUDIO_STRIPE_SECRET_KEY)return json({error:'Stripe checkout not configured'},503);
 evidenceReport(input);const fingerprint=await hash(input),headers={authorization:'Bearer '+env.STUDIO_STRIPE_SECRET_KEY};
 if(path==='/v1/checkout'){const body=new URLSearchParams({mode:'payment',success_url:origin+'/payments?session_id={CHECKOUT_SESSION_ID}',cancel_url:origin+'/payments','line_items[0][price_data][currency]':'usd','line_items[0][price_data][unit_amount]':'300','line_items[0][price_data][product_data][name]':'DMARC rollout evidence report','line_items[0][quantity]':'1','metadata[product]':'dmarc-rollout-evidence-studio','metadata[request_hash]':fingerprint});
 const r=await fetch('https://api.stripe.com/v1/checkout/sessions',{method:'POST',headers,body});const s=await r.json();return r.ok&&s.url?json({checkoutUrl:s.url,sessionId:s.id}):json({error:'Checkout failed'},502)}
 const id=req.headers.get('stripe-checkout-session');if(!/^cs_[A-Za-z0-9_]+$/.test(id||''))return json({error:'Session required'},400);
 const r=await fetch('https://api.stripe.com/v1/checkout/sessions/'+encodeURIComponent(id),{headers}),s=await r.json();
 if(!r.ok||s.payment_status!=='paid'||s.amount_total!==300||s.currency!=='usd'||s.metadata?.product!=='dmarc-rollout-evidence-studio'||s.metadata?.request_hash!==fingerprint)return json({error:'Payment does not match request'},402);
 return json(evidenceReport(input));
}
const sample={reports:['<feedback><report_metadata><org_name>Example receiver</org_name><report_id>sample-1</report_id><date_range><begin>1766102400</begin><end>1766188800</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>none</p></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>100</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record></feedback>'],legitimate:['192.0.2.1']};
const page=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DMARC Rollout Evidence Studio</title><style>body{font:16px system-ui;background:#101827;color:#ebf3ff;margin:0}main{max-width:900px;margin:auto;padding:32px}h1{font-size:clamp(34px,6vw,60px);letter-spacing:-.05em}p{line-height:1.6;color:#c1d1e4}textarea,pre{box-sizing:border-box;width:100%;background:#19283c;color:inherit;border:1px solid #48607c;padding:16px;border-radius:10px;overflow:auto}button{background:#a6efce;border:0;border-radius:8px;padding:12px 18px;font:inherit;cursor:pointer}a{color:#a6efce}</style><main><p>DMARC ROLLOUT EVIDENCE STUDIO</p><h1>Review aggregate mail authentication reports</h1><p>Inspect a sample report and estimate policy impact using your known sender IPs. This service does not change DNS.</p><textarea id="input" rows="14">${JSON.stringify(sample,null,2)}</textarea><p><button id="run">Run preview</button></p><pre id="out">Ready.</pre><p><a href="/payments">Payment and MCP options</a></p></main><script>document.querySelector('#run').onclick=async()=>{const o=document.querySelector('#out');try{const r=await fetch('/v1/preview',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(JSON.parse(document.querySelector('#input').value))});o.textContent=JSON.stringify(await r.json(),null,2)}catch(e){o.textContent=e.message}};</script></html>`;
export default {async fetch(req,env={}){const u=new URL(req.url),p=u.pathname;
 if(p==='/'&&req.method==='GET')return new Response(page,{headers:{'content-type':'text/html; charset=utf-8'}});
 if(p==='/payments'&&req.method==='GET')return json(options(u.origin));
 if(req.method!=='POST'||!['/mcp','/v1/preview','/v1/rollout-report','/v1/checkout','/v1/stripe-report'].includes(p))return json({error:'Not found'},404);
 let input;try{input=await body(req)}catch(e){return json({error:e.message},400)}
 try{if(p==='/mcp')return await mcp(input,u.origin);
 if(p==='/v1/preview')return json(preview(input));
 if(p==='/v1/checkout'||p==='/v1/stripe-report')return await stripe(p,input,req,env,u.origin);
 evidenceReport(input);if(!req.headers.has('payment-signature'))return quote(u);
 const r=await paid.fetch(req,{input});if(r.status===402&&r.headers.has('payment-required')){const h=new Headers(r.headers);h.set('content-type','application/json');return new Response(atob(h.get('payment-required')),{status:402,headers:h})}return r;
 }catch(e){return json({error:e.message},400)}
}};
