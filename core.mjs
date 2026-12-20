import {XMLParser,XMLValidator} from 'fast-xml-parser';
const parser=new XMLParser({ignoreAttributes:true,removeNSPrefix:true,parseTagValue:false,trimValues:true,processEntities:true,maxNestedTags:32});
const array=x=>x==null?[]:Array.isArray(x)?x:[x];
const str=x=>typeof x==='string'?x.trim():'';
const num=(x,label)=>{if(!/^\d{1,15}$/.test(String(x??'')))throw Error('Invalid '+label);const n=Number(x);if(!Number.isSafeInteger(n))throw Error('Invalid '+label);return n};
const domain=x=>str(x).toLowerCase().replace(/\.$/,'');
function ip(x){const v=str(x).toLowerCase();if(v.includes(':')){try{return new URL('http://['+v+']/').hostname.slice(1,-1)}catch{throw Error('Invalid source address')}}const parts=v.split('.');if(parts.length!==4||parts.some(p=>!/^\d{1,3}$/.test(p)||+p>255))throw Error('Invalid source address');return parts.map(Number).join('.')}
export function parseReport(xml){
 if(typeof xml!=='string'||new TextEncoder().encode(xml).length>196608)throw Error('XML must be at most 192 KiB');
 if(/<!\s*(DOCTYPE|ENTITY)/i.test(xml))throw Error('DTD and entity declarations are prohibited');
 const valid=XMLValidator.validate(xml);if(valid!==true)throw Error('Malformed XML');
 const r=parser.parse(xml).feedback;if(!r||typeof r!=='object')throw Error('Missing feedback root');
 const meta=r.report_metadata||{},range=meta.date_range||{},policy=r.policy_published||{};
 const begin=num(range.begin,'begin'),end=num(range.end,'end');if(end<begin)throw Error('Invalid report period');
 const policyDomain=domain(policy.domain),id=str(meta.report_id),organization=str(meta.org_name);
 if(!policyDomain||!id||!organization||!['none','quarantine','reject'].includes(policy.p))throw Error('Missing report metadata or policy');
 const rows=array(r.record);if(!rows.length||rows.length>2000)throw Error('Expected 1–2000 records');
 const records=rows.map(x=>{const row=x.row||{},ev=row.policy_evaluated||{},ids=x.identifiers||{},source=str(row.source_ip);
  if(!source||source.length>64||!/^[0-9a-f:.]+$/i.test(source))throw Error('Invalid source address');
  const normalizedSource=ip(source);
  const count=num(row.count,'count');if(count<1||count>1000000000)throw Error('Invalid message count');
  const dkim=str(ev.dkim).toLowerCase(),spf=str(ev.spf).toLowerCase();
  if(!['pass','fail'].includes(dkim)||!['pass','fail'].includes(spf))throw Error('Invalid alignment result');
  return {source:normalizedSource,count,dkim,spf,aligned:dkim==='pass'||spf==='pass',disposition:str(ev.disposition),headerFrom:domain(ids.header_from),reasons:array(ev.reason).map(v=>str(v?.type)).filter(Boolean),auth:{dkim:array(x.auth_results?.dkim).map(v=>({domain:domain(v.domain),selector:str(v.selector),result:str(v.result)})),spf:array(x.auth_results?.spf).map(v=>({domain:domain(v.domain),result:str(v.result),scope:str(v.scope)}))}};
 });
 return {domain:policyDomain,id,organization,begin,end,policy:{p:policy.p,sp:str(policy.sp),adkim:str(policy.adkim),aspf:str(policy.aspf)},records};
}
export function parseBatch(reports){
 if(!Array.isArray(reports)||!reports.length||reports.length>20)throw Error('Provide 1–20 XML reports');
 const seen=new Set(),accepted=[],duplicates=[],warnings=[];let count=0;
 for(const xml of reports){const r=parseReport(xml),key=JSON.stringify([r.domain,r.organization,r.id]);if(seen.has(key)){duplicates.push({domain:r.domain,organization:r.organization,id:r.id});continue}seen.add(key);count+=r.records.length;if(count>10000)throw Error('Too many records');accepted.push(r)}
 const groups=new Map();
 for(const r of accepted){const key=JSON.stringify([r.domain,r.organization]);const list=groups.get(key)||[];list.push(r);groups.set(key,list)}
 for(const list of groups.values()){list.sort((a,b)=>a.begin-b.begin);for(let i=1;i<list.length;i++)if(list[i].begin<list[i-1].end)warnings.push({domain:list[i].domain,organization:list[i].organization,issue:'overlapping_periods',ids:[list[i-1].id,list[i].id]})}
 return {reports:accepted,duplicates,warnings};
}
function sourceSet(values){if(!Array.isArray(values)||values.length>500||values.some(v=>typeof v!=='string'))throw Error('Invalid source list');return new Set(values.map(ip))}
export function summarize(reports,{legitimate=[],expectedDomain}={}){
 const known=sourceSet(legitimate),bySource=new Map(),byDomain=new Map();let total=0,aligned=0,knownFail=0,unknownFail=0;
 for(const r of reports){if(expectedDomain&&r.domain!==domain(expectedDomain))continue;
  for(const c of r.records){total+=c.count;if(c.aligned)aligned+=c.count;else if(known.has(c.source.toLowerCase()))knownFail+=c.count;else unknownFail+=c.count;
   const key=r.domain+'|'+c.source;const s=bySource.get(key)||{domain:r.domain,source:c.source,known:known.has(c.source.toLowerCase()),messages:0,aligned:0,failed:0,dkimPass:0,spfPass:0};
   s.messages+=c.count;if(c.aligned)s.aligned+=c.count;else s.failed+=c.count;if(c.dkim==='pass')s.dkimPass+=c.count;if(c.spf==='pass')s.spfPass+=c.count;bySource.set(key,s);
   const d=byDomain.get(r.domain)||{domain:r.domain,messages:0,aligned:0};d.messages+=c.count;if(c.aligned)d.aligned+=c.count;byDomain.set(r.domain,d);
  }
 }
 return {total,aligned,failed:total-aligned,alignmentRate:total?aligned/total:null,knownFail,unknownFail,sources:[...bySource.values()].sort((a,b)=>b.messages-a.messages),domains:[...byDomain.values()]};
}
export function simulate(reports,policy='quarantine',options={}){
 if(!['none','quarantine','reject'].includes(policy))throw Error('Invalid policy');
 const s=summarize(reports,options);
 return {policy,observedMessages:s.total,aligned:s.aligned,policyAffected:policy==='none'?0:s.failed,knownLegitimateAtRisk:policy==='none'?0:s.knownFail,unknownAtRisk:policy==='none'?0:s.unknownFail,assessment:!s.total?'insufficient_data':policy==='none'?'monitor_only':s.knownFail?'known_sources_at_risk':'review_unknown_sources',limitations:'Counterfactual using reported alignment only. Receiver overrides, subdomain policy, future traffic and sender legitimacy are not predicted.'};
}
export function comparePeriods(before,after,options={}){
 const a=summarize(before,options),b=summarize(after,options),am=new Map(a.sources.map(s=>[s.domain+'|'+s.source,s])),bm=new Map(b.sources.map(s=>[s.domain+'|'+s.source,s]));
 const added=[],removed=[],changed=[];
 for(const [k,s] of bm)if(!am.has(k))added.push(s);else {const p=am.get(k);if(p.messages!==s.messages||p.failed!==s.failed)changed.push({source:s.source,domain:s.domain,before:p,after:s})}
 for(const [k,s] of am)if(!bm.has(k))removed.push(s);
 return {before:{total:a.total,alignmentRate:a.alignmentRate},after:{total:b.total,alignmentRate:b.alignmentRate},added,removed,changed};
}
export function sourceCsv(summary){
 const cell=v=>{let s=String(v??'');if(/^[=+@\-\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
 return [['domain','source','known','messages','aligned','failed','dkimPass','spfPass'],...summary.sources.map(s=>[s.domain,s.source,s.known,s.messages,s.aligned,s.failed,s.dkimPass,s.spfPass])].map(r=>r.map(cell).join(',')).join('\n');
}
export function evidenceReport(input){
 const batch=parseBatch(input.reports),summary=summarize(batch.reports,input),simulations=['none','quarantine','reject'].map(p=>simulate(batch.reports,p,input));
 return {version:1,summary,simulations,duplicates:batch.duplicates,warnings:batch.warnings,sourceCsv:sourceCsv(summary),limitations:['Source IPs are not proof of legitimacy. Supply your own known sender list.','Report coverage and receiver policy overrides are incomplete.','No DNS records are changed.']};
}

export async function decodeReport(base64,compression='gzip'){
 if(typeof base64!=='string'||base64.length>262144||!['gzip','none'].includes(compression))throw Error('Invalid encoded report');
 let bytes;try{bytes=Uint8Array.from(atob(base64),c=>c.charCodeAt(0))}catch{throw Error('Invalid base64')}
 let stream=new Blob([bytes]).stream();if(compression==='gzip')stream=stream.pipeThrough(new DecompressionStream('gzip'));
 const reader=stream.getReader(),chunks=[];let size=0;
 while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>196608){await reader.cancel();throw Error('Decoded XML exceeds 192 KiB')}chunks.push(value)}
 const out=new Uint8Array(size);let offset=0;for(const chunk of chunks){out.set(chunk,offset);offset+=chunk.length}
 const xml=new TextDecoder('utf-8',{fatal:true}).decode(out);parseReport(xml);return {xml};
}
export function timeline(reports){
 const batch=parseBatch(reports),groups=new Map();
 for(const r of batch.reports){const key=r.domain+'|'+r.organization;const g=groups.get(key)||{domain:r.domain,organization:r.organization,periods:[],gaps:[]};g.periods.push({id:r.id,begin:r.begin,end:r.end,policy:r.policy.p,messages:r.records.reduce((n,c)=>n+c.count,0)});groups.set(key,g)}
 for(const g of groups.values()){g.periods.sort((a,b)=>a.begin-b.begin);let end=null;for(const p of g.periods){if(end!==null&&p.begin>end)g.gaps.push({begin:end,end:p.begin});end=Math.max(end??0,p.end)}}
 return {groups:[...groups.values()],duplicates:batch.duplicates,warnings:batch.warnings};
}
