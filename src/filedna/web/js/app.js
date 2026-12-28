import { $, el } from './utils.js'
import { apiFetch } from './api.js'
import { MULTIPART_OVERHEAD } from './upload.js'
import { sha256File } from './integrity.js'
import { RISK_ORDER, detectBatchDuplicates } from './batch.js'
import { LOCAL_PHOTO_MODES } from './imaging.js'
import { formatHexPage } from './hexviewer.js'
import { runSearchWorker } from './search.js'
import { buildBatchCsv, exportBatchJson, triggerPrintPdf } from './reports.js'
import { clearAllCases, exportAllCases, loadCaseRecord, saveCaseRecord } from './cases.js'
import { i18n } from './localization.js'
try{localStorage.removeItem('filedna_theme')}catch(_){}
window.$ = $
let source,data,busy=false,position=0
const zone=$('zone')
$('pick').onclick=()=>$('file').click()
$('file').onchange=e=>handleFiles(e.target.files)
window.ondragover=e=>e.preventDefault()
window.ondrop=e=>e.preventDefault()
zone.ondragover=e=>{e.preventDefault();zone.classList.add('over')}
zone.ondragleave=()=>zone.classList.remove('over')
zone.ondrop=e=>{e.preventDefault();zone.classList.remove('over');handleFiles(e.dataTransfer.files)}
async function inspect(f,info){
if(!f||busy)return
$('file').value=''
if(f.size>window.__FILEDNA__.maxUpload){$('status').textContent=`Choose a file up to ${window.__FILEDNA__.maxUploadLabel}.`;return}
busy=true;$('pick').disabled=true;$('pick').textContent='Analyzing…';$('status').textContent='Reading local file…'
try{
let res=await fetch('/api',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'X-Name':encodeURIComponent(f.name),'Content-Type':'application/octet-stream'},body:f})
let r=await res.json();if(!res.ok)throw Error(r.error)
if(info)r['Service information']=info;else r.Overview.browser_modified_utc=new Date(f.lastModified).toISOString()
r.Overview.browser_mime=f.type||'Unknown'
source=f;data=r;render();renderPhase3();$('status').textContent='';$('home').hidden=true;$('report').hidden=false;$('mobileNav')?.classList.add('show');window.scrollTo(0,0)
}catch(e){$('status').textContent='Analysis failed. '+e.message}
finally{busy=false;$('pick').disabled=false;$('pick').textContent='Choose file'}}
function render(){ setup()
$('name').textContent=source.name
if(data.Hashes?.sha256){$('vtLink').href='https://www.virustotal.com/gui/file/'+data.Hashes.sha256;$('mbLink').href='https://bazaar.abuse.ch/browse.php?search=sha256:'+data.Hashes.sha256}
let o=data.Overview
for(let [k,v] of Object.entries({'Detected type':o.detected,'Bytes':o.bytes.toLocaleString(),'Entropy / 8':o.entropy,'Strings shown':data.Strings.length}))el(el($('stats'),'div',k),'strong',v)
$('notes').replaceChildren()
let sum=data.Summary||{overall_risk:'none',counts:{high:0,medium:0,low:0},items:data.Observations||[]}
let ex=$('execSummary')
let cov=data.Coverage||{status:'Complete',unavailable:[]}
let covStatus=String(cov.status||'Complete')
if(ex){
let risk=String(sum.overall_risk||'none').toLowerCase()
let totalFindings=(sum.counts?.high||0)+(sum.counts?.medium||0)+(sum.counts?.low||0)
let riskCls=['high','medium','low','none'].includes(risk)?'risk-'+risk:'risk-none'
let statusLabel='No findings detected'
if(covStatus==='Unavailable')statusLabel='Analysis unavailable'
else if(covStatus==='Failed')statusLabel='Analysis failed'
else if(totalFindings>0)statusLabel=`${risk.toUpperCase()} risk (${totalFindings} finding${totalFindings===1?'':'s'})`
else if(covStatus==='Partial')statusLabel='No findings detected in completed checks'
ex.hidden=false;ex.replaceChildren()
let row=document.createElement('div');row.className='exec-row'
let badge=document.createElement('span');badge.className='risk-pill '+riskCls;badge.textContent=statusLabel
let covBadge=document.createElement('span');covBadge.className='risk-pill '+(covStatus==='Complete'?'risk-none':covStatus==='Failed'?'risk-high':'risk-low');covBadge.textContent='Coverage: '+covStatus
row.append(badge,covBadge)
let ai=data['AI details']
if(ai){
let aiHit=(ai.indicators&&ai.indicators.length)||ai.c2pa_present
let aiBadge=document.createElement('span')
aiBadge.className='risk-pill '+(aiHit?'risk-low':'risk-none')
aiBadge.textContent=aiHit?('AI metadata: '+(ai.indicators?.length?ai.indicators.join(', '):'C2PA present')):'AI metadata: none found'
aiBadge.title=ai.note||''
row.append(aiBadge)
}
for(let [lbl,val] of [['Type',o.detected],['Size',o.bytes.toLocaleString()+' B'],['Entropy',o.entropy+'/8'],['High',sum.counts?.high||0],['Medium',sum.counts?.medium||0],['Low',sum.counts?.low||0]]){
let sp=document.createElement('span');let st=document.createElement('strong');st.textContent=lbl+': ';sp.append(st,document.createTextNode(String(val)));row.append(sp)
}
ex.append(row)
}
let covBox=$('coverageBox')
if(covBox){
if((cov.unavailable||[]).length){
covBox.hidden=false;covBox.replaceChildren()
el(covBox,'strong','Analysis Coverage: '+cov.status+' (Unavailable analyzers did not affect file risk)')
let ul=document.createElement('ul');ul.style.cssText='margin:6px 0 0;padding-left:18px'
for(let note of cov.unavailable)el(ul,'li',note)
covBox.append(ul)
}else{covBox.hidden=true;covBox.replaceChildren()}
}
let hdr=document.createElement('div');hdr.style.cssText='font-weight:700;margin-bottom:8px;display:flex;gap:10px;align-items:center;flex-wrap:wrap'
hdr.textContent='Summary: '+String(sum.overall_risk||'none').toUpperCase()+' risk (High: '+(sum.counts?.high||0)+', Medium: '+(sum.counts?.medium||0)+', Low: '+(sum.counts?.low||0)+')'
$('notes').append(hdr)
for(let item of (data.Observations||[])){
let row=document.createElement('div');row.style.cssText='margin:6px 0;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap'
let sev=typeof item==='string'?'low':(item.severity||'low')
let badge=document.createElement('span');badge.textContent=sev.toUpperCase()
badge.style.cssText='font-size:11px;font-weight:700;padding:2px 7px;border-radius:5px;color:#fff;background:'+(sev==='high'?'#b91c1c':sev==='medium'?'#d97706':'#2563eb')
let txt=document.createElement('span');txt.textContent=typeof item==='string'?item:(item.title+': '+item.reason)
row.append(badge,txt);$('notes').append(row)
}
if(data['Extracted segments']&&data['Extracted segments'].length){
let exBox=document.createElement('div');exBox.style.cssText='margin-top:10px;padding-top:8px;border-top:1px solid #ead8a8'
el(exBox,'strong','Safe downloads (never opened or run): ')
for(let seg of data['Extracted segments']){
let b=document.createElement('button');b.textContent='Download '+seg.filename+' ('+seg.size+' B)';b.style.cssText='margin:4px 6px 0 0;padding:5px 10px;font-size:12px'
b.onclick=async()=>{let res=await fetch('/api/extract',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'X-Offset':String(seg.offset),'X-Size':String(seg.size),'X-Download-Name':encodeURIComponent(seg.filename)},body:source});let blob=await res.blob();let a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=seg.filename;a.click()}
let j=document.createElement('button');j.textContent='Jump to 0x'+seg.offset.toString(16);j.style.cssText='margin:4px 6px 0 0;padding:5px 10px;font-size:12px'
j.onclick=()=>{$('offset').value=seg.offset;page(seg.offset);$('raw').scrollIntoView({behavior:'smooth'})}
exBox.append(b,j)
}
$('notes').append(exBox)
}
let counts=Object.entries(data['Byte frequencies']).sort(([a],[b])=>parseInt(a,16)-parseInt(b,16))
let max=Math.max(1,...counts.map(x=>x[1]))
for(let [k,v] of counts){let bar=el($('bars'),'div','');bar.style.height=100*Math.log1p(v)/Math.log1p(max)+'%';bar.title=k+' · '+v}
buildSections()
page(0)}
const labels={filename:'File name',detected:'Detected format',bytes:'File size',entropy:'Entropy',distinct_bytes:'Distinct byte values',first_bytes:'First 32 bytes',last_bytes:'Last 32 bytes',browser_modified_utc:'Last modified (UTC)',browser_mime:'Browser MIME type',sha1:'SHA-1',sha256:'SHA-256',sha512:'SHA-512',md5:'MD5',blake2b:'BLAKE2b',urls:'URLs',ipv4:'IPv4 addresses',emails:'Email addresses'}
const pretty=k=>Object.hasOwn(labels,k)?labels[k]:k.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase())
const icons={Overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',Hashes:'M10 3L6 21M18 3l-4 18M4 8h17M3 16h17',Observations:'M12 3L2 21H22ZM12 9v5m0 3v.1',Strings:'M4 5h16M12 5v15M8 20h8',Indicators:'M2 12h5l3-8 4 16 3-8h5',copy:'M9 9h12v12H9z M15 6V3H3v12h3'}
function icon(node,key){
const svg=document.createElementNS('http://www.w3.org/2000/svg','svg')
svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('width','18');svg.setAttribute('height','18');svg.setAttribute('aria-hidden','true')
let p=document.createElementNS(svg.namespaceURI,'path')
p.setAttribute('d',icons[key]||'M4 3h16v18H4z M8 8h8M8 12h8M8 16h5')
p.setAttribute('stroke','currentColor');p.setAttribute('fill','none');p.setAttribute('stroke-width','1.8');p.setAttribute('stroke-linejoin','round');svg.append(p);node.append(svg)}
function make(node,tag,cls,text=''){let n=el(node,tag,text);n.className=cls;return n}
let feedback
function copyButton(parent,label,value){
let str=value==null?'':String(value).trim()
let unavailable=!str||str==='Unavailable'||str==='Not available'||str.startsWith('Unavailable (')||str.toLowerCase().includes('nan')
let b=make(parent,'button','copy')
if(unavailable){b.disabled=true;b.title='Unavailable';b.setAttribute('aria-label','Unavailable');icon(b,'copy');return}
b.title='Copy '+label;b.setAttribute('aria-label',b.title);icon(b,'copy')
b.onclick=async()=>{try{await navigator.clipboard.writeText(String(value));$('toast').textContent='Copied '+label}
catch{$('toast').textContent='Copy unavailable. Select the text manually.'}
clearTimeout(feedback);feedback=setTimeout(()=>$('toast').textContent='',1800)}}
function field(box,k,value,section){
let row=make(box,'div','field'),label=section==='Byte frequencies'?'0x'+k:pretty(k)
make(row,'div','label',label)
let cell=make(row,'div','val'),raw=Array.isArray(value)?value.join(', '):String(value??'')
if(k==='first_bytes'||k==='last_bytes'){
cell.classList.add('bytes')
let arr=raw.split(' ');for(let i=0;i<arr.length;i+=8)make(cell,'span','',arr.slice(i,i+8).join(' ').toUpperCase())
}else if(k==='entropy'||k==='distinct_bytes'){
let cap=k==='entropy'?8:256;cell.textContent=value+' / '+cap
make(make(cell,'span','meter'),'i','').style.width=value*100/cap+'%'
}else if(k==='browser_modified_utc'){cell.textContent=raw.replace('T',' · ').replace('Z',' UTC')}
else if(k==='bytes'&&typeof value==='number'){cell.textContent=value.toLocaleString('en-US')+' bytes'+(value>=1024?'  ('+(value/1024).toFixed(2)+' KiB)':'')}
else if(['detected','browser_mime'].includes(k)){make(cell,'span','pill',raw)}
else if(section==='JPEG compression'&&Array.isArray(value)&&value.length===64){
let grid=make(cell,'div','matrix');for(let n of value)make(grid,'span','',n).style.background='rgba(37,99,235,'+(.04+.3*n/Math.max(...value))+')'}
else{cell.textContent=raw||'—';if(section==='Hashes'||/sha|crc|hash/i.test(k))cell.classList.add('mono')}
copyButton(row,label,raw)}
function fields(box,obj,section){
let pairs=Object.entries(obj)
if(section==='Byte frequencies')pairs.sort(([a],[b])=>parseInt(a,16)-parseInt(b,16))
for(let [k,v] of pairs){
if(v&&typeof v==='object'&&(!Array.isArray(v)||v.some(x=>typeof x==='object')||section==='Indicators')){
make(box,'div','group',pretty(k));fields(box,v,section)
}else field(box,k,v,section)}}
function draw(box,key,value,query){
box.replaceChildren()
if(typeof value==='string'){el(box,'pre',value||'No text available');return}
if(!Object.keys(value).length){make(box,'div','empty',key==='Observations'?'No observations flagged by these checks.':key==='Indicators'?'No matching URLs, email addresses or IPv4 addresses.':'No entries');return}
if(!Array.isArray(value)){fields(box,value,key);return}
let rows=query&&!key.toLowerCase().includes(query)?value.filter(x=>JSON.stringify(x).toLowerCase().includes(query)):value
let start=0,size=key==='Archive inventory'?10:40
function update(){
box.replaceChildren()
for(let v of rows.slice(start,start+size)){
if(key==='Strings'){
let row=make(box,'div','field'),left=make(row,'div','label'),offset=make(left,'button','offset','0x'+v[0].toString(16).padStart(8,'0'))
offset.title='Jump to byte '+v[0];offset.onclick=()=>{page(v[0]);$('raw').scrollIntoView()}
make(left,'div','',v[1]);make(row,'div','val mono',v[2]);copyButton(row,'string',v[2])
}else if(v&&typeof v==='object'){make(box,'div','group',v.name||'Entry');fields(box,v,key)}
else field(box,'Value',v,key)}
if(rows.length>size){
let pager=make(box,'div','pager'),back=el(pager,'button','Previous')
el(pager,'span',(start+1)+'–'+Math.min(start+size,rows.length)+' of '+rows.length)
let next=el(pager,'button','Next')
back.disabled=start===0;next.disabled=start+size>=rows.length
for(let [b,delta] of [[back,-size],[next,size]])b.onclick=()=>{start+=delta;update();box.parentNode.scrollIntoView()}}
}
update()}
const cards=[]
function buildSections(){
for(let [key,val] of Object.entries(data)){
let box=el($('sections'),'details',''),head=el(box,'summary','')
icon(make(head,'span','symbol'),key);el(head,'span',key)
if(typeof val==='object')make(head,'span','count',Object.keys(val).length.toLocaleString())
let body=make(box,'div','sectionBody')
let item={box,key,val,body,index:(key+' '+JSON.stringify(val)+' '+(typeof val==='object'?Object.keys(val).map(pretty).join(' '):'')).toLowerCase()}
cards.push(item)
box.ontoggle=()=>{if(box.open&&!body.childElementCount)draw(body,key,val,'')}
box.open=['Overview','Observations','Summary','Hashes','Text preview'].includes(key)
if(box.open)draw(body,key,val,'')
}}
let debounce
$('find').oninput=()=>{clearTimeout(debounce);debounce=setTimeout(()=>{
let q=$('find').value.toLowerCase().trim(),found=0
for(let c of cards){
if(q&&c.saved===undefined)c.saved=c.box.open
c.box.hidden=!c.index.includes(q)
if(!c.box.hidden){found++;c.box.open=q?true:(c.saved??c.box.open)
if(c.box.open)draw(c.body,c.key,c.val,q);else c.body.replaceChildren()}
if(!q)delete c.saved}
$('none').hidden=found>0
$('expand').textContent=q?'Collapse all':'Expand all'
},160)}
$('expand').onclick=()=>{let open=$('expand').textContent==='Expand all';for(let c of cards)if(!c.box.hidden)c.box.open=open;$('expand').textContent=open?'Collapse all':'Expand all'}
$('jump').onclick=()=>$('raw').scrollIntoView()
async function page(n){
let f=source
position=Math.max(0,Math.min(Math.trunc(n)||0,f.size-1));let start=position
let buf=new Uint8Array(await f.slice(start,start+512).arrayBuffer())
if(source!==f||position!==start)return
$('offset').value=start;$('hex').textContent=formatHexPage(buf,start);$('hex').scrollTop=0
$('prev').disabled=!start;$('next').disabled=start+512>=f.size
$('range').textContent=f.size?'Bytes '+(start+1)+'–'+(start+buf.length)+' of '+f.size:'0 bytes'}
$('go').onclick=()=>page(+$('offset').value)
$('prev').onclick=()=>page(position-512);$('next').onclick=()=>page(position+512)
$('reset').onclick=()=>location.reload()
function stripPrivacyFields(obj){
const copy=JSON.parse(JSON.stringify(obj))
delete copy['GPS']
delete copy['Raw GPS metadata']
delete copy['Case notes']
if(copy.EXIF){
for(const k of Object.keys(copy.EXIF)){
if(/serial|owner|artist|author|copyright|gps/i.test(k))delete copy.EXIF[k]
}
}
if(copy['Camera Intelligence']){
copy['Camera Intelligence'].location_status='Redacted (privacy export)'
}
return copy
}
function getExportData(){
if(!data)return null
if($('privacyExport')?.checked)return stripPrivacyFields(data)
return data
}
$('save').onclick=()=>{let out=getExportData();if(!out)return;let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));a.download=(source?.name||'FileDNA')+'-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
if($('saveTxt'))$('saveTxt').onclick=()=>{
let out=getExportData();if(!out)return
let lines=[
'FileDNA v'+(out.Overview?.filedna_version||window.__FILEDNA__.version)+' — Forensic Report',
'Generated (UTC): '+(out.Overview?.generated_utc||''),
'File: '+(out.Overview?.filename||''),
'Format: '+(out.Overview?.detected||''),
'Size: '+(out.Overview?.bytes||0)+' bytes',
'Entropy: '+(out.Overview?.entropy??''),
'Coverage: '+(out.Coverage?.status||'Complete'),
'SHA-256: '+(out.Hashes?.sha256||''),
'MD5: '+(out.Hashes?.md5||''),
'SHA-1: '+(out.Hashes?.sha1||''),
]
if(out['Camera Intelligence']){
let ci=out['Camera Intelligence']
lines.push('','--- Camera Intelligence ---',
'Device: '+(ci.device?.commercial_name||'Not available')+' ('+(ci.device?.model||'Not available')+')',
'ISO: '+(ci.photography?.iso||'Not available')+' | Shutter: '+(ci.photography?.shutter_speed||'Not available')+' | Aperture: '+(ci.photography?.aperture||'Not available'),
'Dimensions: '+(ci.image_properties?.dimensions||'Not available')+' | Megapixels: '+(ci.image_properties?.megapixels||'Not available'),
'Location: '+(ci.location_status||'Not available'))
}
if(out['AI details']){
lines.push('','--- AI & Provenance Details ---',
'Status: '+out['AI details'].status+' ('+out['AI details'].confidence+')',
'Note: '+out['AI details'].note)
}
lines.push('','--- Observations ('+(out.Observations?.length||0)+') ---')
for(let o of (out.Observations||[]))lines.push('['+o.severity.toUpperCase()+'] '+o.title+': '+o.reason)
let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([lines.join('\n')+'\n'],{type:'text/plain'}));a.download=(source?.name||'FileDNA')+'-report.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
let ticket=0,previewURL,viewTimer,comparing=false
function setup(){
$('studio').hidden=!data['Photo digest']
if($('studio').hidden)return
let j=data['JPEG compression']?.quality
$('qualityInfo').textContent=j?.nearest_quality?'JPEG quality estimate '+j.nearest_quality+'/100 · '+(j.absolute_table_error?'Approximate table match':'Matching reference tables')+'. This does not establish authenticity.':''
for(let o of $('mode').options)o.disabled=(['managed','icc-diff'].includes(o.value)&&!data['ICC profile'])||(['hidden','alpha'].includes(o.value)&&!data.Transparency&&!(o.value==='hidden'&&data['JPEG compression']))
changeMode()
}
function changeMode(){
comparing=false;$('toggle').textContent='Compare original'
$('options').replaceChildren()
let controls={ela:[['quality',1,100,90],['gain',1,100,16]],adjust:[['hue',-180,180,0],['saturation',0,300,100],['value',0,300,100]]}
for(let [key,min,max,value] of controls[$('mode').value]||[]){
let l=el($('options'),'label',key+' '),input=el(l,'input',''),v=el(l,'span',' '+value)
Object.assign(input,{type:'range',min,max,value,name:key})
input.oninput=()=>{v.textContent=' '+input.value;clearTimeout(viewTimer);viewTimer=setTimeout(photoView,350)}
}
photoView()}
let localImgCache={file:null,imgData:null,w:0,h:0}
async function getLocalImageData(){
if(localImgCache.file===source&&localImgCache.imgData)return localImgCache
let bmp=await createImageBitmap(source)
let c=document.createElement('canvas');c.width=bmp.width;c.height=bmp.height
let ctx=c.getContext('2d');ctx.drawImage(bmp,0,0)
localImgCache={file:source,imgData:ctx.getImageData(0,0,bmp.width,bmp.height),w:bmp.width,h:bmp.height}
bmp.close&&bmp.close()
return localImgCache
}
async function renderLocalPhoto(q){
let mode=q.mode
if(mode==='original'){return{blob:source,note:'Original image (processed in-browser)'}}
let {imgData,w,h}=await getLocalImageData()
let src=imgData.data,c=document.createElement('canvas'),ctx=c.getContext('2d')
if(mode==='histogram'){
c.width=512;c.height=220
ctx.fillStyle='#F8FAFC';ctx.fillRect(0,0,512,220)
let r=new Uint32Array(256),g=new Uint32Array(256),b=new Uint32Array(256)
for(let i=0;i<src.length;i+=4){r[src[i]]++;g[src[i+1]]++;b[src[i+2]]++}
let mx=1;for(let i=0;i<256;i++){if(r[i]>mx)mx=r[i];if(g[i]>mx)mx=g[i];if(b[i]>mx)mx=b[i]}
for(let [ch,col] of [[r,'rgba(248,113,113,0.7)'],[g,'rgba(74,222,128,0.7)'],[b,'rgba(96,165,250,0.7)']]){
ctx.strokeStyle=col;ctx.beginPath()
for(let i=0;i<256;i++){let x=i*2,y=210-Math.round((ch[i]/mx)*195);i===0?ctx.moveTo(x,y):ctx.lineTo(x,y)}
ctx.stroke()
}
let blob=await new Promise(res=>c.toBlob(res,'image/png'))
return{blob,note:'RGB Histogram (processed in-browser)'}
}
c.width=w;c.height=h
let out=ctx.createImageData(w,h),dst=out.data
if(mode==='red'||mode==='green'||mode==='blue'||mode==='alpha'){
let idx=mode==='red'?0:mode==='green'?1:mode==='blue'?2:3
for(let i=0;i<src.length;i+=4){let v=src[i+idx];dst[i]=v;dst[i+1]=v;dst[i+2]=v;dst[i+3]=255}
}else if(mode==='bitplane'){
let bit=Math.max(0,Math.min(7,q.bit||0))
for(let i=0;i<src.length;i+=4){
dst[i]=((src[i]>>bit)&1)*255;dst[i+1]=((src[i+1]>>bit)&1)*255;dst[i+2]=((src[i+2]>>bit)&1)*255;dst[i+3]=255
}
}else if(mode==='adjust'){
let br=(q.brightness||0)*2.55,ct=Math.pow((100+(q.contrast||0))/100,2)
for(let i=0;i<src.length;i+=4){
for(let k=0;k<3;k++){let v=(src[i+k]-128)*ct+128+br;dst[i+k]=v<0?0:v>255?255:v}
dst[i+3]=255
}
}else if(mode==='hidden'){
for(let i=0;i<src.length;i+=4){
dst[i]=(src[i]&7)*36;dst[i+1]=(src[i+1]&7)*36;dst[i+2]=(src[i+2]&7)*36;dst[i+3]=255
}
}else if(mode==='edges'){
for(let y=1;y<h-1;y++){
for(let x=1;x<w-1;x++){
let p=(y*w+x)*4
let gx=0,gy=0
for(let k=0;k<3;k++){
let tl=src[((y-1)*w+(x-1))*4+k],tc=src[((y-1)*w+x)*4+k],tr=src[((y-1)*w+(x+1))*4+k]
let ml=src[(y*w+(x-1))*4+k],mr=src[(y*w+(x+1))*4+k]
let bl=src[((y+1)*w+(x-1))*4+k],bc=src[((y+1)*w+x)*4+k],br=src[((y+1)*w+(x+1))*4+k]
gx+=(-tl+tr-2*ml+2*mr-bl+br);gy+=(-tl-2*tc-tr+bl+2*bc+br)
}
let mag=Math.min(255,Math.round(Math.hypot(gx,gy)/3))
dst[p]=mag;dst[p+1]=mag;dst[p+2]=mag;dst[p+3]=255
}
}
}else{return null}
ctx.putImageData(out,0,0)
let blob=await new Promise(res=>c.toBlob(res,'image/png'))
return{blob,note:mode+' (processed in-browser)'}
}
async function photoView(){
clearTimeout(viewTimer)
let t=++ticket,mode=comparing?'original':$('mode').value
let q={mode}
for(let f of $('options').querySelectorAll('input'))q[f.name]=+f.value
$('hint').textContent='Preparing view…';$('exportView').disabled=true
try{
if(LOCAL_PHOTO_MODES.has(q.mode)){
let local=await renderLocalPhoto(q)
if(local){
if(ticket!==t)return
if(previewURL)URL.revokeObjectURL(previewURL)
previewURL=URL.createObjectURL(local.blob);$('picture').src=previewURL;$('picture').hidden=false
$('hint').textContent=local.note;$('exportView').disabled=false
$('exportView').onclick=()=>{let a=document.createElement('a');a.download='FileDNA-'+mode+'.png';a.href=previewURL;a.click()}
return
}
}
if(q.mode==='managed'||q.mode==='icc-diff'){
let strip=document.createElement('div');strip.style.cssText='display:flex;gap:10px;flex-wrap:wrap;width:100%'
for(let [lbl,md] of [['No profile (raw)','raw'],['ICC to sRGB','managed'],['ICC difference','icc-diff']]){
let card=document.createElement('div');card.style.cssText='background:#FFFFFF;border:1px solid #E2E8F0;border-radius:6px;padding:6px;text-align:center;font-size:11px;color:#475569'
let im=document.createElement('img');im.style.cssText='height:90px;width:auto;display:block;margin:0 auto 4px;image-rendering:pixelated'
fetch('/api',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'X-Photo':JSON.stringify({mode:md})},body:source}).then(r=>r.blob()).then(b=>{im.src=URL.createObjectURL(b)})
card.append(im,document.createTextNode(lbl));strip.append(card)
}
$('options').replaceChildren(strip)
}
let res=await fetch('/api',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'X-Photo':JSON.stringify(q)},body:source})
if(!res.ok)throw Error((await res.json()).error)
let blob=await res.blob()
if(ticket!==t)return
if(previewURL)URL.revokeObjectURL(previewURL)
previewURL=URL.createObjectURL(blob);$('picture').src=previewURL;$('picture').hidden=false
$('hint').textContent=res.headers.get('X-Note');$('exportView').disabled=false
$('exportView').onclick=()=>{let a=document.createElement('a');a.download='FileDNA-'+mode+'.png';a.href=previewURL;a.click()}
}catch(e){if(ticket===t){$('hint').textContent=e.message;$('picture').hidden=true}}
}
$('mode').onchange=changeMode
let origCompareURL=null
function syncCompareSlider(){
let pos=+$('compareSlider').value
$('picture').style.clipPath=comparing?`inset(0 ${100-pos}% 0 0)`:''
if($('compareLine')){$('compareLine').hidden=!comparing;$('compareLine').style.left=pos+'%'}
}
$('toggle').onclick=()=>{
comparing=!comparing
$('toggle').textContent=comparing?'Return to analysis':'Compare original'
$('compareSlider').hidden=!comparing
if(comparing&&source){
if(origCompareURL)URL.revokeObjectURL(origCompareURL)
origCompareURL=URL.createObjectURL(source)
$('origPicture').src=origCompareURL
$('origPicture').hidden=false
syncCompareSlider()
}else{
$('origPicture').hidden=true
if($('compareLine'))$('compareLine').hidden=true
$('picture').style.clipPath=''
}
}
$('zoom').oninput=()=>{let w=$('zoom').value+'%';$('picture').style.width=w;$('origPicture').style.width=w}
$('actual').onclick=()=>{$('picture').style.width='auto';$('origPicture').style.width='auto'}
$('fit').onclick=()=>{$('zoom').value=100;$('zoom').oninput()}
$('getURL').onclick=async()=>{
if(busy)return
let file,info
try{
let u=new URL($('fetch').value)
if(u.protocol!=='https:'||u.username||u.password)throw Error('Use a public HTTPS URL.')
busy=true;$('pick').disabled=true;$('status').textContent='Fetching remote source…'
let response=await fetch(u,{credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(20000)}).catch(()=>null)
if(!response||!response.ok){
response=await fetch('/api/fetch-url',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'Content-Type':'application/json'},body:JSON.stringify({url:u.href})})
if(!response.ok)throw Error('HTTP '+response.status)
}
let reader=response.body.getReader(),chunks=[],n=0
while(true){let {done,value}=await reader.read();if(done)break;n+=value.length;if(n>window.__FILEDNA__.maxUpload){await reader.cancel();throw Error(`Over ${window.__FILEDNA__.maxUploadLabel}`)}chunks.push(value)}
let type=response.headers.get('content-type')||''
info={host:new URL(response.url).hostname,status:response.status,redirected:response.redirected,headers:Object.fromEntries(response.headers)}
if(type.includes('text/html')){
let html=await new Blob(chunks).text(),urls=[]
for(let tag of html.match(/<(?:meta|img)\s[^>]{1,4096}>/gi)||[]){
let isMeta=/^<meta/i.test(tag)
if(isMeta&&!/og:image|twitter:image/i.test(tag))continue
let m=tag.match(isMeta?/\scontent=["']([^"']+)["']/i:/\ssrc=["']([^"']+)["']/i)
if(!m)continue
try{let candidate=new URL(m[1].replaceAll('&amp;','&'),response.url);if(candidate.protocol==='https:')urls.push(candidate.href)}catch{}
if(urls.length>=30)break}
let box=$('candidates');box.replaceChildren()
for(let url of new Set(urls)){let b=el(box,'button',new URL(url).hostname+' · '+new URL(url).pathname.slice(-38));b.onclick=()=>{$('fetch').value=url;$('getURL').click()}}
$('status').textContent=urls.length?'Select an image to request from the source.':'No image links detected. Try a direct image URL.'
return}
file=new File(chunks,new URL(response.url).pathname.split('/').pop()||'download',{type})
}catch(e){$('status').textContent=e.message+' · If the host blocks browser access, save the file and upload it locally.'}
finally{busy=false;$('pick').disabled=false}
if(file)inspect(file,info)}

$('saveStix').onclick=()=>{
if(!data)return
const stixQuote=value=>{
 let text=String(value)
 for(const char of text){let code=char.codePointAt(0);if(code<32||(code>=0x7f&&code<=0x9f)||(code>=0xd800&&code<=0xdfff))return null}
 return text.replace(/\\/g,'\\\\').replace(/'/g,"\\'")
}
let objs=[],sha=data.Hashes?.sha256
if(sha){let value=stixQuote(sha);if(value!==null)objs.push({type:'indicator',spec_version:'2.1',id:'indicator--'+crypto.randomUUID(),name:'File: '+(source?.name||'unknown'),pattern:"[file:hashes.'SHA-256' = '"+value+"']",pattern_type:'stix'})}
for(let u of (data.Indicators?.urls||[]).slice(0,25)){let value=stixQuote(u);if(value!==null)objs.push({type:'indicator',spec_version:'2.1',id:'indicator--'+crypto.randomUUID(),pattern:"[url:value = '"+value+"']",pattern_type:'stix'})}
for(let ip of (data.Indicators?.ipv4||[]).slice(0,25)){let value=stixQuote(ip);if(value!==null)objs.push({type:'indicator',spec_version:'2.1',id:'indicator--'+crypto.randomUUID(),pattern:"[ipv4-addr:value = '"+value+"']",pattern_type:'stix'})}
let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify({type:'bundle',id:'bundle--'+crypto.randomUUID(),objects:objs},null,2)],{type:'application/json'}));a.download=(source?.name||'filedna')+'-stix21.json';a.click()
}
$('saveHtml').onclick=async()=>{
let out=getExportData();if(!out)return
if(!$('privacyExport')?.checked)out['Case notes']={case_id:$('caseId').value,tags:$('caseTags').value,notes:$('caseNotes').value}
let res=await fetch('/api/export-html',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'Content-Type':'application/json'},body:JSON.stringify(out)})
if(!res.ok)return
let blob=await res.blob(),a=document.createElement('a')
a.href=URL.createObjectURL(blob);a.download=(source?.name||'filedna')+'-report.html';a.click()
}

let cmpA=null,cmpB=null
$('pickA').onclick=()=>$('fileA').click()
$('pickB').onclick=()=>$('fileB').click()
$('fileA').onchange=e=>{cmpA=e.target.files[0]||null;$('nameA').textContent=cmpA?cmpA.name:'None';$('runCompare').disabled=!(cmpA&&cmpB)}
$('fileB').onchange=e=>{cmpB=e.target.files[0]||null;$('nameB').textContent=cmpB?cmpB.name:'None';$('runCompare').disabled=!(cmpA&&cmpB)}
$('runCompare').onclick=async()=>{
if(!cmpA||!cmpB)return
if(cmpA.size+cmpB.size+MULTIPART_OVERHEAD>window.__FILEDNA__.maxUpload){$('compareOut').textContent=`Combined file size (including multipart overhead) exceeds ${window.__FILEDNA__.maxUploadLabel}.`;return}
$('compareOut').textContent='Comparing…'
try{
let fd=new FormData();fd.append('file_a',cmpA,cmpA.name);fd.append('file_b',cmpB,cmpB.name)
let res=await fetch('/api/compare',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token},body:fd})
let d=await res.json();if(!res.ok)throw Error(d.error)
let out=$('compareOut');out.replaceChildren()
let summary=el(out,'p','')
el(summary,'strong','Identical: ')
summary.append(document.createTextNode((d.byte_diff.identical?'Yes':'No')+' • '))
el(summary,'strong','Differing bytes: ')
summary.append(document.createTextNode(d.byte_diff.total_differing_bytes+' • '))
el(summary,'strong','Size delta: ')
summary.append(document.createTextNode(d.byte_diff.size_delta+' B'))
if(d.metadata_diff&&d.metadata_diff.length){
 el(out,'h4','Metadata differences ('+d.metadata_diff.length+')')
 let tbl=document.createElement('table');tbl.className='diff-tbl'
 let hr=tbl.insertRow();for(let h of ['Section','Field','Status',cmpA.name,cmpB.name]){let th=document.createElement('th');th.textContent=h;hr.append(th)}
 for(let m of d.metadata_diff){
  let tr=tbl.insertRow(),st=m.status||'changed'
  let tdS=tr.insertCell();tdS.textContent=m.section||'General'
  let tdF=tr.insertCell();el(tdF,'code',m.field)
  let tdSt=tr.insertCell();let b=document.createElement('span');b.className='diff-badge diff-'+st;b.textContent=st;tdSt.append(b)
  let tdA=tr.insertCell();tdA.textContent=m.a==null?'—':String(m.a)
  let tdB=tr.insertCell();tdB.textContent=m.b==null?'—':String(m.b)
 }
 out.append(tbl)
}
if((d.findings_only_in_a||[]).length||(d.findings_only_in_b||[]).length){
 el(out,'h4','Finding differences')
 if((d.findings_only_in_a||[]).length)el(out,'p','Only in '+cmpA.name+': '+d.findings_only_in_a.join(', '))
 if((d.findings_only_in_b||[]).length)el(out,'p','Only in '+cmpB.name+': '+d.findings_only_in_b.join(', '))
}
if(typeof d.byte_diff?.fuzzy_similarity==='number'){
 el(out,'p','Fuzzy hash similarity: '+d.byte_diff.fuzzy_similarity+'%')
}
if(d.byte_diff.first_differences.length){
 el(out,'h4','First differing byte offsets')
 el(out,'pre',d.byte_diff.first_differences.slice(0,20).map(x=>'0x'+x.offset.toString(16)+': '+x.a+' != '+x.b).join('\n'))
}
}catch(e){$('compareOut').textContent='Compare failed: '+e.message}
}

let scanData=[],scanTruncated=false,scanSort={key:'filename',asc:true}
function renderScanTable(){
let rows=[...scanData].sort((a,b)=>{
let va=a[scanSort.key],vb=b[scanSort.key]
return (va<vb?-1:va>vb?1:0)*(scanSort.asc?1:-1)
})
let out=$('scanOut');out.replaceChildren()
let controls=el(out,'div','');controls.className='row';controls.style.margin='6px 0'
el(controls,'button','Export CSV').id='scanCsv'
el(controls,'button','Export HTML').id='scanHtml'
if(scanTruncated)el(out,'p','Scan was truncated by a safety limit.').style.fontSize='12px'
let table=el(out,'table','');table.style.cssText='width:100%;border-collapse:collapse;font-size:13px;margin-top:8px'
let head=el(el(table,'thead',''),'tr','')
let ths=[['filename','File'],['detected','Type'],['bytes','Bytes'],['entropy','Entropy'],['overall_risk','Risk'],['findings_count','Findings']]
for(let [key,label] of ths){
 let th=el(head,'th',label+(scanSort.key===key?(scanSort.asc?' ▲':' ▼'):''));th.style.cssText='cursor:pointer;border-bottom:1px solid #d4dce8;padding:6px;text-align:left'
 th.onclick=()=>{scanSort={key,asc:scanSort.key===key?!scanSort.asc:true};renderScanTable()}
}
let body=el(table,'tbody','')
for(let r of rows){
 let tr=el(body,'tr','')
 for(let value of [r.relpath,r.detected,r.bytes,r.entropy,r.overall_risk.toUpperCase(),r.findings_count]){
  let td=el(tr,'td',value);td.style.cssText='padding:6px;border-bottom:1px solid #edf0f5'
 }
}
$('scanCsv').onclick=()=>{let csv='file,type,bytes,entropy,risk,findings\n'+rows.map(r=>[r.relpath,r.detected,r.bytes,r.entropy,r.overall_risk,r.findings_count].map(v=>'"'+String(v).replaceAll('"','""')+'"').join(',')).join('\n');let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='filedna-scan.csv';a.click()}
$('scanHtml').onclick=()=>{let doc='<!doctype html><meta charset=utf-8><title>FileDNA Folder Scan</title><style>body{font-family:system-ui,sans-serif;margin:24px}table{width:100%;border-collapse:collapse}th,td{border:1px solid #ddd;padding:6px;text-align:left}</style><h1>FileDNA Folder Scan</h1>'+table.outerHTML;let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([doc],{type:'text/html'}));a.download='filedna-scan.html';a.click()}
}
if(!window.__FILEDNA__.localMode){$('scanFolderCard').style.display='none';$('yaraName').style.display='none';$('saveYara').style.display='none';$('yaraText').style.display='none';let yp=$('yaraCard')?.querySelector('p');if(yp)yp.textContent='View built-in .yar rules in rules/ (read-only in hosted mode).'}
function updateToolsGrid(){
let drawer=$('toolsDrawer');if(!drawer)return
let visible=[...drawer.children].slice(1).filter(c=>c.style.display!=='none').length
drawer.classList.remove('cols-3','cols-4')
if(visible===3)drawer.classList.add('cols-3')
else if(visible>=4)drawer.classList.add('cols-4')
}
updateToolsGrid()
$('runScan').onclick=async()=>{
if(!window.__FILEDNA__.localMode)return
let p=$('folderPath').value.trim();if(!p)return
$('scanOut').textContent='Scanning folder…'
try{
let res=await fetch('/api/scan-folder',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'Content-Type':'application/json'},body:JSON.stringify({path:p})})
let d=await res.json();if(!res.ok)throw Error(d.error)
scanData=d.files||[];scanTruncated=Boolean(d.truncated);renderScanTable()
}catch(e){$('scanOut').textContent='Scan failed: '+e.message}
}
async function refreshYara(){
let list=$('yaraList')
try{
let res=await apiFetch('/api/rules',{headers:{'Accept':'application/json'}},list)
let ct=res.headers.get('content-type')||''
if(!ct.includes('application/json')){list.replaceChildren();el(list,'div','YARA rules unavailable in this environment.');return}
let d=await res.json();list.replaceChildren()
if(!(d.rules||[]).length){el(list,'div','No rules found.');return}
for(let rule of d.rules){let item=el(list,'div','');el(item,'strong',rule.name)}
}catch(_){}
}
$('loadYara').onclick=refreshYara
$('saveYara').onclick=async()=>{
if(!window.__FILEDNA__.localMode)return
let name=$('yaraName').value.trim()||'custom.yar',content=$('yaraText').value
try{
await apiFetch('/api/rules',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'Content-Type':'application/json'},body:JSON.stringify({name,content})},$('yaraList'))
refreshYara()
}catch(_){}
}
$('hexFindBtn').onclick=async()=>{
if(!source)return
let q=$('hexSearch').value.trim();if(!q)return
let needle
if(/^[0-9a-fA-F\s]+$/.test(q)&&q.replace(/\s+/g,'').length>=2&&q.replace(/\s+/g,'').length%2===0){
let h=q.replace(/\s+/g,'');needle=new Uint8Array(h.match(/.{2}/g).map(x=>parseInt(x,16)))
}else{needle=new TextEncoder().encode(q)}
let start=Math.max(0,parseInt($('offset').value||'0',10)+1)
try{
let {hit}=await runSearchWorker({type:'hex',file:source,start,needle:Array.from(needle)})
if(hit>=0){$('offset').value=hit;page(hit);$('toast').textContent='Found at 0x'+hit.toString(16)}
else{$('toast').textContent='Pattern not found from current offset'}
}catch(e){$('toast').textContent='Search failed: '+e.message}
}
$('rxBtn').onclick=async()=>{
if(!source)return
let pat=$('rxTest').value;if(!pat){$('rxOut').textContent='';return}
try{
new RegExp(pat,'g')
let {hits}=await runSearchWorker({type:'regex',file:source,pat})
$('rxOut').textContent=hits.length?hits.join(' | '):'No regex matches.'
}catch(e){$('rxOut').textContent='Invalid regex: '+e.message}
}
$('toggleTools').onclick=()=>{
let cards=[...$('toolsDrawer').children].slice(1);
let hide=cards[0]?.style.display!=='none';
for(let c of cards)c.style.display=hide?'none':'';
$('toggleTools').setAttribute('aria-expanded',String(!hide));
};
let activeAbort=null;
$('cancelUpload').onclick=()=>{if(activeAbort){activeAbort.abort();activeAbort=null;$('uploadProgress').hidden=true;$('status').textContent='Upload cancelled.'}};
$('compareSlider').oninput=syncCompareSlider;
for(let b of $('sevFilters').querySelectorAll('button')){
b.onclick=()=>{
for(let x of $('sevFilters').querySelectorAll('button'))x.classList.remove('blue');
b.classList.add('blue');
let sev=b.dataset.sev;
for(let f of document.querySelectorAll('#sections .field[data-sev]')){
f.style.display=(sev==='all'||f.dataset.sev===sev)?'':'none';
}
};
}
document.addEventListener('keydown',e=>{
if(e.key==='/'&&document.activeElement.tagName!=='INPUT'&&document.activeElement.tagName!=='TEXTAREA'){e.preventDefault();$('find')?.focus()}
else if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='o'){e.preventDefault();$('file').click()}
else if(e.key==='Escape'){if(activeAbort)$('cancelUpload').click();else if($('find')===document.activeElement){$('find').value='';$('find').dispatchEvent(new Event('input'))}}
});
if('serviceWorker'in navigator){navigator.serviceWorker.register('/sw.js').catch(e=>console.warn('SW registration failed:',e))}
$('stripMeta').onclick=async()=>{
if(!source)return
try{
let {imgData,w,h}=await getLocalImageData()
let c=document.createElement('canvas');c.width=w;c.height=h
c.getContext('2d').putImageData(imgData,0,0)
let blob=await new Promise(res=>c.toBlob(res,'image/png'))
let box=$('stripPreview');box.hidden=false;box.replaceChildren()
el(box,'strong','Metadata Removal Preview')
let removed=[]
for(let key of ['EXIF','Photo metadata','Image metadata','ICC profile','XMP','IPTC','Metadata summary']){
if(data&&data[key]&&(typeof data[key]==='object'?Object.keys(data[key]).length:data[key]))removed.push(key)
}
let delta=source.size-blob.size
let info=el(box,'p',`Original: ${source.size.toLocaleString()} B → Clean PNG: ${blob.size.toLocaleString()} B (${delta>=0?'-'+delta.toLocaleString():'+'+(-delta).toLocaleString()} B).`)
info.style.fontSize='12px'
el(box,'p',removed.length?'Metadata blocks stripped: '+removed.join(', '):'Image will be re-encoded as raw RGBA PNG (any embedded EXIF, GPS, XMP, and IPTC chunks stripped).').style.fontSize='12px'
let actions=document.createElement('div');actions.className='row';actions.style.gap='8px'
let dl=document.createElement('button');dl.className='blue';dl.textContent='Download Clean Copy'
dl.onclick=()=>{let a=document.createElement('a');a.download='FileDNA-clean.png';a.href=URL.createObjectURL(blob);a.click();$('toast').textContent='Clean metadata-free PNG downloaded.'}
let cancel=document.createElement('button');cancel.textContent='Close';cancel.onclick=()=>{box.hidden=true;box.replaceChildren()}
actions.append(dl,cancel);box.append(actions)
}catch(e){$('toast').textContent='Metadata strip preview failed: '+e.message}
};
function checkHashValue(raw){
let q=String(raw||'').trim().toLowerCase(),out=$('verifyOut')
if(!out)return
if(!q||!data||!data.Hashes){out.textContent='';return}
let match=Object.entries(data.Hashes).find(([,v])=>String(v).toLowerCase()===q)
if(match){out.textContent=`MATCH (${match[0].toUpperCase()})`;out.style.color='#15803D'}
else if(/^[0-9a-f]{32}$/.test(q)||/^[0-9a-f]{40}$/.test(q)||/^[0-9a-f]{64}$/.test(q)){
let algo=q.length===64?'SHA-256':q.length===40?'SHA-1':'MD5'
out.textContent=`NO MATCH (${algo})`;out.style.color='#B91C1C'
}else{out.textContent='Enter a valid MD5, SHA-1, or SHA-256 hex digest';out.style.color='#B45309'}
}
$('verifyHash').oninput=e=>checkHashValue(e.target.value)
async function parseManifestFile(f){
if(!f)return
let text=await f.text()
let lines=text.split(/\r?\n/).map(l=>l.trim()).filter(l=>l&&!l.startsWith('#'))
let targetName=source?.name?.toLowerCase()
let chosen=''
for(let line of lines){
let m=line.match(/^([0-9a-fA-F]{32,64})\s+\*?(.+)$/)
if(m){if(targetName&&m[2].toLowerCase().endsWith(targetName)){chosen=m[1];break}if(!chosen)chosen=m[1]}
else if(/^[0-9a-fA-F]{32,64}$/.test(line)&&!chosen){chosen=line}
}
if(chosen){$('verifyHash').value=chosen;checkHashValue(chosen)}
else if($('verifyOut')){$('verifyOut').textContent='No checksum found in manifest';$('verifyOut').style.color='#B45309'}
}
if($('verifyManifestBtn'))$('verifyManifestBtn').onclick=()=>$('verifyManifest')?.click()
if($('verifyManifest'))$('verifyManifest').onchange=e=>parseManifestFile(e.target.files[0])
if($('caseBox')){
$('caseBox').addEventListener('dragover',e=>e.preventDefault())
$('caseBox').addEventListener('drop',e=>{
let f=e.dataTransfer?.files?.[0]
if(f&&/\.(sha256|sha1|md5|txt)$/i.test(f.name)){e.preventDefault();e.stopPropagation();parseManifestFile(f)}
})
}
$('printPdf').onclick=()=>triggerPrintPdf(source?.name);
$('bars').onclick=e=>{
let idx=[...$('bars').children].indexOf(e.target);
if(idx>=0&&source){let off=Math.floor((idx/64)*source.size);$('offset').value=off;page(off);$('raw').scrollIntoView({behavior:'smooth'})}
};
let batchResults=[],batchSort={key:'name',asc:true},batchAbort=null;
function renderBatchTable(){
let tbl=document.createElement('table');tbl.style.cssText='width:100%;border-collapse:collapse;font-size:12px'
let cols=[['name','File'],['status','Status'],['type','Type'],['risk','Risk'],['findings','Findings'],['sha256','SHA-256']]
let hdr=tbl.insertRow()
for(let [key,label] of cols){
let th=document.createElement('th')
let arrow=batchSort.key===key?(batchSort.asc?' ▲':' ▼'):''
th.textContent=label+arrow
th.style.cssText='text-align:left;padding:6px;border-bottom:1px solid var(--border);cursor:pointer;user-select:none;white-space:nowrap'
th.onclick=()=>{batchSort=batchSort.key===key?{key,asc:!batchSort.asc}:{key,asc:true};renderBatchTable()}
hdr.append(th)
}
let thAct=document.createElement('th');thAct.textContent='Action';thAct.style.cssText='text-align:left;padding:6px;border-bottom:1px solid var(--border)';hdr.append(thAct)
let sorted=[...batchResults].sort((a,b)=>{
let k=batchSort.key,av=a[k],bv=b[k]
let cmp=k==='risk'?(RISK_ORDER[av]??-1)-(RISK_ORDER[bv]??-1):k==='findings'?(av-bv):String(av).localeCompare(String(bv))
return batchSort.asc?cmp:-cmp
})
for(let r of sorted){
let tr=tbl.insertRow()
for(let [key,val] of [['name',r.name],['status',r.status],['type',r.type],['risk',String(r.risk).toUpperCase()],['findings',String(r.findings)]]){
let td=tr.insertCell();td.textContent=val;td.style.cssText='padding:6px;border-bottom:1px solid var(--border)'
}
let tdHash=tr.insertCell();tdHash.textContent=r.sha256;tdHash.title='Click to copy full SHA-256'
tdHash.style.cssText='padding:6px;border-bottom:1px solid var(--border);font-family:monospace;font-size:11px;word-break:break-all;cursor:pointer'
tdHash.onclick=()=>{navigator.clipboard?.writeText(r.sha256);$('toast').textContent='SHA-256 copied.'}
let td=tr.insertCell();td.style.cssText='padding:6px;border-bottom:1px solid var(--border)'
let btn=document.createElement('button');btn.textContent='Inspect';btn.onclick=()=>inspect(r.file);td.append(btn)
}
$('batchTable').replaceChildren(tbl)
}
if($('batchCancel'))$('batchCancel').onclick=()=>{if(batchAbort){batchAbort.abort();batchAbort=null;$('batchCancel').hidden=true;$('status').textContent='Batch cancelled.'}}
async function handleFiles(files){
if(!files||!files.length)return
if(files.length===1){$('batchBox').hidden=true;inspect(files[0]);return}
if(batchAbort)batchAbort.abort()
batchAbort=new AbortController()
const signal=batchAbort.signal
const fileList=Array.from(files)
$('batchBox').hidden=false;$('batchTable').textContent='Running batch analysis…'
if($('batchProgress'))$('batchProgress').hidden=false
if($('batchCancel'))$('batchCancel').hidden=false
const hBar=$('batchHashBar'),hTxt=$('batchHashText'),aBar=$('batchAnalyzeBar'),aTxt=$('batchAnalyzeText')
if(hBar)hBar.value=0;if(aBar)aBar.value=0
if(hTxt)hTxt.textContent=`Hashing: grouping ${fileList.length} files…`
if(aTxt)aTxt.textContent=`Analysis: waiting…`
batchResults=[]
try{
const {fullHashes,dupFlags}=await detectBatchDuplicates(fileList,(name,pct)=>{
if(hTxt)hTxt.textContent=`Hashing ${name}: ${pct}%`
if(hBar)hBar.value=pct
},signal)
let dups=0
const resultCache=new Map()
for(let i=0;i<fileList.length;i++){
if(signal.aborted)throw new DOMException('Cancelled','AbortError')
let f=fileList[i]
let fh=fullHashes.get(f)
if(!fh){
fh=await sha256File(f,pct=>{
if(hTxt)hTxt.textContent=`Hashing ${i+1}/${fileList.length} (${f.name}): ${pct}%`
if(hBar)hBar.value=Math.round(((i+pct/100)/fileList.length)*100)
},signal)
}else{
if(hTxt)hTxt.textContent=`Hashing ${i+1}/${fileList.length} (cached)`
if(hBar)hBar.value=Math.round(((i+1)/fileList.length)*100)
}
let isDup=Boolean(dupFlags.get(f))
if(isDup)dups++
if(aTxt)aTxt.textContent=`Analysis ${i+1}/${fileList.length}: ${f.name}`
if(aBar)aBar.value=Math.round((i/fileList.length)*100)
let row={name:f.name,bytes:f.size,sha256:fh,duplicate:isDup,type:'—',risk:'—',findings:0,status:`Skipped (over ${window.__FILEDNA__.maxUploadLabel})`,file:f}
if(isDup&&resultCache.has(fh)){
let cached=resultCache.get(fh)
row.type=cached.type;row.risk=cached.risk;row.findings=cached.findings;row.status='Duplicate (reused)'
}else if(f.size<=window.__FILEDNA__.maxUpload){
try{
let r=await fetch('/api',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'X-Name':encodeURIComponent(f.name)},body:f,signal})
let d=await r.json()
if(!r.ok)throw Error(d.error||'HTTP '+r.status)
row.type=d.Overview?.detected||'Unknown'
row.risk=d.Summary?.overall_risk||'none'
row.findings=d.Summary?.total||0
row.status=isDup?'Duplicate':'Analyzed'
resultCache.set(fh,{type:row.type,risk:row.risk,findings:row.findings})
}catch(e){
if(e.name==='AbortError')throw e
row.status='Error: '+e.message
}
}
batchResults.push(row)
renderBatchTable()
if(aBar)aBar.value=Math.round(((i+1)/fileList.length)*100)
}
if(hTxt)hTxt.textContent='Hashing: complete';if(hBar)hBar.value=100
if(aTxt)aTxt.textContent='Analysis: complete';if(aBar)aBar.value=100
$('status').textContent=`Batch complete: ${fileList.length} files (${dups} duplicate${dups===1?'':'s'} confirmed via incremental SHA-256).`
}catch(e){
if(e.name==='AbortError'){$('status').textContent=`Batch cancelled (${batchResults.length}/${fileList.length} completed).`}
else{$('status').textContent='Batch error: '+e.message}
}finally{
batchAbort=null
if($('batchCancel'))$('batchCancel').hidden=true
}
$('batchJson').onclick=()=>exportBatchJson(batchResults)
$('batchCsv').onclick=()=>{let a=document.createElement('a');a.download='filedna-batch.csv';a.href=URL.createObjectURL(new Blob([buildBatchCsv(batchResults)],{type:'text/csv'}));a.click()}
}
function collectTimestamps(obj,prefix='',out=[]){
if(!obj||typeof obj!=='object')return out
for(let [k,v] of Object.entries(obj)){
let path=prefix?prefix+'.'+k:k
if(typeof v==='string'){
let m=v.match(/^(\d{4}[-:]\d{2}[-:]\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)/)
if(m||/date|time|created|modified|compiled|stamp/i.test(k)&&/\d{4}[-:]\d{2}[-:]\d{2}/.test(v)){
let norm=v.replace(/^(\d{4}):(\d{2}):(\d{2})/,'$1-$2-$3')
let ts=Date.parse(norm)
if(!Number.isNaN(ts))out.push({source:path,raw:v,ts})
}
}else if(Array.isArray(v)&&v.length<50){
v.forEach((item,i)=>collectTimestamps(item,`${path}[${i}]`,out))
}else if(v&&typeof v==='object'){
collectTimestamps(v,path,out)
}
}
return out
}
function renderTimeline(){
let box=$('timelineBox');if(!box||!data)return
let events=collectTimestamps(data).sort((a,b)=>a.ts-b.ts)
if(!events.length){box.hidden=true;return}
box.hidden=false;box.replaceChildren()
let hdr=document.createElement('div');hdr.className='row'
el(hdr,'strong',`Evidence Timeline (${events.length})`)
let filt=document.createElement('input');filt.type='search';filt.placeholder='Filter timestamps…';filt.style.cssText='width:180px;font-size:12px'
hdr.append(filt);box.append(hdr)
let ul=document.createElement('ul');ul.className='tl-list';box.append(ul)
const TL_LABELS={
'Overview.generated_utc':'Report Generated',
'Overview.browser_modified_utc':'File Last Modified',
'Overview.created':'Created',
'Overview.modified':'Modified',
}
const draw=q=>{
ul.replaceChildren()
let ql=String(q||'').toLowerCase()
for(let ev of events){
let friendly=TL_LABELS[ev.source]||ev.source
if(ql&&!ev.source.toLowerCase().includes(ql)&&!friendly.toLowerCase().includes(ql)&&!ev.raw.toLowerCase().includes(ql))continue
let li=document.createElement('li');li.className='tl-item'
let tsEl=document.createElement('span');tsEl.className='tl-ts';tsEl.textContent=new Date(ev.ts).toISOString().replace('T',' ').replace('.000Z',' UTC')
let info=document.createElement('span');let lbl=el(info,'strong',friendly);lbl.title=ev.source;info.append(document.createTextNode(' — '+ev.raw))
li.append(tsEl,info);ul.append(li)
}
}
filt.oninput=e=>draw(e.target.value)
draw('')
}
function renderStructureTree(){
let box=$('structureBox');if(!box||!data)return
const candidates=['Archive','ZIP','PE','Sections','PE sections','PDF','OLE','Streams','Embedded','Containers','Entries','Partitions']
let found=[]
for(let key of Object.keys(data)){
if(candidates.some(c=>key.toLowerCase().includes(c.toLowerCase()))&&data[key]&&typeof data[key]==='object'){
found.push([key,data[key]])
}
}
if(!found.length){box.hidden=true;return}
box.hidden=false;box.replaceChildren()
el(box,'strong','Interactive File Structure Tree')
function buildNode(parent,label,val){
if(val&&typeof val==='object'){
let det=document.createElement('details');det.className='tree-item'
let sum=document.createElement('summary');sum.textContent=Array.isArray(val)?`${label} (${val.length})`:label;det.append(sum)
let entries=Array.isArray(val)?val.slice(0,40).map((v,i)=>[`[${i}]`,v]):Object.entries(val).slice(0,40)
for(let [k,v] of entries)buildNode(det,k,v)
parent.append(det)
}else{
let row=document.createElement('div');row.className='tree-item'
row.textContent=`${label}: ${String(val).slice(0,120)}`
if(/offset|addr|pointer/i.test(label)){
let m=String(val).match(/^(0x[0-9a-fA-F]+|\d+)$/)
if(m){
let off=parseInt(m[1],m[1].startsWith('0x')?16:10)
if(!Number.isNaN(off)&&source&&off>=0&&off<source.size){
let btn=document.createElement('button');btn.className='tree-off';btn.textContent=' [jump]';btn.type='button'
btn.onclick=()=>{$('offset').value=off;page(off);$('raw').scrollIntoView({behavior:'smooth'})}
row.append(btn)
}
}
}
parent.append(row)
}
}
for(let [k,v] of found)buildNode(box,k,v)
}
function findGps(obj){
if(!obj||typeof obj!=='object')return null
let lat=null,lon=null
for(let [k,v] of Object.entries(obj)){
let kl=k.toLowerCase()
if(lat===null&&(kl.includes('gpslatitude')||kl==='latitude'||kl==='lat')&&typeof v==='number')lat=v
if(lon===null&&(kl.includes('gpslongitude')||kl==='longitude'||kl==='lon'||kl==='lng')&&typeof v==='number')lon=v
if(v&&typeof v==='object'){
let sub=findGps(v)
if(sub)return sub
}
}
if(lat!==null&&lon!==null&&Math.abs(lat)<=90&&Math.abs(lon)<=180)return{lat,lon}
return null
}
function renderGpsCard(){
let box=$('gpsBox');if(!box||!data)return
let gps=findGps(data)
if(!gps){
if(data.GPS&&Object.keys(data.GPS).length){
box.hidden=false;box.replaceChildren()
el(box,'strong','EXIF Location Visualization')
el(box,'p','GPS metadata exists, but no valid location information is available.').style.fontSize='13px'
return
}
box.hidden=true;return
}
box.hidden=false;box.replaceChildren()
el(box,'strong','EXIF Location Visualization (Opt-In)')
el(box,'p',`Coordinates: ${gps.lat.toFixed(6)}, ${gps.lon.toFixed(6)} — no map request is sent until you click a link below.`).style.fontSize='12px'
let row=document.createElement('div');row.className='row';row.style.gap='10px'
let osm=document.createElement('a');osm.href=`https://www.openstreetmap.org/?mlat=${gps.lat}&mlon=${gps.lon}#map=15/${gps.lat}/${gps.lon}`;osm.target='_blank';osm.rel='noreferrer';osm.textContent='Open in OpenStreetMap ↗'
let gm=document.createElement('a');gm.href=`https://maps.google.com/?q=${gps.lat},${gps.lon}`;gm.target='_blank';gm.rel='noreferrer';gm.textContent='Open in Google Maps ↗'
row.append(osm,gm);box.append(row)
}
function restoreCaseNotes(){
let obj=loadCaseRecord(data?.Hashes?.sha256);if(!obj)return
$('caseId').value=obj.id||''
$('caseTags').value=obj.tags||''
$('caseNotes').value=obj.notes||''
if($('casePersist'))$('casePersist').checked=true
}
function renderCameraCard(){
let box=$('cameraCard');if(!box||!data)return
let ci=data['Camera Intelligence']
if(!ci){box.hidden=true;box.replaceChildren();return}
let dev=ci.device||{},ph=ci.photography||{},ip=ci.image_properties||{}
box.hidden=false;box.replaceChildren()
let head=document.createElement('div');head.className='cam-head'
let t=document.createElement('div');t.className='cam-title';t.textContent=dev.commercial_name&&dev.commercial_name!=='Not available'?dev.commercial_name:(ip.format||'Image')+' Camera Details'
let sub=document.createElement('div');sub.className='cam-sub'
sub.textContent=[dev.model!=='Not available'?dev.model:'',dev.lens!=='Not available'?dev.lens:'',ip.megapixels||'',ip.dimensions||''].filter(Boolean).join(' · ')
head.append(t,sub);box.append(head)
let grid=document.createElement('div');grid.className='cam-grid'
const items=[
['ISO',ph.iso],
['Shutter',ph.shutter_speed],
['Aperture',ph.aperture],
['Focal Length',ph.focal_length],
['Flash',ph.flash],
['Captured',ph.capture_time],
['Aspect Ratio',ip.aspect_ratio],
['Compression',ip.compression_ratio],
['Location',ci.location_status],
]
for(let [lbl,val] of items){
let cell=document.createElement('div');cell.className='cam-item'
el(cell,'span',lbl);el(cell,'strong',val||'Not available');grid.append(cell)
}
box.append(grid)
}
function renderPhase3(){
renderCameraCard()
renderTimeline()
renderStructureTree()
renderGpsCard()
restoreCaseNotes()
}
if($('exportCases'))$('exportCases').onclick=()=>{
let cases=exportAllCases()
let a=document.createElement('a');a.download='filedna-cases.json';a.href=URL.createObjectURL(new Blob([JSON.stringify(cases,null,2)],{type:'application/json'}));a.click()
$('toast').textContent=`Exported ${Object.keys(cases).length} saved case(s).`
}
if($('importCasesBtn'))$('importCasesBtn').onclick=()=>$('importCases')?.click()
if($('importCases'))$('importCases').onchange=async e=>{
let f=e.target.files[0];if(!f)return
try{
let obj=JSON.parse(await f.text()),count=0
for(let [k,v] of Object.entries(obj)){
if(k.startsWith('filedna_case_')&&v&&typeof v==='object'){localStorage.setItem(k,JSON.stringify(v));count++}
}
restoreCaseNotes()
$('toast').textContent=`Imported ${count} case(s).`
}catch(err){$('toast').textContent='Import failed: '+err.message}
}
$('clearSavedCases').onclick=()=>{
clearAllCases()
$('caseId').value='';$('caseTags').value='';$('caseNotes').value='';
$('toast').textContent='Cleared all locally saved case notes.'
};
for(let id of ['caseId','caseTags','caseNotes']){
$(id).addEventListener('input',()=>{
if(!$('casePersist').checked)return
saveCaseRecord(data?.Hashes?.sha256,{id:$('caseId').value,tags:$('caseTags').value,notes:$('caseNotes').value})
})
}
function applyLang(l){
document.documentElement.lang=l||'en';
let t=i18n[l]||i18n.en;
let h1=$('home')?.querySelector('h1');if(h1)h1.textContent=t.tagline;
let sub=$('home')?.querySelector('div>p');if(sub)sub.textContent=t.subtitle;
let dz=$('zone')?.querySelector('h2');if(dz)dz.textContent=t.drop;
if($('pick'))$('pick').textContent=t.choose;
if($('trySample'))$('trySample').textContent=t.sample;
if($('toggleTools'))$('toggleTools').textContent=t.tools;
if($('reset'))$('reset').textContent=t.reset;
if($('runCompare'))$('runCompare').textContent=t.compare;
if($('runScan'))$('runScan').textContent=t.scan;
if($('saveYara'))$('saveYara').textContent=t.save;
if($('loadYara'))$('loadYara').textContent=t.refresh;
if($('getURL'))$('getURL').textContent=t.fetch;
if($('save'))$('save').textContent=t.exportJson;
if($('saveHtml'))$('saveHtml').textContent=t.exportHtml;
if($('printPdf'))$('printPdf').textContent=t.printPdf;
if($('expand'))$('expand').textContent=t.expand;
if($('jump'))$('jump').textContent=t.rawBytes;
if($('find'))$('find').placeholder=t.filterPlaceholder;
let rawH=$('raw')?.querySelector('h2');if(rawH)rawH.textContent=t.rawTitle;
if($('prev'))$('prev').textContent=t.prev;
if($('next'))$('next').textContent=t.next;
if($('go'))$('go').textContent=t.go;
if($('hexFindBtn'))$('hexFindBtn').textContent=t.find;
if($('rxBtn'))$('rxBtn').textContent=t.testRegex;
if($('cancelUpload'))$('cancelUpload').textContent=t.cancel;
if($('saveStix'))$('saveStix').textContent=t.exportStix;
if($('batchCsv'))$('batchCsv').textContent=t.exportCsv;
if($('batchJson'))$('batchJson').textContent=t.exportJson;
if($('exportCases'))$('exportCases').textContent=t.exportCases;
if($('importCasesBtn'))$('importCasesBtn').textContent=t.importCases;
if($('clearSavedCases'))$('clearSavedCases').textContent=t.clearSaved;
if($('exportView'))$('exportView').textContent=t.savePng;
if($('toggle'))$('toggle').textContent=comparing?t.reset:t.compareOriginal;
if($('stripMeta'))$('stripMeta').textContent=t.stripMeta;
if($('pickA'))$('pickA').textContent=t.fileA;
if($('pickB'))$('pickB').textContent=t.fileB;
if($('sevFilters')){
let sb=$('sevFilters').querySelectorAll('button');
if(sb[0])sb[0].textContent=t.allSev;
if(sb[1])sb[1].textContent=t.highSev;
if(sb[2])sb[2].textContent=t.mediumSev;
if(sb[3])sb[3].textContent=t.lowSev;
}
let yp=$('yaraCard')?.querySelector('p');if(yp)yp.textContent=window.__FILEDNA__.localMode?t.yaraDesc:t.yaraReadOnly;
}
const savedLang=localStorage.getItem('filedna_lang')||'en';
$('langSel').value=savedLang;applyLang(savedLang);
$('langSel').onchange=e=>{localStorage.setItem('filedna_lang',e.target.value);applyLang(e.target.value)};
function updateOnlineState(){
if(!navigator.onLine){$('status').textContent='Offline mode: in-browser image tools, hex/regex search, and checksum verification remain available; backend inspection requires a connection.'}
else if($('status').textContent.startsWith('Offline mode:')){$('status').textContent=''}
}
window.addEventListener('online',updateOnlineState);window.addEventListener('offline',updateOnlineState);updateOnlineState();
if($('backToTop'))$('backToTop').onclick=()=>window.scrollTo({top:0,behavior:'smooth'});
if($('modeBadge'))$('modeBadge').textContent='v'+(window.__FILEDNA__.version||'1.0.2')+' · '+(window.__FILEDNA__.localMode?'LOCAL':'CLOUD');
$('trySample').onclick=()=>{
let sample=new File(['FileDNA Sample Artifact\nhttps://example.com/indicator\nUser-Agent: FileDNA/1.0\n'], 'sample_artifact.txt', {type:'text/plain'});
inspect(sample);
};
if($('sampleGallery')){
for(let btn of $('sampleGallery').querySelectorAll('button[data-sample]')){
btn.onclick=async()=>{
let name=btn.dataset.sample
try{
let res=await apiFetch('/examples/'+encodeURIComponent(name))
let blob=await res.blob()
inspect(new File([blob],name,{type:blob.type||'application/octet-stream'}))
}catch(e){$('toast').textContent='Sample load failed: '+e.message}
}
}
}
window.addEventListener('DOMContentLoaded',()=>setTimeout(()=>$('boot')?.classList.add('done'),650))
