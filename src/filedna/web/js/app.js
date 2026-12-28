const $=id=>document.getElementById(id)
let source,data,busy=false,position=0
const zone=$('zone')
$('pick').onclick=()=>$('file').click()
$('file').onchange=e=>handleFiles(e.target.files)
window.ondragover=e=>e.preventDefault()
window.ondrop=e=>e.preventDefault()
zone.ondragover=e=>{e.preventDefault();zone.classList.add('over')}
zone.ondragleave=()=>zone.classList.remove('over')
zone.ondrop=e=>{e.preventDefault();zone.classList.remove('over');handleFiles(e.dataTransfer.files)}
function el(p,t,v){let a=document.createElement(t);a.textContent=v;p.append(a);return a}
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
source=f;data=r;render();renderPhase3();$('status').textContent='';$('home').hidden=true;$('report').hidden=false;window.scrollTo(0,0)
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
if(ex){
let risk=String(sum.overall_risk||'none').toLowerCase()
let riskCls=['high','medium','low','none'].includes(risk)?'risk-'+risk:'risk-none'
ex.hidden=false;ex.replaceChildren()
let row=document.createElement('div');row.className='exec-row'
let badge=document.createElement('span');badge.className='risk-pill '+riskCls;badge.textContent='Risk: '+risk.toUpperCase()
row.append(badge)
for(let [lbl,val] of [['Type',o.detected],['Size',o.bytes.toLocaleString()+' B'],['Entropy',o.entropy+'/8'],['High',sum.counts?.high||0],['Medium',sum.counts?.medium||0],['Low',sum.counts?.low||0]]){
let sp=document.createElement('span');let st=document.createElement('strong');st.textContent=lbl+': ';sp.append(st,document.createTextNode(String(val)));row.append(sp)
}
ex.append(row)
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
let b=make(parent,'button','copy');b.title='Copy '+label;b.setAttribute('aria-label',b.title);icon(b,'copy')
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
let lines=[]
for(let i=0;i<buf.length;i+=16){let a=[...buf.slice(i,i+16)]
lines.push((i+start).toString(16).padStart(8,'0')+'   '+a.map(v=>v.toString(16).padStart(2,'0')).join(' ').padEnd(48)+'  '+a.map(v=>v>=32&&v<127?String.fromCharCode(v):'.').join(''))}
$('offset').value=start;$('hex').textContent=lines.join('\n')||'Empty file';$('hex').scrollTop=0
$('prev').disabled=!start;$('next').disabled=start+512>=f.size
$('range').textContent=f.size?'Bytes '+(start+1)+'–'+(start+buf.length)+' of '+f.size:'0 bytes'}
$('go').onclick=()=>page(+$('offset').value)
$('prev').onclick=()=>page(position-512);$('next').onclick=()=>page(position+512)
$('reset').onclick=()=>location.reload()
$('save').onclick=()=>{let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));a.download='FileDNA-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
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
ctx.fillStyle='#0b0f17';ctx.fillRect(0,0,512,220)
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
const localModes=new Set(['original','red','green','blue','alpha','bitplane','adjust','edges','hidden','histogram'])
if(localModes.has(q.mode)){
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
let card=document.createElement('div');card.style.cssText='background:#0b0f17;border:1px solid #334155;border-radius:5px;padding:6px;text-align:center;font-size:11px;color:#94a3b8'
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
if(!data)return
data['Case notes']={case_id:$('caseId').value,tags:$('caseTags').value,notes:$('caseNotes').value}
let res=await fetch('/api/export-html',{method:'POST',headers:{'X-FileDNA':window.__FILEDNA__.token,'Content-Type':'application/json'},body:JSON.stringify(data)})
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
const MULTIPART_OVERHEAD=65536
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
async function apiFetch(url,opts,errEl){
let target=errEl||$('status')
try{
let res=await fetch(url,opts)
if(!res.ok){
let msg='HTTP '+res.status
try{let j=await res.json();if(j&&j.error)msg=j.error}catch(_){}
throw Error(msg)
}
return res
}catch(e){
if(target){target.textContent='Request failed: '+e.message}
throw e
}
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
function runSearchWorker(msg){
return new Promise((resolve,reject)=>{
const w=new Worker('/web/workers/search.worker.js');
w.onmessage=ev=>{w.terminate();ev.data.ok?resolve(ev.data):reject(Error(ev.data.error))};
w.onerror=ev=>{w.terminate();reject(Error(ev.message||'Worker error'))};
w.postMessage(msg);
});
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
if(match){out.textContent=`MATCH (${match[0].toUpperCase()})`;out.style.color='#34d399'}
else if(/^[0-9a-f]{32}$/.test(q)||/^[0-9a-f]{40}$/.test(q)||/^[0-9a-f]{64}$/.test(q)){
let algo=q.length===64?'SHA-256':q.length===40?'SHA-1':'MD5'
out.textContent=`NO MATCH (${algo})`;out.style.color='#f87171'
}else{out.textContent='Enter a valid MD5, SHA-1, or SHA-256 hex digest';out.style.color='#f59e0b'}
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
else if($('verifyOut')){$('verifyOut').textContent='No checksum found in manifest';$('verifyOut').style.color='#f59e0b'}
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
$('printPdf').onclick=()=>{
let prev=document.title
if(source?.name)document.title='FileDNA-'+source.name+'-report'
window.print()
setTimeout(()=>{document.title=prev},500)
};
$('bars').onclick=e=>{
let idx=[...$('bars').children].indexOf(e.target);
if(idx>=0&&source){let off=Math.floor((idx/64)*source.size);$('offset').value=off;page(off);$('raw').scrollIntoView({behavior:'smooth'})}
};
// Streaming FIPS 180-4 SHA-256 hasher (constant memory, chunk-based)
class Sha256Stream{
constructor(){
this.h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19])
this.k=Sha256Stream.K||(Sha256Stream.K=new Uint32Array([
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]))
this.buf=new Uint8Array(64);this.bufLen=0;this.bytes=0;this.w=new Uint32Array(64)
}
_compress(block,off){
const w=this.w,k=this.k,h=this.h
for(let i=0;i<16;i++)w[i]=(block[off+i*4]<<24)|(block[off+i*4+1]<<16)|(block[off+i*4+2]<<8)|block[off+i*4+3]
for(let i=16;i<64;i++){
const a=w[i-15],b=w[i-2]
const s0=((a>>>7)|(a<<25))^((a>>>18)|(a<<14))^(a>>>3)
const s1=((b>>>17)|(b<<15))^((b>>>19)|(b<<13))^(b>>>10)
w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0
}
let [a,b,c,d,e,f,g,hh]=h
for(let i=0;i<64;i++){
const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7))
const ch=(e&f)^((~e)&g)
const t1=(hh+S1+ch+k[i]+w[i])>>>0
const S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10))
const maj=(a&b)^(a&c)^(b&c)
const t2=(S0+maj)>>>0
hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0
}
h[0]=(h[0]+a)>>>0;h[1]=(h[1]+b)>>>0;h[2]=(h[2]+c)>>>0;h[3]=(h[3]+d)>>>0
h[4]=(h[4]+e)>>>0;h[5]=(h[5]+f)>>>0;h[6]=(h[6]+g)>>>0;h[7]=(h[7]+hh)>>>0
}
update(chunk){
this.bytes+=chunk.length
let pos=0
if(this.bufLen>0){
const take=Math.min(64-this.bufLen,chunk.length)
this.buf.set(chunk.subarray(0,take),this.bufLen)
this.bufLen+=take;pos+=take
if(this.bufLen===64){this._compress(this.buf,0);this.bufLen=0}
}
while(pos+64<=chunk.length){this._compress(chunk,pos);pos+=64}
if(pos<chunk.length){this.buf.set(chunk.subarray(pos),0);this.bufLen=chunk.length-pos}
}
hex(){
const bits=this.bytes*8
this.buf[this.bufLen++]=0x80
if(this.bufLen>56){this.buf.fill(0,this.bufLen);this._compress(this.buf,0);this.bufLen=0}
this.buf.fill(0,this.bufLen,56)
const hi=Math.floor(bits/0x100000000),lo=bits>>>0
const dv=new DataView(this.buf.buffer);dv.setUint32(56,hi,false);dv.setUint32(60,lo,false)
this._compress(this.buf,0)
return Array.from(this.h).map(v=>v.toString(16).padStart(8,'0')).join('')
}
}
async function sha256File(file,onProgress,signal){
const CHUNK=1024*1024,hasher=new Sha256Stream()
const total=file.size||1
for(let pos=0;pos<file.size;pos+=CHUNK){
if(signal?.aborted)throw new DOMException('Cancelled','AbortError')
const end=Math.min(file.size,pos+CHUNK)
const chunk=new Uint8Array(await file.slice(pos,end).arrayBuffer())
hasher.update(chunk)
if(onProgress)onProgress(Math.min(100,Math.round((end/total)*100)))
}
return hasher.hex()
}
async function sha256Hex(buf){
return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',buf))).map(b=>b.toString(16).padStart(2,'0')).join('')
}
let batchResults=[],batchSort={key:'name',asc:true},batchAbort=null;
const PARTIAL_BYTES=4*1024*1024
const RISK_ORDER={high:3,medium:2,low:1,none:0,'—':-1}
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
async function detectBatchDuplicates(fileList,onHashProgress,signal){
const bySize=new Map(),dupFlags=new Map()
for(let f of fileList){let g=bySize.get(f.size)||[];g.push(f);bySize.set(f.size,g)}
const fullHashes=new Map()
for(let [sz,grp] of bySize){
if(grp.length<2)continue
const byPartial=new Map()
for(let f of grp){
if(signal?.aborted)throw new DOMException('Cancelled','AbortError')
const pkey=sz<=PARTIAL_BYTES?'full':await sha256Hex(await f.slice(0,PARTIAL_BYTES).arrayBuffer())
const pg=byPartial.get(pkey)||[];pg.push(f);byPartial.set(pkey,pg)
}
for(let pg of byPartial.values()){
if(pg.length<2)continue
const seen=new Set()
for(let f of pg){
const fh=await sha256File(f,pct=>onHashProgress&&onHashProgress(f.name,pct),signal)
fullHashes.set(f,fh)
if(seen.has(fh))dupFlags.set(f,true)
else seen.add(fh)
}
}
}
return {fullHashes,dupFlags}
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
$('batchJson').onclick=()=>{let a=document.createElement('a');a.download='filedna-batch.json';a.href=URL.createObjectURL(new Blob([JSON.stringify(batchResults.map(({file,...rest})=>rest),null,2)],{type:'application/json'}));a.click()}
$('batchCsv').onclick=()=>{let lines=['name,status,type,risk,findings,bytes,sha256',...batchResults.map(r=>[r.name,r.status,r.type,r.risk,r.findings,r.bytes,r.sha256].map(x=>`"${String(x).replace(/"/g,'""')}"`).join(','))];let a=document.createElement('a');a.download='filedna-batch.csv';a.href=URL.createObjectURL(new Blob([lines.join('\n')],{type:'text/csv'}));a.click()}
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
const draw=q=>{
ul.replaceChildren()
let ql=String(q||'').toLowerCase()
for(let ev of events){
if(ql&&!ev.source.toLowerCase().includes(ql)&&!ev.raw.toLowerCase().includes(ql))continue
let li=document.createElement('li');li.className='tl-item'
let tsEl=document.createElement('span');tsEl.className='tl-ts';tsEl.textContent=new Date(ev.ts).toISOString().replace('T',' ').replace('.000Z',' UTC')
let info=document.createElement('span');el(info,'code',ev.source);info.append(document.createTextNode(' — '+ev.raw))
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
if(!gps){box.hidden=true;return}
box.hidden=false;box.replaceChildren()
el(box,'strong','EXIF Location Visualization (Opt-In)')
el(box,'p',`Coordinates: ${gps.lat.toFixed(6)}, ${gps.lon.toFixed(6)} — no map request is sent until you click a link below.`).style.fontSize='12px'
let row=document.createElement('div');row.className='row';row.style.gap='10px'
let osm=document.createElement('a');osm.href=`https://www.openstreetmap.org/?mlat=${gps.lat}&mlon=${gps.lon}#map=15/${gps.lat}/${gps.lon}`;osm.target='_blank';osm.rel='noreferrer';osm.textContent='Open in OpenStreetMap ↗'
let gm=document.createElement('a');gm.href=`https://maps.google.com/?q=${gps.lat},${gps.lon}`;gm.target='_blank';gm.rel='noreferrer';gm.textContent='Open in Google Maps ↗'
row.append(osm,gm);box.append(row)
}
function restoreCaseNotes(){
let key=data?.Hashes?.sha256;if(!key)return
let saved=localStorage.getItem('filedna_case_'+key)
if(!saved)return
try{
let obj=JSON.parse(saved)
$('caseId').value=obj.id||''
$('caseTags').value=obj.tags||''
$('caseNotes').value=obj.notes||''
if($('casePersist'))$('casePersist').checked=true
}catch(_){}
}
function renderPhase3(){
renderTimeline()
renderStructureTree()
renderGpsCard()
restoreCaseNotes()
}
if($('exportCases'))$('exportCases').onclick=()=>{
let cases={}
for(let k of Object.keys(localStorage)){
if(k.startsWith('filedna_case_')){try{cases[k]=JSON.parse(localStorage.getItem(k))}catch(_){}}
}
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
for(let k of Object.keys(localStorage)){if(k.startsWith('filedna_case_'))localStorage.removeItem(k)}
$('caseId').value='';$('caseTags').value='';$('caseNotes').value='';
$('toast').textContent='Cleared all locally saved case notes.'
};
for(let id of ['caseId','caseTags','caseNotes']){
$(id).addEventListener('input',()=>{
if(!$('casePersist').checked)return
let key=data?.Hashes?.sha256;if(!key)return
localStorage.setItem('filedna_case_'+key,JSON.stringify({id:$('caseId').value,tags:$('caseTags').value,notes:$('caseNotes').value}))
})
}
const i18n={
en:{drop:'Drop a file here',choose:'Choose file',tools:'Tools',reset:'← New file'},
es:{drop:'Suelta un archivo aquí',choose:'Elegir archivo',tools:'Herramientas',reset:'← Nuevo archivo'},
fr:{drop:'Déposez un fichier ici',choose:'Choisir un fichier',tools:'Outils',reset:'← Nouveau fichier'}
};
function applyLang(l){
let t=i18n[l]||i18n.en;
let dz=$('zone')?.querySelector('h2');if(dz)dz.textContent=t.drop;
if($('pick'))$('pick').textContent=t.choose;
if($('toggleTools'))$('toggleTools').textContent=t.tools;
if($('reset'))$('reset').textContent=t.reset;
}
const savedLang=localStorage.getItem('filedna_lang')||'en';
$('langSel').value=savedLang;applyLang(savedLang);
$('langSel').onchange=e=>{localStorage.setItem('filedna_lang',e.target.value);applyLang(e.target.value)};
function updateOnlineState(){
if(!navigator.onLine){$('status').textContent='Offline mode: in-browser image tools, hex/regex search, and checksum verification remain available; backend inspection requires a connection.'}
else if($('status').textContent.startsWith('Offline mode:')){$('status').textContent=''}
}
window.addEventListener('online',updateOnlineState);window.addEventListener('offline',updateOnlineState);updateOnlineState();
if($('modeBadge'))$('modeBadge').textContent='v'+(window.__FILEDNA__.version||'1.0.0')+' · '+(window.__FILEDNA__.localMode?'LOCAL':'CLOUD');
$('trySample').onclick=()=>{
let sample=new File(['FileDNA Sample Artifact\nhttps://example.com/indicator\nUser-Agent: FileDNA/1.0\n'], 'sample_artifact.txt', {type:'text/plain'});
inspect(sample);
};
window.addEventListener('DOMContentLoaded',()=>setTimeout(()=>$('boot')?.classList.add('done'),650))
