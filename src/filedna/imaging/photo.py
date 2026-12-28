"""Local photographic measurements. Keep originals untouched."""
from io import BytesIO
from functools import lru_cache
from hashlib import sha256
import struct
from PIL import Image, ImageChops, ImageOps, ImageEnhance, ImageFilter, ImageStat

LIMIT = 20000000


def load(data):
    im=Image.open(BytesIO(data))
    if im.width*im.height>LIMIT:
        raise ValueError('Photo tools support up to 20 megapixels.')
    return im


@lru_cache(maxsize=1)
def standards():
    tables={}
    sample=Image.new('RGB',(8,8))
    for q in range(1,101):
        buf=BytesIO()
        sample.save(buf,'JPEG',quality=q)
        tables[q]=Image.open(BytesIO(buf.getvalue())).quantization
    return tables


def quality(tables):
    def error(q):
        return sum(abs(v-w) for k,table in tables.items() if k in (0,1)
                   for v,w in zip(table,standards()[q][k]))
    if 0 not in tables:
        return 'Nonstandard table IDs'
    q=min(standards(),key=error)
    return dict(nearest_quality=q,absolute_table_error=error(q),
                method='Closest Pillow JPEG tables 0 and 1. Not an edit probability.')


def frame(data):
    # Walk complete marker segments, skipping metadata and embedded thumbnails.
    pos=2
    while pos<len(data) and data[pos]==255:
        while pos<len(data) and data[pos]==255:
            pos+=1
        marker=data[pos]
        pos+=1
        if marker in (192,193,194):
            n=data[pos+7]
            factors=data[pos+9:pos+9+n*3:3]
            return pos+3,8*max(x>>4 for x in factors),8*max(x&15 for x in factors)
        if marker in (217,218):
            break
        length=int.from_bytes(data[pos:pos+2],'big')
        if length<2:
            break
        pos+=length
    raise ValueError('Unsupported JPEG frame layout.')


def padded(data,im):
    offset,bx,by=frame(data)
    width=(im.width+bx-1)//bx*bx
    height=(im.height+by-1)//by*by
    if (width,height)==im.size:
        return im,0,0
    # Change only the in-memory display bounds, preserving the MCU grid.
    raw=data[:offset]+struct.pack('>HH',height,width)+data[offset+4:]
    return load(raw),width-im.width,height-im.height


def icc(im):
    from PIL import ImageCms
    profile=im.info.get('icc_profile')
    if not profile:
        raise ValueError('No embedded ICC profile. No transform to compare.')
    return ImageCms.ImageCmsProfile(BytesIO(profile))


def describe(data):
    im=load(data)
    r={'Photo digest':dict(format=im.format,width=im.width,height=im.height,
                            frames=getattr(im,'n_frames',1),mode=im.mode)}
    profile=im.info.get('icc_profile')
    if profile:
        d=r['ICC profile']=dict(bytes=len(profile),sha256=sha256(profile).hexdigest())
        try:
            from PIL import ImageCms
            d['description']=ImageCms.getProfileDescription(icc(im)).strip()
        except Exception as exc:
            d['warning']=str(exc)
    if im.format=='JPEG':
        r['JPEG compression']=dict(quality=quality(im.quantization),sampling=im.layer,
                                    progressive=bool(im.info.get('progressive')),tables=im.quantization)
        try:
            _,dx,dy=padded(data,im)
            r['Encoded margins']=dict(extra_columns=dx,extra_rows=dy)
        except Exception as e:
            r['Encoded margins']=str(e)
    if 'A' in im.getbands() or 'transparency' in im.info:
        h=im.convert('RGBA').getchannel('A').histogram()
        r['Transparency']=dict(transparent=h[0],partial=sum(h[1:255]),opaque=h[255])
    rgb=im.convert('RGB')
    r['Photo digest']['RGB pixel SHA-256']=sha256(rgb.tobytes()).hexdigest()
    r['RGB statistics']=dict(mean=ImageStat.Stat(rgb).mean,extrema=rgb.getextrema())
    return r


def decode_stereogram(rgb):
    """Auto-detect autostereogram repeat period and reconstruct a contrast-stretched disparity map."""
    gray = rgb.convert('L')
    w, h = gray.size
    if w < 40:
        return gray, 0
    min_p = max(16, w // 20)
    max_p = min(w // 2, 260)
    best_p, best_score = min_p, float('inf')
    # Sample middle strip for fast autocorrelation
    strip = gray.crop((0, h // 4, w, max(h // 4 + 1, (3 * h) // 4)))
    sw, sh = strip.size
    for p in range(min_p, max_p + 1, 2):
        left = strip.crop((0, 0, sw - p, sh))
        right = strip.crop((p, 0, sw, sh))
        diff = ImageChops.difference(left, right)
        hist = diff.histogram()
        score = sum(i * c for i, c in enumerate(hist)) / max((sw - p) * sh, 1)
        if score < best_score:
            best_score, best_p = score, p
    left = gray.crop((0, 0, w - best_p, h))
    right = gray.crop((best_p, 0, w, h))
    disparity = ImageChops.difference(left, right)
    return ImageOps.autocontrast(disparity), best_p


def view(data,mode,quality=90,gain=16,hue=0,saturation=100,value=100):
    im=load(data)
    orientation=im.getexif().get(274,1)
    rgb=im.convert('RGB')
    result=rgb
    note='Decoded RGB values without an ICC transform.'
    if mode=='ela':
        buf=BytesIO()
        rgb.save(buf,'JPEG',quality=max(1,min(100,int(quality))),subsampling=0)
        delta=ImageChops.difference(rgb,Image.open(BytesIO(buf.getvalue())))
        result=delta.point([min(255,i*max(1,min(100,int(gain)))) for i in range(256)]*3)
        note='Absolute difference after JPEG 4:4:4 recompression. Texture and edges also create bright areas. Mean RGB error '+str([round(v,2) for v in ImageStat.Stat(delta).mean])
    elif mode=='adjust':
        h,s,v=rgb.convert('HSV').split()
        result=Image.merge('HSV',(h.point([(i+round(hue*255/360))%256 for i in range(256)]),
                     s.point(lambda i:i*saturation/100),v.point(lambda i:i*value/100))).convert('RGB')
        note='Hue, saturation and brightness adjustment. Clipped values may hide detail.'
    elif mode=='hidden':
        if im.format=='JPEG':
            wider,dx,dy=padded(data,im)
            result=wider.convert('RGB')
            if dx or dy:
                result.paste(ImageEnhance.Brightness(rgb).enhance(.2),(0,0))
            note=f'{dx} extra columns and {dy} extra rows before orientation. Visible area dimmed when padding exists. Padding may be generated by the decoder or encoder.'
        else:
            alpha=im.convert('RGBA').getchannel('A')
            result=Image.composite(rgb,Image.new('RGB',im.size,'#303030'),alpha.point([255]*255+[0]))
            note='RGB under transparent or translucent pixels. Opaque pixels are shown in charcoal.'
    elif mode=='alpha':
        result=im.convert('RGBA').getchannel('A')
        note='White is opaque. Black is transparent.'
    elif mode=='original':
        rgba=im.convert('RGBA')
        result=Image.new('RGB',im.size,'white')
        result.paste(rgba,mask=rgba.getchannel('A'))
        note='First frame on white, without color management.'
    elif mode in ('managed','icc-diff'):
        from PIL import ImageCms
        managed=ImageCms.profileToProfile(im if im.mode in ('CMYK','L','LAB') else rgb,icc(im),
                                           ImageCms.createProfile('sRGB'),outputMode='RGB')
        result=managed if mode=='managed' else ImageChops.difference(rgb,managed).point(lambda i:i*8)
        note='Embedded profile converted to sRGB.' if mode=='managed' else 'ICC conversion versus raw RGB. Absolute difference amplified 8×.'
    elif mode=='edges':
        result=rgb.convert('L').filter(ImageFilter.FIND_EDGES)
        note='Luminance edges, including natural detail.'
    elif mode=='levels':
        result=ImageOps.autocontrast(rgb)
        note='Each channel stretched to its available range.'
    elif mode=='negative':
        result=ImageOps.invert(rgb)
        note='Inverted RGB channels.'
    elif mode=='noise':
        blurred=rgb.filter(ImageFilter.MedianFilter(3))
        result=ImageChops.difference(rgb,blurred).point(lambda i:min(255,i*8))
        note='Median-filter noise residual (8×). Inconsistent noise can indicate splicing.'
    elif mode=='gradient':
        result=rgb.convert('L').filter(ImageFilter.EMBOSS)
        note='Luminance gradient / lighting-direction relief.'
    elif mode=='bitplane':
        result=rgb.point(lambda i:(i&1)*255)
        note='LSB (bit-0) plane amplified. Uniform noise vs structured patterns can reveal steganography.'
    elif mode=='ghost':
        buf=BytesIO()
        rgb.save(buf,'JPEG',quality=75)
        buf.seek(0)
        recomp=Image.open(buf).convert('RGB')
        result=ImageChops.difference(rgb,recomp).point(lambda i:min(255,i*12))
        note='JPEG Ghost (recompressed at Q75, 12× difference) to highlight double-compressed regions.'
    elif mode=='clone':
        from PIL import ImageDraw
        blk=16
        w,h=rgb.size
        gray=rgb.convert('L')
        seen={}
        out=rgb.copy()
        draw=ImageDraw.Draw(out)
        hits=0
        for y in range(0,h-blk+1,blk):
            for x in range(0,w-blk+1,blk):
                patch=gray.crop((x,y,x+blk,y+blk)).resize((4,4)).tobytes()
                if patch in seen:
                    px,py=seen[patch]
                    if abs(px-x)>blk*2 or abs(py-y)>blk*2:
                        draw.rectangle([px,py,px+blk,py+blk],outline=(239,68,68),width=2)
                        draw.rectangle([x,y,x+blk,y+blk],outline=(239,68,68),width=2)
                        hits+=1
                else:
                    seen[patch]=(x,y)
        result=out
        note=f'Copy-move / clone block check ({hits} matching non-adjacent 16×16 block pair(s)).'
    elif mode=='stereogram':
        result, period = decode_stereogram(rgb)
        note=f'Stereogram disparity map (detected repeat period: {period} px).'
    elif mode=='histogram':
        from PIL import ImageDraw
        hist_img = Image.new('RGB', (512, 200), (11, 15, 23))
        draw = ImageDraw.Draw(hist_img)
        r_h, g_h, b_h = rgb.getchannel('R').histogram(), rgb.getchannel('G').histogram(), rgb.getchannel('B').histogram()
        mx = max(max(r_h), max(g_h), max(b_h), 1)
        for x in range(256):
            for ch, col in ((r_h, (239, 68, 68)), (g_h, (52, 211, 153)), (b_h, (56, 189, 248))):
                h_bar = int(ch[x] * 180 / mx)
                draw.line([(x * 2, 190), (x * 2, 190 - h_bar)], fill=col, width=1)
        result = hist_img
        note = 'RGB channel intensity histogram (0-255).'
    elif mode in ('Red','Green','Blue'):
        result=rgb.getchannel(mode[0])
        note=mode+' channel intensity.'
    elif mode!='raw':
        raise ValueError('Unknown photo view.')
    op={2:0,3:3,4:1,5:5,6:4,7:6,8:2}.get(orientation)
    if op is not None:
        result=result.transpose(Image.Transpose(op))
    result.info.clear()
    buf=BytesIO()
    result.save(buf,'PNG',compress_level=2)
    return buf.getvalue(),note
