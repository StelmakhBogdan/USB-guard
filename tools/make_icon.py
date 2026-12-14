"""Генерує іконку USB Guard: winres/app.ico, assets/toast.png (256), assets/icon64.png.
Потрібен Pillow:  pip install pillow
Запуск з кореня репозиторію:  python tools/make_icon.py   (далі: npm run build:res)
"""
import os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from PIL import Image, ImageDraw, ImageFilter
import math
S=1024
NAVY=(14,32,64,255); NAVY2=(24,52,98,255); GOLD=(232,180,48,255); GOLD_D=(168,118,22,255); WHITE=(255,255,255,255); BLUE=(40,98,200,255)

def feather(d, x0, y0, ang, length, width, fill, outline):
    a=math.radians(ang); dx,dy=math.cos(a),math.sin(a); nx,ny=-dy,dx
    tip=(x0+dx*length, y0+dy*length)
    pts=[(x0+nx*width/2,y0+ny*width/2),
         (x0+dx*length*0.75+nx*width/2.4, y0+dy*length*0.75+ny*width/2.4),
         tip,
         (x0+dx*length*0.75-nx*width/2.4, y0+dy*length*0.75-ny*width/2.4),
         (x0-nx*width/2,y0-ny*width/2)]
    d.polygon(pts, fill=fill, outline=outline, width=6)

def wings(d, cx, cy, scale, mirror):
    s=-1 if mirror else 1
    # feathers from top to bottom: angle (deg from +x, mirrored), length
    spec=[(-14,430,92),(-4,400,88),(7,360,84),(18,310,80),(29,250,74)]
    for i,(ang,L,w) in enumerate(spec):
        y=cy-120+i*46
        x=cx+s*40
        a=ang if not mirror else 180-ang
        feather(d, x, y, a, L*scale, w*scale, GOLD if i%2==0 else (245,200,80,255), GOLD_D)

def shield_pts(cx, top, w, h):
    return [(cx-w/2,top),(cx+w/2,top),(cx+w/2,top+h*0.45),
            (cx+w*0.36,top+h*0.75),(cx,top+h),(cx-w*0.36,top+h*0.75),(cx-w/2,top+h*0.45)]

def big():
    im=Image.new("RGBA",(S,S),(0,0,0,0)); d=ImageDraw.Draw(im)
    cx,cy=S/2,S/2
    # roundel
    d.ellipse([28,28,S-28,S-28], fill=GOLD)
    d.ellipse([58,58,S-58,S-58], fill=NAVY)
    d.ellipse([96,96,S-96,S-96], outline=NAVY2, width=10)
    # wings
    wings(d, cx, cy+20, 1.0, False); wings(d, cx, cy+20, 1.0, True)
    # shield
    sp=shield_pts(cx, 250, 330, 470)
    d.polygon([(x,y+10) for x,y in shield_pts(cx,240,370,500)], fill=GOLD_D)
    d.polygon(shield_pts(cx,240,370,500), fill=GOLD)
    d.polygon(sp, fill=BLUE)
    d.polygon([(cx,250),(cx+165,250),(cx+165,250+470*0.45),(cx+165*0.72,250+470*0.75),(cx,720)], fill=(30,80,175,255))
    # USB plug
    d.rounded_rectangle([cx-62,400,cx+62,590], radius=22, fill=WHITE)
    d.rectangle([cx-44,320,cx+44,405], fill=WHITE)
    d.rectangle([cx-26,345,cx-8,372], fill=BLUE); d.rectangle([cx+8,345,cx+26,372], fill=BLUE)
    d.rectangle([cx-12,590,cx+12,640], fill=WHITE)
    # star
    r1,r2=46,19; sc=(cx,180)
    pts=[]
    for i in range(10):
        r=r1 if i%2==0 else r2; a=math.radians(-90+i*36)
        pts.append((sc[0]+r*math.cos(a), sc[1]+r*math.sin(a)))
    d.polygon(pts, fill=GOLD)
    return im

def small():
    im=Image.new("RGBA",(S,S),(0,0,0,0)); d=ImageDraw.Draw(im); cx=S/2
    d.ellipse([20,20,S-20,S-20], fill=GOLD); d.ellipse([90,90,S-90,S-90], fill=NAVY)
    # simplified wings: two bold gold bars
    for m in (1,-1):
        d.polygon([(cx+m*120,430),(cx+m*470,330),(cx+m*450,450),(cx+m*120,560)], fill=GOLD)
    d.polygon(shield_pts(cx,200,420,600), fill=GOLD)
    d.polygon(shield_pts(cx,240,340,510), fill=BLUE)
    d.rounded_rectangle([cx-80,400,cx+80,620], radius=24, fill=WHITE)
    d.rectangle([cx-56,300,cx+56,410], fill=WHITE)
    d.rectangle([cx-34,330,cx-10,370], fill=BLUE); d.rectangle([cx+10,330,cx+34,370], fill=BLUE)
    return im

B=big(); Sm=small()
sizes=[16,20,24,32,40,48,64,96,128,256]
frames=[(Sm if s<=32 else B).resize((s,s), Image.LANCZOS) for s in sizes]
frames[-1].save(os.path.join(ROOT, "winres", "app.ico"), format="ICO", sizes=[(s,s) for s in sizes], append_images=frames[:-1])
B.resize((256, 256), Image.LANCZOS).save(os.path.join(ROOT, "assets", "toast.png"))
B.resize((64, 64), Image.LANCZOS).save(os.path.join(ROOT, "assets", "icon64.png"))
print("OK: winres/app.ico, assets/toast.png, assets/icon64.png")
