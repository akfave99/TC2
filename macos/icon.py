"""Draw the TC2 radar mark at each macOS icon resolution."""
import sys
from pathlib import Path
from PySide6.QtCore import Qt, QRectF, QPointF
from PySide6.QtGui import QColor, QImage, QPainter, QPainterPath, QPen, QLinearGradient, QRadialGradient
def draw(n, path):
    img=QImage(n,n,QImage.Format_ARGB32_Premultiplied)
    img.fill(Qt.transparent)
    p=QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(n/1024,n/1024)
    box=QRectF(100,100,824,824)
    p.setPen(Qt.NoPen)
    for i in range(32,0,-2):
        p.setBrush(QColor(0,15,33,6))
        p.drawRoundedRect(box.adjusted(-i,14-i,i,14+i),188+i,188+i)
    g=QLinearGradient(240,100,685,930)
    for t,c in [(0,'#165376'),(.53,'#092944'),(1,'#03142c')]:g.setColorAt(t,QColor(c))
    p.setBrush(g)
    p.setPen(QPen(QColor('#488094'),5))
    p.drawRoundedRect(box,188,188)
    p.translate(512,512)
    def stroke(color,w):
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(color),w,Qt.SolidLine,Qt.RoundCap,Qt.RoundJoin))
    if n>=64:
        stroke('#30617a',5)
        for r in (104,208,320):p.drawEllipse(QPointF(),r,r)
        p.drawLine(-320,0,320,0)
        p.drawLine(0,-320,0,320)
    p.setPen(Qt.NoPen)
    g=QLinearGradient(-25,-230,206,-184)
    g.setColorAt(0,QColor('#001df7cf'))
    g.setColorAt(1,QColor('#ae1df7cf'))
    p.setBrush(g)
    p.drawPie(QRectF(-318,-318,636,636),45*16,66*16)
    stroke('#51f3ce',48 if n>=64 else 62)
    p.drawArc(QRectF(-316,-316,632,632),76*16,214*16)
    p.drawLine(0,0,221,-221)
    stroke('#e4fffa',43 if n>=64 else 55)
    p.drawArc(QRectF(-181,-181,362,362),104*16,161*16)
    p.setPen(Qt.NoPen)
    for x,y,r,c in [(0,0,62,'#ffffff'),(221,-221,62,'#ffbf50')]:
        p.setBrush(QColor(c))
        p.drawEllipse(QPointF(x,y),r,r)
    two=QPainterPath(QPointF(119,105))
    two.cubicTo(132,10,294,16,292,114)
    two.cubicTo(292,172,202,211,116,298)
    two.lineTo(302,298)
    stroke('#f5fffe',57 if n>=64 else 75)
    p.drawPath(two)
    p.end()
    assert img.save(str(path))
for size in (16,32,128,256,512):
    for scale in (1,2):
        draw(size*scale,Path(sys.argv[1])/f"icon_{size}x{size}{'@2x' if scale==2 else ''}.png")
# PNG-backed ICNS entries, including Retina representations.
from struct import pack
def chunk(tag,data):
    return tag.encode('ascii')+pack('>I',len(data)+8)+data
entries=[]
for size,tags in [(16,('icp4','ic11')),(32,('icp5','ic12')),(128,('ic07','ic13')),(256,('ic08','ic14')),(512,('ic09','ic10'))]:
    for tag,suffix in zip(tags,('','@2x')):
        entries.append(chunk(tag,(Path(sys.argv[1])/f'icon_{size}x{size}{suffix}.png').read_bytes()))
Path(sys.argv[2]).write_bytes(chunk('icns',b''.join(entries)))
