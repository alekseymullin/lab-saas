#!/usr/bin/env python3
"""Editable diagrams.net source and matching SVG preview, both from the inventory."""
import xml.etree.ElementTree as ET
from pathlib import Path
from inventory import LO, AS, OOB, HOSTS, IP, SERVICES, ROUTERS
BASE = Path(__file__).parent / "docs"
mx = ET.Element("mxfile", host="app.diagrams.net", compressed="false")
W, H = 1680, 960
INK, GREY, SKY, GREEN, RED, BLUE = "#132D45", "#50687B", "#19739A", "#007A72", "#B2483B", "#295EB2"
PAPER, LINE = "#F5F8FB", "#D1DFEA"


def page(name):
    global root, svg, boxes
    boxes = {}
    g = ET.SubElement(ET.SubElement(mx, "diagram", name=name, id="p"+str(len(mx)+1)), "mxGraphModel",
                      page="1",pageScale="1",pageWidth=str(W),pageHeight=str(H),grid="1",gridSize="10",background=PAPER)
    root = ET.SubElement(g,"root")
    ET.SubElement(root,"mxCell",id="0")
    ET.SubElement(root,"mxCell",id="1",parent="0")
    svg = ET.Element("svg",xmlns="http://www.w3.org/2000/svg",width=str(W),height=str(H),viewBox=f"0 0 {W} {H}")
    ET.SubElement(svg,"rect",width="100%",height="100%",fill=PAPER)


def box(key,x,y,w,h,lines,fill="none",stroke="none",color=INK,size=18,bold=False,align="center",radius=10):
    boxes[key]=(x,y,w,h)
    st = (f"rounded=1;arcSize=12;whiteSpace=wrap;html=0;fillColor={fill};strokeColor={stroke};strokeWidth=1.5;"
          f"fontColor={color};fontFamily=Arial;fontSize={size};align={align};verticalAlign=middle;"
          f"fontStyle={int(bold)};spacing=0;")
    cell = ET.SubElement(root,"mxCell",id=key,value=lines,style=st,parent="1",vertex="1")
    ET.SubElement(cell,"mxGeometry",x=str(x),y=str(y),width=str(w),height=str(h),attrib={"as":"geometry"})
    if fill!="none" or stroke!="none":
        ET.SubElement(svg,"rect",x=str(x),y=str(y),width=str(w),height=str(h),rx=str(radius),stroke=stroke,
                      fill=fill,attrib={"stroke-width":"1.5"})
    if lines:
        rows = lines.split("\n")
        for i,line in enumerate(rows):
            style={"font-size":str(size),"font-family":"Arial, sans-serif","font-weight":"700" if bold else "400",
                   "fill":color,"text-anchor":"middle" if align=="center" else "start"}
            ET.SubElement(svg,"text",x=str(x+w/2 if align=="center" else x),
                          y=str(y+h/2+(i-(len(rows)-1)/2)*size*1.35+size*.35),attrib=style).text=line


def edge(a,b,color,exitx=.5,exity=1,enterx=.5,entery=0,dash=False,width=3):
    st = (f"edgeStyle=none;endArrow=none;startArrow=none;strokeColor={color};strokeWidth={width};"
          f"exitX={exitx};exitY={exity};entryX={enterx};entryY={entery};dashed={int(dash)};")
    cell = ET.SubElement(root,"mxCell",id="e"+str(len(root)),style=st,source=a,target=b,parent="1",edge="1")
    ET.SubElement(cell,"mxGeometry",attrib={"as":"geometry","relative":"1"})
    def point(node,fx,fy):
        x,y,w,h=boxes[node]
        return (x+w*fx,y+h*fy)
    x,y=point(a,exitx,exity)
    xx,yy=point(b,enterx,entery)
    line=ET.Element("line",x1=str(x),y1=str(y),x2=str(xx),y2=str(yy),stroke=color,
                    attrib={"stroke-width":str(width),"stroke-dasharray":"9 6" if dash else "none"})
    svg.insert(1,line)


def header(title,desc,num):
    box("title",48,24,1280,52,title,color=INK,size=34,bold=True,align="left")
    box("subtitle",50,80,1490,30,desc,color=GREY,size=19,align="left")
    box("number",1450,26,180,42,num,INK,"none","white",17,True)


def save(name):
    ET.indent(svg)
    (BASE/name).write_bytes(ET.tostring(svg,encoding="utf-8",xml_declaration=True)+b"\n")


page("01  •  CLOS")
header("Сеть ЦОД   /   физические подключения",
       "AS 65000   •   iBGP EVPN между loopback   /   восемь eBGP-линий IPv4 /31   /   MTU 9216   /   VTEP на leaf","01    CLOS")
for i,x in enumerate((520,1160),1):
    n=f"spine-{i}"
    box(n,x-180,140,360,88,f"{n}   /   RR {i}\n{LO[n]}    ·    AS {AS[n]}",INK,INK,"white",21,True)
for i,x in enumerate((212,604,1010,1430),1):
    n=f"leaf-{i}"
    label=["ES 1   ·   DF","ES 1   ·   non-DF","Primary","Secondary   ·   Border"][i-1]
    box(n,x-152,398,304,108,f"{n}   /   AS {AS[n]}\n{LO[n]}\n{label}","#E1EFF5","#76AFC2",INK,19,True)
    for j in (1,2):
        edge(f"spine-{j}",n,SKY if j==1 else GREEN,.125+.25*(i-1),1,.25 if j==1 else .75,0)
edge("leaf-3","leaf-4","#96651B",1,.53,0,.53,False,4)
box("peer",1166,411,108,32,"peer0",PAPER,"none","#815615",17,True)
xs={4:107,5:290,1:511,2:711,6:886,7:1061,3:1236,8:1411}
for i,x in xs.items():
    host=f"srv-{i}"
    vid,_,ports=HOSTS[host]
    t=SERVICES[vid][0]
    c=RED if t=="RED" else BLUE
    info={1:"MH   ·   LACP",4:"802.1Q   ·   TC",7:"LACP   ·   pair"}.get(i,t)
    w=218 if i==1 else 166
    box(host,x-w/2,648,w,103,f"{host}   /   {vid}\n{IP[host]}\n{info}","#FFF2EF" if t=="RED" else "#EDF3FF",c,c,17,True)
    for idx,port in enumerate(ports):
        leaf,dev=port.split(":")
        pins={1:(.94,.39),7:(.9,.12),2:(.09,),3:(.31,),4:(.18,),5:(.65,),6:(.45,),8:(.57,)}
        edge(leaf,host,c,pins[i][idx],1,.5 if len(ports)==1 else .26+.48*idx,0,width=2.7)
box("outside",1503,648,160,103,"outside\n198.51.100.2\nRED","#FFF8E9","#B78B43","#765212",17,True)
edge("leaf-4","outside","#A97B34",.87,1,.50,0,width=2.6)
box("labnote",356,532,328,52,"EVPN MH   /   VLAN 110\nType 1, 2, 4","#FFFFFF",LINE,INK,16)
box("mc",1011,533,302,52,"Пара LACP   /   VLAN 220\nПрототип двухшассийного LACP","#FFFFFF",LINE,INK,16)
box("ops",48,811,236,96,"ops   /   OOB\n172.29.99.254",GREEN,GREEN,"white",19,True)
for i,n in enumerate(ROUTERS):
    x=318+221*i
    box("o"+n,x,819,200,80,f"{n}   ·   oob0\n{OOB[n]}", "#E2F3F0","#95C8BD","#146257",17,True)
box("oobtext",48,760,1550,42,"ОТДЕЛЬНЫЙ МОСТ УПРАВЛЕНИЯ    /    6 × veth    /    VRF OOB    /    MTU 1500",color=GREEN,size=15,bold=True,align="left")
save("fabric.svg")
page("02  •  VRF and VXLAN")
header("Сервисы   /   два независимых IP-пространства",
       "Одинаковые адреса 10.10.10.11 и шлюзы .1   /   отдельные таблицы маршрутизации и RT   /   VXLAN UDP 4789","02    EVPN")
for j,(tenant,vni,table,color,pale) in enumerate([("RED",50001,1001,RED,"#FFF2EF"),("BLUE",50002,1002,BLUE,"#EDF3FF")]):
    x=50+810*j
    box(tenant,x,150,770,84,f"VRF {tenant}   /   table {table}   /   L3VNI {vni}   /   RT 65000:{vni}",color,color,"white",20,True)
    for i,vid in enumerate([110,120,0] if not j else [210,220,230]):
        if vid:
            _,sub,l2=SERVICES[vid]
            members=[f"{h}   ({IP[h]})" for h,(v,_,_) in HOSTS.items() if v==vid]
            name=f"VLAN {vid}    /    10.10.{sub}.0/24    /    "+(f"L2VNI {l2}" if l2 else "local bridge")
            content=name+"\n"+"     ".join(members)
        else:
            content="Border на leaf-4    /    198.51.100.0/30\nedge0  .1      ↔      outside  .2     /     Type-5 только в RED"
        box(f"svc{j}-{i}",x,262+i*126,770,104,content,pale,color,color,18,True)
    box(f"ip{j}",x,679,770,104,"Маршрут через L3VNI "+str(vni)+"\n"+
        ("srv-2  →  leaf-3  →  leaf-4  →  srv-3" if j==0 else "srv-5  →  leaf-1  →  leaf-4  →  srv-8"),"#E3EDF4",LINE,INK,21,True)
box("foot",50,829,1580,72,"Одинаковый IP 10.10.10.11    /    RED  02:26:00:00:00:01     •     BLUE  02:26:00:00:00:05     /     импорт между VRF отсутствует",INK,INK,"white",19,True)
save("services.svg")
ET.indent(mx)
(BASE/"fabric.drawio").write_bytes(ET.tostring(mx,encoding="utf-8",xml_declaration=True)+b"\n")
