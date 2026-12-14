import docx, sys
from docx.shared import Pt
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
W={0:[1000,1900,2140],1:[520,1000,3520],2:[700,440,640,620,560,620,560,700],3:[1040,1000,1000,1000,1000],4:[640,550,550,550,550,550,550,550,550]}
d=docx.Document(sys.argv[1])
for ti,t in enumerate(d.tables):
    w=W[ti]; tblPr=t._tbl.tblPr
    for el in list(tblPr):
        if el.tag in (qn('w:tblW'),qn('w:tblLayout'),qn('w:jc'),qn('w:tblStyle'),qn('w:tblCellMar')): tblPr.remove(el)
    tw=OxmlElement('w:tblW'); tw.set(qn('w:type'),'dxa'); tw.set(qn('w:w'),str(sum(w))); tblPr.append(tw)
    lay=OxmlElement('w:tblLayout'); lay.set(qn('w:type'),'fixed'); tblPr.append(lay)
    jc=OxmlElement('w:jc'); jc.set(qn('w:val'),'center'); tblPr.append(jc)
    mar=OxmlElement('w:tblCellMar')
    for side in ('left','right'):
        x=OxmlElement(f'w:{side}'); x.set(qn('w:w'),'40'); x.set(qn('w:type'),'dxa'); mar.append(x)
    tblPr.append(mar)
    grid=t._tbl.tblGrid
    for g,wv in zip(grid.findall(qn('w:gridCol')),w): g.set(qn('w:w'),str(wv))
    for row in t.rows:
        for ci,c in enumerate(row.cells):
            tcPr=c._tc.get_or_add_tcPr()
            for el in tcPr.findall(qn('w:tcW')): tcPr.remove(el)
            x=OxmlElement('w:tcW'); x.set(qn('w:type'),'dxa'); x.set(qn('w:w'),str(w[ci])); tcPr.insert(0,x)
            for p in c.paragraphs:
                for r in p.runs: r.font.size=Pt(7.5 if ti in (2,4) else 8)
                if ti in (2,3,4) and ci>0: p.alignment=1
d.save(sys.argv[1])
