import docx, sys
from docx.shared import Pt
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
d=docx.Document(sys.argv[1])
names=[s.name for s in d.styles]
base='Normal'
for t in d.tables:
    tblPr=t._tbl.tblPr
    b=OxmlElement('w:tblBorders')
    for e in ('top','left','bottom','right','insideH','insideV'):
        x=OxmlElement(f'w:{e}'); x.set(qn('w:val'),'single'); x.set(qn('w:sz'),'4'); x.set(qn('w:color'),'000000'); b.append(x)
    tblPr.append(b)
    for i,row in enumerate(t.rows):
        for c in row.cells:
            for p in c.paragraphs:
                p.style=d.styles[base]
                p.paragraph_format.first_line_indent=Pt(0); p.paragraph_format.space_after=Pt(0); p.paragraph_format.space_before=Pt(0)
                for r in p.runs:
                    r.font.size=Pt(8)
                    if i==0: r.bold=True
d.save(sys.argv[1])
d=docx.Document(sys.argv[1])
for t in d.tables:
    tblPr=t._tbl.tblPr
    for el in tblPr.findall(qn('w:jc'))+tblPr.findall(qn('w:tblStyle')): tblPr.remove(el)
    w=tblPr.find(qn('w:tblW')); w.set(qn('w:type'),'dxa'); w.set(qn('w:w'),'9800')
    cols=t._tbl.tblGrid.findall(qn('w:gridCol')); cw=str(9800//len(cols))
    for g in cols: g.set(qn('w:w'),cw)
    for row in t.rows:
        for c in row.cells:
            tcPr=c._tc.get_or_add_tcPr(); x=OxmlElement('w:tcW'); x.set(qn('w:type'),'dxa'); x.set(qn('w:w'),cw); tcPr.append(x)
d.save(sys.argv[1])
