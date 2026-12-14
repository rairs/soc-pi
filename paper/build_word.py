import docx, sys, copy, re
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
src, out = sys.argv[1], sys.argv[2]
d=docx.Document(src); st={s.name for s in d.styles}
def S(p,name):
    if name in st: p.style=d.styles[name]
ps=d.paragraphs
seen_h1=False; prev_h1=False; h2n=0
for i,p in enumerate(ps):
    t=p.text.strip(); s=p.style.name
    if i==0: S(p,'Paper Title'); continue
    if t.startswith('RAKESH S. RAI, '): S(p,'AU'); continue
    if t.startswith('Independent Researcher'): S(p,'PI_No Space'); continue
    if t.startswith('Corresponding author'): S(p,'PI'); continue
    if t.startswith('The views expressed'): S(p,'footnote text'); continue
    if t.startswith('ABSTRACT'): S(p,'Abstract'); continue
    if t.startswith('INDEX TERMS'): S(p,'IT'); continue
    if s=='Heading 1':
        if t in ('DATA AND CODE AVAILABILITY','REFERENCES'): S(p,'H1')
        else: S(p,'H1_List (Space)' if seen_h1 else 'H1_List (No Space)')
        seen_h1=True; prev_h1=True; continue
    if s=='Heading 2':
        S(p,'H2_After H1' if prev_h1 else 'H2_Cont')
        h2n = 0 if prev_h1 else h2n+1
        pPr=p._p.get_or_add_pPr(); np_=OxmlElement('w:numPr')
        il=OxmlElement('w:ilvl'); il.set(qn('w:val'),'0'); ni=OxmlElement('w:numId'); ni.set(qn('w:val'),'0'); np_.append(il); np_.append(ni); pPr.append(np_)
        p.runs[0].text='ABCDEFGH'[h2n]+'. '+p.runs[0].text
        prev_h1=False; continue
    prev_h1=False
    if t.startswith('TABLE '): S(p,'Table Title'); continue
    if t.startswith('FIGURE ') or s in ('Image Caption','Caption'): S(p,'Figure Caption'); continue
    if re.match(r'^\[\d+\]',t): S(p,'REF_Txt'); continue
    if t.startswith('RAKESH S. RAI (Senior'): S(p,'AU_Bios'); continue
    if p._p.xpath('.//w:drawing'): continue
    S(p,'PARA')
# DOP / DOI lines at top
first=ps[0]
for txt,sty in [('Date of publication xxxx 00, 0000, date of current version xxxx 00, 0000.','DOP'),('Digital Object Identifier 10.1109/ACCESS.2024.Doi Number','DOI')]:
    np=first.insert_paragraph_before(txt); S(np,sty)
d.save(out)
