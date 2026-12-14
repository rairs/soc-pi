import docx,sys
d=docx.Document(sys.argv[1]); names={s.name for s in d.styles}
m={'Normal':'PARA','Heading 1':'H1','Heading 2':'H2_Cont','Title':'Paper Title','Body Text':'PARA','First Paragraph':'PARA','Compact':'PARA'}
for p in d.paragraphs:
    t=p.text
    if t.startswith('ABSTRACT') and 'Abstract' in names: p.style=d.styles['Abstract']; continue
    if t.startswith('INDEX TERMS') and 'IT' in names: p.style=d.styles['IT']; continue
    if t.startswith('[') and t[1:3].strip(']').isdigit() and 'REF_Txt' in names: p.style=d.styles['REF_Txt']; continue
    if t.startswith('RAKESH S. RAI (Senior') and 'AU_Bios' in names: p.style=d.styles['AU_Bios']; continue
    if t.startswith('RAKESH S. RAI') and 'AU' in names: p.style=d.styles['AU']; continue
    if t.startswith('Independent Researcher') and 'PI' in names: p.style=d.styles['PI']; continue
    if t.startswith('TABLE ') and 'Table Title' in names: p.style=d.styles['Table Title']; continue
    s=p.style.name
    if s in m and m[s] in names: p.style=d.styles[m[s]]
d.save(sys.argv[1])
