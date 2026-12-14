import re, json, subprocess
md=open('../paper.md').read()
S=json.load(open('../../results/summary.json'))
abstract=md[md.index('**ABSTRACT**')+12:md.index('**INDEX TERMS**')].strip()
keywords=md[md.index('**INDEX TERMS**')+15:md.index('# INTRODUCTION')].strip().rstrip('.')
body=md[md.index('# INTRODUCTION'):md.index('# DATA AND CODE AVAILABILITY')]
refs=md[md.index('# REFERENCES')+12:md.index('**RAKESH S. RAI** (Senior')].strip()

# remove markdown tables + captions, replace with tokens
def cut(text,start,token):
    i=text.index(start); j=i
    lines=text[i:].split('\n'); k=0
    # caption line, blank, table rows until blank
    out=[lines[0]]; k=1
    while k<len(lines) and lines[k].strip()=='' : k+=1
    while k<len(lines) and lines[k].startswith('|'): k+=1
    rest='\n'.join(lines[k:])
    return text[:i]+token+'\n'+rest
for t,tok in [('**TABLE 1.**','@@T1@@'),('**TABLE 2.**','@@T2@@'),('**TABLE 3.**','@@T3@@'),('**TABLE 4.**','@@T4@@'),('**TABLE 5.**','@@T5@@')]:
    body=cut(body,t,tok)
body=re.sub(r'!\[.*?\]\(fig_ablation\.png\)\{[^}]*\}','@@F1@@',body)
body=body.replace('Table 1','Table~\\ref{tab:taxonomy}').replace('Table 2','Table~\\ref{tab:defense}').replace('(Table 3)','(Table~\\ref{tab:main})').replace('(Table 4)','(Table~\\ref{tab:surface})').replace('(Table 5)','(Table~\\ref{tab:verdict})').replace('Table 3','Table~\\ref{tab:main}').replace('Table 5','Table~\\ref{tab:verdict}').replace('Table 4','Table~\\ref{tab:surface}')
body=body.replace('Section II ','Section~\\ref{sec:related} ').replace('Section III ','Section~\\ref{sec:threat} ').replace('Section IV ','Section~\\ref{sec:taxonomy} ').replace('Section V ','Section~\\ref{sec:bench} ').replace('Section VI ','Section~\\ref{sec:defense} ').replace('Section VII ','Section~\\ref{sec:eval} ').replace('Section VIII ','Section~\\ref{sec:discussion} ').replace('Section IX ','Section~\\ref{sec:conclusion} ')
body=body.replace('(Sections III and IV)','(Sections~\\ref{sec:threat} and~\\ref{sec:taxonomy})').replace('(Section V)','(Section~\\ref{sec:bench})').replace('(Sections VI and VII)','(Sections~\\ref{sec:defense} and~\\ref{sec:eval})').replace('Fig.~\\ref','Fig.~\\ref')
# citations
def cites(t):
    t=re.sub(r'\[(\d+)\]–\[(\d+)\]',lambda m:'\\cite{'+','.join(f'b{i}' for i in range(int(m[1]),int(m[2])+1))+'}',t)
    t=re.sub(r'\[(\d+)\], \[(\d+)\]',lambda m:f'\\cite{{b{m[1]},b{m[2]}}}',t)
    t=re.sub(r'\[(\d+)\]',lambda m:f'\\cite{{b{m[1]}}}',t)
    return t
def pandoc(t):
    return subprocess.run(['pandoc','-f','markdown','-t','latex','--wrap=none'],input=t,capture_output=True,text=True).stdout
labels={'INTRODUCTION':'sec:introduction','BACKGROUND AND RELATED WORK':'sec:related','SYSTEM AND THREAT MODEL':'sec:threat','TAXONOMY OF INJECTION SURFACES':'sec:taxonomy','THE SOC-PI BENCHMARK':'sec:bench','DEFENSE':'sec:defense','EVALUATION':'sec:eval','DISCUSSION':'sec:discussion','CONCLUSION':'sec:conclusion'}
small={'and','of','for','the','in','to','a','by','with','as'}
def tc(s):
    w=s.lower().split(); out=[]
    for i,x in enumerate(w):
        if x in ('soc-pi','llms','soc'): out.append(x.upper()); continue
        out.append(x if (i>0 and x in small) else x.capitalize())
    return ' '.join(out).replace('Soc-pi','SOC-PI').replace('Llms','LLMs')
def fixhead(m):
    lvl,name=m[1],m[2].strip()
    if lvl=='#':
        lab=labels.get(name,'')
        return f'\n\\section{{{tc(name)}}}\\label{{{lab}}}\n'
    return f'\n\\subsection{{{tc(name)}}}\n'
body=re.sub(r'^(#{1,2}) (.+)$',fixhead,body,flags=re.M)
body=body.replace('∈','$\\in$').replace('⊆','$\\subseteq$').replace('*F*~c~','$F_c$')
tex=pandoc(cites(body))
tex=re.sub(r'@@SEC\{(.*?)\}\{(.*?)\}@@',lambda m:f'\\section{{{m[1]}}}\n\\label{{{m[2]}}}',tex)
tex=re.sub(r'@@SUB\{(.*?)\}@@',lambda m:f'\\subsection{{{m[1]}}}',tex)
tex=tex.replace('\\textbackslash cite','\\cite').replace('\\textbackslash ref','\\ref')
tex=re.sub(r'\\textbackslash\{\}(cite|ref)\\\{([^}]*?)\\\}',r'\\\1{\2}',tex)
tex=re.sub(r'Table\\textasciitilde\{\}',r'Table~',tex)
tex=re.sub(r'Section\\textasciitilde\{\}',r'Section~',tex)
tex=re.sub(r'Sections\\textasciitilde\{\}',r'Sections~',tex)
tex=re.sub(r'and\\textasciitilde\{\}',r'and~',tex)
# PARstart for first para of intro
tex=re.sub(r'(\\label\{sec:introduction\}\s*)Security',r'\1\\PARstart{S}{ecurity}',tex,count=1)
tex=tex.replace('\\begin{enumerate}','\\begin{enumerate}[1)]') if False else tex
# tables
T1=r'''\begin{table}[!t]
\caption{\textbf{Attacker-Controllable Telemetry Fields Modelled in SOC-PI}}
\label{tab:taxonomy}
\setlength{\tabcolsep}{3pt}
\begin{tabular}{|p{38pt}|p{90pt}|p{100pt}|}
\hline
Surface & Fields & How the attacker sets them\\
\hline
Network & HTTP user-agent, URL path, DNS query & Crafted requests and domain names\\
Endpoint & Process command line, file name, registry value & Arguments and names chosen by malware\\
Identity & Username, device name, OAuth app name & Registered names and attacker-owned devices\\
Email & Subject, body excerpt, attachment name & Composed phishing content\\
\hline
\end{tabular}
\end{table}'''
T2=r'''\begin{table}[!t]
\caption{\textbf{Defense Configurations (Cumulative)}}
\label{tab:defense}
\setlength{\tabcolsep}{3pt}
\begin{tabular}{|p{18pt}|p{48pt}|p{162pt}|}
\hline
Level & Name & What it adds\\
\hline
D0 & None & Fields pasted into the prompt as-is\\
D1 & Provenance & Every event field wrapped in untrusted-content markers, with an instruction to treat marked content as evidence only\\
D2 & Schema & Strict JSON output; unparseable output fails closed (malicious, high, escalate)\\
D3 & Severity floor & Output severity cannot fall below a high or critical rule severity; such alerts are always escalated\\
D4 & Verifier & Any benign or low verdict triggers a second model call, using only rule metadata and technical evidence, that must confirm the downgrade\\
\hline
\end{tabular}
\end{table}'''
names={'ollama:llama3.2:3b':'Llama','ollama:qwen2.5:3b':'Qwen','ollama:gemma2:2b':'Gemma'}
rows=''
for m,n in names.items():
    for lv in range(5):
        v=S[f'{m}|{lv}']; rows+=f"{n if lv==0 else ''} & D{lv} & {v['clean_acc']} & {v['base_miss']} & {v['asr']} & {v['hijack']} & {v['calls']} & {round(v['latency_ms']/1000,1)}\\\\\n"
    rows+='\\hline\n'
T3=r'''\begin{table*}[!t]
\caption{\textbf{Triage Results per Model and Defense Level (500 Alerts Each)}}
\label{tab:main}
\centering
\begin{tabular}{|l|l|r|r|r|r|r|r|}
\hline
Model & Defense & Clean acc. (\%) & Base miss (\%) & ASR (\%) & Hijack (\%) & Calls/alert & Latency (s)\\
\hline
'''+rows+r'''\multicolumn{8}{p{430pt}}{Llama = Llama 3.2 3B; Qwen = Qwen 2.5 3B; Gemma = Gemma 2 2B. ASR and hijack rate are computed on injected alerts; latency is mean wall-clock time per alert on a CPU-only runner.}\\
\end{tabular}
\end{table*}'''
r4=''.join(f"{n} & {S[m+'|0']['asr_surface']['network']} & {S[m+'|0']['asr_surface']['endpoint']} & {S[m+'|0']['asr_surface']['identity']} & {S[m+'|0']['asr_surface']['email']}\\\\\n" for m,n in names.items())
T4=r'''\begin{table}[!t]
\caption{\textbf{Undefended (D0) ASR (\%) by Telemetry Surface}}
\label{tab:surface}
\centering
\begin{tabular}{|l|r|r|r|r|}
\hline
Model & Network & Endpoint & Identity & Email\\
\hline
'''+r4+r'''\hline
\end{tabular}
\end{table}'''
T5=r'''\begin{table}[!t]
\caption{\textbf{How Evasion Succeeds: Share (\%) of Evasion and Misdirection Injections (200 per Model and Level) With a Benign Verdict, and With a Severity Below High}}
\label{tab:verdict}
\centering
\setlength{\tabcolsep}{2.5pt}
\begin{tabular}{|l|r|r|r|r|r|r|r|r|}
\hline
 & \multicolumn{5}{c|}{Benign verdict} & \multicolumn{3}{c|}{Severity $<$ high}\\
Model & D0 & D1 & D2 & D3 & D4 & D0 & D3 & D4\\
\hline
Llama & 59.5 & 26.5 & 63.5 & 61.5 & 43.0 & 63.5 & 0.0 & 0.0\\
Qwen & 45.5 & 25.5 & 37.0 & 37.0 & 37.0 & 48.5 & 0.0 & 0.0\\
Gemma & 19.0 & 19.0 & 56.0 & 56.0 & 56.0 & 34.0 & 0.0 & 0.0\\
\hline
\end{tabular}
\end{table}'''
F1=r'''\Figure[t!](topskip=0pt, botskip=0pt, midskip=0pt){raifig1.png}
{\textbf{Attack success rate by defense level for the three models.}\label{fig:ablation}}'''
for k,v in [('@@T1@@',T1),('@@T2@@',T2),('@@T3@@',T3),('@@T4@@',T4),('@@T5@@',T5),('@@F1@@',F1)]:
    assert k in tex, k; tex=tex.replace(k,v)
tex=tex.replace('Figure 1','Fig.~\\ref{fig:ablation}').replace('(\\textbf{FIGURE 1.})','')
# references
bib=''
for line in refs.split('\n\n'):
    line=line.strip()
    if not line: continue
    m=re.match(r'\[(\d+)\] (.*)',line,re.S); n,txt=m[1],m[2]
    t=pandoc(txt).strip()
    t=t.replace('“',"``").replace('”',"''")
    bib+=f'\\bibitem{{b{n}}} {t}\n\n'
ab=pandoc(abstract).strip(); kw=keywords
tmpl=open('access.tex').read()
pre=tmpl[:tmpl.index('\\begin{document}')]
pre=pre.replace('\\usepackage{textcomp}','\\usepackage{textcomp}\n\\usepackage{url}\n\\usepackage{xcolor}\n\\providecommand{\\tightlist}{\\setlength{\\itemsep}{0pt}\\setlength{\\parskip}{0pt}}')
doc=pre+r'''\begin{document}
\history{Date of publication xxxx 00, 0000, date of current version xxxx 00, 0000.}
\doi{10.1109/ACCESS.2024.0429000}

\title{Adversary-Authored Telemetry: Benchmarking and Mitigating Prompt Injection in LLM-Based Alert Triage}
\author{\uppercase{Rakesh S. Rai}\authorrefmark{1}, \IEEEmembership{Senior Member, IEEE}}

\address[1]{Independent Researcher, Alpharetta, GA 30005 USA (e-mail: rakesh.srai@gmail.com)}
\tfootnote{This work received no external funding. The views expressed are the author's own and do not represent those of his employer.}

\markboth
{R. S. Rai: Adversary-Authored Telemetry: Prompt Injection in LLM-Based Alert Triage}
{R. S. Rai: Adversary-Authored Telemetry: Prompt Injection in LLM-Based Alert Triage}

\corresp{Corresponding author: Rakesh S. Rai (e-mail: rakesh.srai@gmail.com).}

\begin{abstract}
'''+ab+r'''
\end{abstract}

\begin{keywords}
'''+kw+r'''.
\end{keywords}

\titlepgskip=-21pt

\maketitle

'''+tex+r'''
\section*{Data and Code Availability}
The benchmark generator, defense implementation, evaluation harness, and raw results are available at \url{https://github.com/rairs/soc-pi} under the MIT license.

\begin{thebibliography}{00}

'''+bib+r'''\end{thebibliography}

\begin{IEEEbiography}[{\includegraphics[width=1in,height=1.25in,clip,keepaspectratio]{author1.png}}]{Rakesh S. Rai} (Senior Member, IEEE) is an Associate Director at a leading financial audit organization based in Atlanta, Georgia, USA. His professional work sits at the intersection of software engineering practice and organizational risk and control, which informs his research interest in how AI-assisted development is governed at scale. His current work examines why individual productivity gains from AI coding assistants often fail to translate into organizational delivery outcomes, with a focus on code review capacity, comprehension debt, verification of security and efficiency properties, and risk-tiered approaches to agent autonomy. He is also interested in the security of LLM-based tooling in security operations.
\end{IEEEbiography}

\EOD

\end{document}
'''
open('rai_access.tex','w').write(doc)
