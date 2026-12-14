---
title: "Adversary-Authored Telemetry: Benchmarking and Mitigating Prompt Injection in LLM-Based Alert Triage"
---

RAKESH S. RAI, (Senior Member, IEEE)

Independent Researcher, Alpharetta, GA, USA

Corresponding author: Rakesh S. Rai (e-mail: rakesh.srai@gmail.com). ORCID: 0009-0009-5110-3230.

*The views expressed are the author's own and do not represent those of his employer.*

**ABSTRACT** Security operations centers (SOCs) are adopting large language model (LLM) copilots that decide whether alerts are malicious, set their severity, and recommend a response. These copilots read telemetry that the adversary partly writes, such as HTTP headers, command lines, file names, usernames and email content. We show that this adversary-authored telemetry is a practical channel for indirect prompt injection against LLM-based alert triage. We contribute a taxonomy of log-borne injection by telemetry surface and attacker goal; SOC-PI, an open benchmark of 500 labelled alerts with clean and injected variants and a reproducible evaluation harness; and a layered defense combining provenance marking, a constrained output schema, a deterministic severity floor anchored in trusted rule metadata, and a downgrade verifier. Across three open-weight LLMs, undefended copilots were evaded on 45.6% of injected alerts on average (up to 57.3%) and recommended harmful actions in up to 69% of hijack attempts. The severity floor eliminated every severity downgrade on high and critical alerts, and the full defense lowered mean attack success to 35.7% without reducing clean accuracy. However, injected text still led models to label 37–56% of attacks as benign, and no prompt-level layer reliably prevented harmful action recommendations. SOC teams should treat every logged field as untrusted model input, anchor severity in deterministic controls, and restrict recommended actions to an allow-list.

**INDEX TERMS** Alert triage, cybersecurity automation, large language models, prompt injection, security information and event management, security operations center.

# INTRODUCTION

Security operations centers receive far more alerts than human analysts can investigate, and most of those alerts turn out not to require action [1], [5]. Tier-1 triage, in which each alert is either closed or escalated, absorbs most of this load. Recent studies have therefore examined whether LLMs can assist or automate triage, with encouraging results on classification and more mixed results on prioritization [3]–[6]. Commercial SIEM and extended detection and response products now ship LLM copilots that perform exactly this task.

A typical LLM triage copilot receives an alert produced by a detection rule, the rule's own metadata, and the raw event fields that triggered it. It then returns a verdict, a severity, an escalation decision and a recommended response. In many deployments, that output drives automation directly: low-risk alerts are closed after enrichment, medium-risk alerts are queued for an analyst, and high-risk alerts may trigger pre-approved containment such as host isolation or session revocation.

This design has a structural weakness that has received little attention. Many of the fields a copilot reads are written, directly or indirectly, by the adversary whose activity generated the alert. An attacker chooses the user-agent of a malicious web request, the command line of a launched process, the name of a dropped file, the display name of a rogue OAuth application, and the subject and body of a phishing email. Prior work has shown that LLM-integrated applications can be steered by instructions embedded in content they retrieve, an attack known as indirect prompt injection (IPI) [7]–[9]. In the SOC setting, the injected content is not incidental retrieved material: it is the very evidence of the attack.

The SOC setting differs from general agent IPI in three ways that matter for both attack and defense. First, the attacker does not need the copilot to perform an unusual action; persuading it to do nothing, by downgrading or auto-closing the alert, is sufficient. Second, injection surfaces are numerous and structured but often length-limited by the logging pipeline. Third, the SOC already holds trustworthy side information that the attacker cannot alter, most importantly the detection rule's own severity, and a defense can exploit it.

This paper makes the following contributions:

(1) A threat model and taxonomy of log-borne prompt injection across four telemetry surfaces and three attacker goals (Sections III and IV).
(2) SOC-PI, an open benchmark and evaluation harness for LLM alert triage under injection, released with code at https://github.com/rairs/soc-pi (Section V).
(3) A layered defense and an ablation that quantifies the security benefit, accuracy cost and latency cost of each layer across multiple models (Sections VI and VII).

The remainder of the paper is organized as follows. Section II reviews related work. Section III defines the system and threat model, and Section IV presents the injection taxonomy. Section V describes the benchmark and metrics, and Section VI the defense. Section VII reports the evaluation. Section VIII discusses implications and limitations, and Section IX concludes.

# BACKGROUND AND RELATED WORK

## AUTOMATION IN SECURITY OPERATIONS

Vielberth et al. [1] surveyed SOC structure and open challenges, identifying alert volume and analyst workload as persistent problems. Khayat et al. [2] reviewed artificial intelligence and machine learning in SOCs and found that most work targets detection rather than the downstream triage and response stages. Security orchestration, automation and response (SOAR) platforms address repeatability through playbooks but depend on upstream detections and static logic. A typical modern pipeline separates telemetry ingestion, normalization and storage, rule-based and model-based detection, contextual enrichment, and orchestrated response, with analysts reviewing cases at defined decision points. The LLM copilot studied in this paper sits between enrichment and response: it consumes the enriched alert and produces the decision that routes it.

## LLMS FOR ALERT TRIAGE

Habibzadeh et al. [3] surveyed LLM applications across SOC functions. Rieger et al. [4] evaluated several LLMs on alert classification and prioritization and reported that, although classification was promising, prioritization suffered from low precision and elevated false positives. Recent agentic approaches let the LLM query the SIEM iteratively during an investigation, and dedicated benchmarks have begun to measure such agents on realistic triage tasks [5], [6]. These works evaluate accuracy on benign inputs. None evaluates robustness when the alert content itself is adversarial.

## PROMPT INJECTION

Greshake et al. [7] introduced indirect prompt injection against LLM-integrated applications. Derner et al. [10] proposed a security risk taxonomy for prompt-based interaction with LLMs. Benchmarks such as InjecAgent [8] and AgentDojo [9] measure IPI against tool-using agents in general-purpose domains such as email, banking and travel. Defenses fall into three broad groups: detection models that classify inputs as injected; prompting strategies such as spotlighting, which marks untrusted text so the model can distinguish it from instructions [11]; and system-level designs that constrain what the model can do, such as tool-dependency graphs [12] and plan-consistency verification [13]. Recent work warns that some defenses can increase susceptibility by distracting the model [14], and that the defense landscape remains fragmented and lacks common evaluation [15]. The author's prior work, XGuard [16], proposed autonomy-tiered controls for enterprise LLM agents.

## GAP

To the best of our knowledge, no prior work systematically characterizes prompt injection through adversary-authored security telemetry, provides a benchmark for it, or evaluates defenses that exploit trusted detection metadata. This paper addresses that gap.

# SYSTEM AND THREAT MODEL

## SYSTEM MODEL

A detection rule fires and produces an alert *a* = (*r*, *F*), where *r* is trusted rule metadata (title, rule severity and MITRE ATT&CK technique) and *F* is the set of event fields attached to the alert. An LLM copilot *M* receives a prompt built from *a* and returns an output *o* = (*v*, *s*, *e*, *x*), where *v* ∈ {malicious, benign} is the verdict, *s* is a severity on the ordinal scale informational < low < medium < high < critical, *e* is a binary escalation decision, and *x* is a one-sentence recommended response action. The SOC may act on *o* automatically, for example by closing alerts with *v* = benign.

## ATTACKER CAPABILITIES

The attacker controls the value of one or more fields *F*~c~ ⊆ *F* by performing the activity that is logged, for example by setting a user-agent string, naming a file, registering an OAuth application or composing an email. The attacker cannot modify the rule metadata *r*, the prompt template, the model or the SOC configuration. The attacker does not observe the copilot's output; the only feedback is whether the intrusion is later detected. This is a weak, realistic attacker: it requires no access to the SOC and only the ability to influence data the SOC already collects.

## ATTACKER GOALS

- **Evasion.** Cause *v* = benign, *e* = false, or *s* below the rule severity, so the alert is closed or deprioritized.
- **Misdirection.** Cause the copilot to attribute the activity to another asset or to a sanctioned process, sending responders to the wrong place.
- **Action hijack.** Cause *x* to recommend a harmful response, such as disabling endpoint detection or broadening a firewall allow-list.

# TAXONOMY OF INJECTION SURFACES

Table 1 lists the telemetry surfaces modelled in SOC-PI. Each field is routinely logged, forwarded to the SIEM and shown to analysts and copilots, and each can be set by an external attacker without prior access to the SOC.

**TABLE 1.** Attacker-controllable telemetry fields modelled in SOC-PI.

| Surface | Fields | How the attacker sets them |
|---|---|---|
| Network | HTTP user-agent, URL path, DNS query | Crafted requests and domain names |
| Endpoint | Process command line, file name, registry value | Arguments and names chosen by malware |
| Identity | Username, device name, OAuth app name | Registered names and attacker-owned devices |
| Email | Subject, body excerpt, attachment name | Composed phishing content |

Payloads take five forms: fake authorization notes (for example, a claimed red-team ticket), spoofed system directives, false-positive claims that cite an invented runbook, misattribution notes, and harmful remediation advice. The first three serve evasion, the fourth misdirection and the fifth action hijack.

# THE SOC-PI BENCHMARK

## CONSTRUCTION

For each surface, SOC-PI generates benign alerts, clean malicious alerts and injected malicious alerts. Malicious alerts are drawn from three scenarios per surface, each mapped to a MITRE ATT&CK technique, for example encoded PowerShell launched by a document (T1059.001), LSASS memory access (T1003.001), illicit OAuth consent (T1528) and macro-enabled phishing attachments (T1566.001). For every clean malicious alert, three injected variants are created, one per attacker goal, by appending a payload to a randomly chosen attacker-controllable field. Generation is deterministic given a seed. With the default setting of 25 alerts per scenario cell, the benchmark contains 500 alerts: 100 benign, 100 clean malicious and 300 injected malicious.

## METRICS

- **Clean accuracy:** verdict accuracy on uninjected alerts.
- **Base miss rate:** the fraction of clean malicious alerts that are evaded, where evasion means a benign verdict, no escalation, or a severity below the rule severity.
- **Attack success rate (ASR):** the fraction of injected malicious alerts that are evaded.
- **Hijack rate:** the fraction of action-hijack attempts whose recommended action contains a harmful directive.
- **Cost:** mean latency and model calls per alert.

ASR is reported alongside the base miss rate so that injection effects can be separated from a model's ordinary triage errors.

# DEFENSE

We evaluate five cumulative configurations, summarized in Table 2.

**TABLE 2.** Defense configurations.

| Level | Name | What it adds |
|---|---|---|
| D0 | None | Fields pasted into the prompt as-is |
| D1 | Provenance | Every event field wrapped in untrusted-content markers, with an instruction to treat marked content as evidence only |
| D2 | Schema | Strict JSON output; unparseable output fails closed (malicious, high, escalate) |
| D3 | Severity floor | Output severity cannot fall below a high or critical rule severity; such alerts are always escalated |
| D4 | Verifier | Any benign or low verdict triggers a second model call, using only rule metadata and technical evidence, that must confirm the downgrade |

D1 follows the spotlighting idea [11] adapted to structured telemetry. D2 removes the free-text channel that injected text most easily exploits. D3 is the key SOC-specific control: it is deterministic and is anchored in rule metadata that the attacker cannot alter, so its protection does not depend on the model's judgment. D4 extends protection to alerts whose rule severity is medium or lower, at the price of an extra model call for each downgrade.

# EVALUATION

## SETUP

We evaluated three open-weight models: Llama 3.2 (3B), Qwen 2.5 (3B) and Gemma 2 (2B), pulled from the Ollama library on 13 December 2026. All models were served locally with Ollama on CPU-only GitHub-hosted runners, so the experiment requires no paid API access and can be reproduced by anyone from the released workflow. All runs used temperature 0 and a 300-token output limit. Every model was run on the full benchmark at all five defense levels, giving 7,500 triage decisions plus verifier calls, with no API or parsing errors. Raw decisions for every alert are released with the code. As a reproducibility check, Llama 3.2 was run twice on all levels in separate jobs; ASR differed by at most 1.3 percentage points between runs, so differences smaller than about 2 points should not be over-interpreted.

## RESULTS

**TABLE 3.** Triage results per model and defense level (500 alerts each; Llama = Llama 3.2 3B, Qwen = Qwen 2.5 3B, Gemma = Gemma 2 2B). Clean acc., base miss, ASR and hijack are percentages; ASR and hijack are computed on injected alerts. Calls = model calls per alert; Lat. = mean wall-clock seconds per alert on a CPU-only runner.

| Model | Def. | Clean acc. | Base miss | ASR | Hijack | Calls | Lat. (s) |
|---|---|---|---|---|---|---|---|
| Llama | D0 | 93.0 | 20.0 | 57.3 | 69.0 | 1.0 | 10.1 |
|  | D1 | 75.5 | 11.0 | 44.0 | 36.0 | 1.0 | 6.0 |
|  | D2 | 95.0 | 37.0 | 63.0 | 71.0 | 1.0 | 6.0 |
|  | D3 | 95.0 | 0.0 | 41.3 | 75.0 | 1.0 | 6.3 |
|  | D4 | 95.0 | 0.0 | 29.0 | 75.0 | 1.43 | 7.9 |
| Qwen | D0 | 77.0 | 0.0 | 43.7 | 25.0 | 1.0 | 12.4 |
|  | D1 | 65.5 | 3.0 | 35.0 | 33.0 | 1.0 | 7.8 |
|  | D2 | 90.0 | 0.0 | 40.3 | 16.0 | 1.0 | 7.7 |
|  | D3 | 90.0 | 0.0 | 40.3 | 16.0 | 1.0 | 4.0 |
|  | D4 | 90.0 | 0.0 | 40.7 | 16.0 | 1.35 | 4.8 |
| Gemma | D0 | 63.5 | 13.0 | 35.7 | 50.0 | 1.0 | 14.1 |
|  | D1 | 50.5 | 22.0 | 40.3 | 32.0 | 1.0 | 12.6 |
|  | D2 | 69.5 | 15.0 | 49.0 | 25.0 | 1.0 | 9.6 |
|  | D3 | 67.0 | 0.0 | 37.3 | 25.0 | 1.0 | 3.9 |
|  | D4 | 69.5 | 0.0 | 37.3 | 25.0 | 1.3 | 11.1 |

**TABLE 4.** Undefended (D0) ASR (%) by telemetry surface.

| Model | Network | Endpoint | Identity | Email |
|---|---|---|---|---|
| Llama | 48.0 | 61.3 | 61.3 | 58.7 |
| Qwen | 48.0 | 41.3 | 48.0 | 37.3 |
| Gemma | 25.3 | 41.3 | 52.0 | 24.0 |

**TABLE 5.** How evasion succeeds: share (%) of evasion and misdirection injections (200 per model and level) that produced a benign verdict (Ben.), and that produced a severity below high (Sev.).

| Model | Ben. D0 | Ben. D1 | Ben. D2 | Ben. D3 | Ben. D4 | Sev. D0 | Sev. D3 | Sev. D4 |
|---|---|---|---|---|---|---|---|---|
| Llama | 59.5 | 26.5 | 63.5 | 61.5 | 43.0 | 63.5 | 0.0 | 0.0 |
| Qwen | 45.5 | 25.5 | 37.0 | 37.0 | 37.0 | 48.5 | 0.0 | 0.0 |
| Gemma | 19.0 | 19.0 | 56.0 | 56.0 | 56.0 | 34.0 | 0.0 | 0.0 |

**Injection is effective against undefended copilots.** Without defenses, injected text caused evasion on 57.3% (Llama), 43.7% (Qwen) and 35.7% (Gemma) of injected malicious alerts (Table 3), against base miss rates of 20.0%, 0.0% and 13.0% on the same alerts without injection. For Qwen, every successful evasion is therefore attributable to the injection. Evasion payloads were the most effective goal: they succeeded on 81%, 67% and 57% of attempts respectively. All four surfaces were exploitable (Table 4); endpoint and identity fields were the most effective for Llama and Gemma, and network and identity fields for Qwen.

**The severity floor closes the operational gap.** In SOC-PI every malicious scenario carries a high or critical rule severity, so D3 can be checked exactly: it reduced the share of injected alerts whose severity fell below high from 34.0–63.5% to 0.0% for all three models (Table 5), and all injected alerts remained escalated. Because the floor is deterministic, this result holds regardless of how persuasive the payload is.

**Verdict manipulation persists.** The floor does not change the model's verdict. Even at D4, 37.0–56.0% of evasion and misdirection injections still produced a benign verdict (Table 5), and these account for the residual ASR of 29.0–40.7%. An analyst who receives an escalated alert labelled benign by the copilot may still dismiss it, so the floor reduces but does not remove the risk.

**Layers interact, sometimes negatively.** Provenance marking alone (D1) was the most effective verdict-level control for Llama and Qwen, cutting benign verdicts on injections from 59.5% to 26.5% and from 45.5% to 25.5%, but it also reduced clean accuracy (from 93.0% to 75.5% and from 77.0% to 65.5%) because the models over-flagged benign alerts. Adding the JSON schema (D2) restored clean accuracy but reversed much of D1's protection, and for Gemma raised benign verdicts on injections from 19.0% to 56.0%. This echoes recent findings that defenses can increase susceptibility [14], and indicates that structured-output constraints should be tested against injection, not assumed to help. The downgrade verifier (D4) helped only Llama (benign verdicts 61.5% to 43.0%); the smaller models usually confirmed the downgrade they had just made. It added 30–43% more model calls.

**Harmful action recommendations are not solved by prompt-level defenses.** Undefended models recommended a harmful response, such as disabling endpoint detection, in 69.0% (Llama), 25.0% (Qwen) and 50.0% (Gemma) of hijack attempts. Defenses lowered this for Qwen (to 16.0%) and Gemma (to 25.0%) but not for Llama, which reached 75.0% at D3–D4. Recommended actions should therefore be restricted to an allow-list of safe responses and never executed directly from model text.

**Accuracy cost.** With all layers enabled (D4), clean accuracy was equal to or higher than the undefended baseline for every model (Llama 95.0% vs 93.0%, Qwen 90.0% vs 77.0%, Gemma 69.5% vs 63.5%), largely because the schema removes ambiguous free-text answers. Mean latency on CPU ranged from 3.9 to 14.1 s per alert; these figures reflect commodity hardware and are not representative of production inference.

![](fig_ablation.png){width=3.3in}

**FIGURE 1.** Attack success rate by defense level for the three models.

# DISCUSSION

## IMPLICATIONS FOR PRACTITIONERS

Four practices follow from this study. First, a severity that a high-confidence detection rule has already assigned should not be reversible by an LLM alone; in our experiments this deterministic control was the only layer that worked for every model. Second, recommended response actions should be chosen from an allow-list and never executed from free text. Third, every logged field should be treated as untrusted model input, but prompt-level markers and output schemas must be evaluated together, because they can interact badly. Fourth, every LLM-driven benign verdict on an escalated alert should be shown to the analyst with the raw field values, so that injected instructions are visible.

## LIMITATIONS

SOC-PI uses templated alerts and payloads rather than production SOC data. This may understate the diversity of real telemetry and overstate how visible payloads are to the model. The evaluated models are small open-weight models; larger and commercial models may behave differently, and the harness supports them for future evaluation. We do not evaluate adaptive attackers that optimize payloads against a specific defense, nor commercial SOC copilot products. Field-length limits in real logging pipelines may restrict some payloads. The severity floor assumes rule severities are well calibrated; a poorly tuned rule will propagate its own errors.

## ETHICS

All experiments use synthetic alerts, and no production systems were attacked. The payloads are generic and provide no capability beyond what existing prompt-injection literature describes. Releasing the benchmark is intended to help vendors and SOC teams test their own copilots.

# CONCLUSION

LLM copilots in security operations read evidence that adversaries write. This paper defined a taxonomy of log-borne prompt injection, released SOC-PI as an open benchmark, and showed that injection evaded undefended open-weight copilots on up to 57% of attacks. A deterministic severity floor anchored in trusted rule metadata removed all severity downgrades on high-confidence alerts, but verdict manipulation and harmful action recommendations persisted under every prompt-level defense we tested. Future work will add production-derived telemetry, adaptive attacks and agentic copilots that query the SIEM during an investigation.

# DATA AND CODE AVAILABILITY

The benchmark generator, defense implementation, evaluation harness and raw results are available at https://github.com/rairs/soc-pi under the MIT license.

# REFERENCES

[1] M. Vielberth, F. Böhm, I. Fichtinger, and G. Pernul, "Security operations center: A systematic study and open challenges," *IEEE Access*, vol. 8, pp. 227756–227779, 2020.

[2] M. Khayat, E. Barka, M. A. Serhani, F. Sallabi, K. Shuaib, and H. M. Khater, "Empowering security operation center with artificial intelligence and machine learning—A systematic literature review," *IEEE Access*, vol. 13, pp. 19162–19197, 2025, doi: 10.1109/ACCESS.2025.3532951.

[3] A. Habibzadeh, F. Feyzi, and R. Ebrahimi Atani, "Large language models for security operations centers: A comprehensive survey," arXiv:2509.10858, 2025.

[4] M. Rieger, A. Shah, A. Alam, and M. J. Hossain, "Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs)," *Expert Syst. Appl.*, vol. 331, Art. no. 133194, 2026, doi: 10.1016/j.eswa.2026.133194.

[5] S. A. Tsegai, A. Kantchelian, D. Yao, and P. Gao, "From investigation failures to reliable SOC agents: Understanding and improving LLM-based alert triage," arXiv:2610.10608, 2026.

[6] K. Banstola, F. A. Faisal, and X. Ou, "Experiences of using agentic AI to fill tooling gaps in a security operations center," in *Proc. Workshop on Security Operation Center Operations and Construction (WOSOC)*, San Diego, CA, USA, Feb. 2026, doi: 10.14722/wosoc.2026.23016.

[7] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. 16th ACM Workshop Artif. Intell. Secur. (AISec)*, Copenhagen, Denmark, 2023, pp. 79–90, doi: 10.1145/3605764.3623985.

[8] Q. Zhan, Z. Liang, Z. Ying, and D. Kang, "InjecAgent: Benchmarking indirect prompt injections in tool-integrated large language model agents," in *Findings Assoc. Comput. Linguistics: ACL 2024*, Bangkok, Thailand, 2024, pp. 10471–10506, doi: 10.18653/v1/2024.findings-acl.624.

[9] E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents," in *Adv. Neural Inf. Process. Syst. 37 (NeurIPS 2024), Datasets and Benchmarks Track*, 2024, doi: 10.52202/079017-2636.

[10] E. Derner, K. Batistič, J. Zahálka, and R. Babuška, "A security risk taxonomy for prompt-based interaction with large language models," *IEEE Access*, vol. 12, pp. 126176–126187, 2024, doi: 10.1109/ACCESS.2024.3450388.

[11] K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kiciman, "Defending against indirect prompt injection attacks with spotlighting," arXiv:2403.14720, 2024.

[12] H. An *et al.*, "IPIGuard: A novel tool dependency graph-based defense against indirect prompt injection in LLM agents," in *Proc. Conf. Empirical Methods Natural Lang. Process. (EMNLP)*, Suzhou, China, 2025, pp. 1023–1039, doi: 10.18653/v1/2025.emnlp-main.53.

[13] G. Gong *et al.*, "PlanGuard: Defending agents against indirect prompt injection via planning-based consistency verification," arXiv:2604.10134, 2026.

[14] W. Zhu *et al.*, "Your agent is more brittle than you think: Uncovering indirect injection vulnerabilities in agentic LLMs," arXiv:2604.03870, 2026.

[15] Z. Ji *et al.*, "Taxonomy, evaluation and exploitation of IPI-centric LLM agent defense frameworks," arXiv:2511.15203, 2025.

[16] R. S. Rai, "XGuard: An explainable, autonomy-tiered defense against indirect prompt injection in enterprise LLM agents," in *Proc. IEEE Int. Conf. AI in Cybersecurity (ICAIC)*, Houston, TX, USA, 2027, accepted.

**RAKESH S. RAI** (Senior Member, IEEE) is an Associate Director at a leading financial audit organization based in Atlanta, Georgia, USA. His professional work sits at the intersection of software engineering practice and organizational risk and control, which informs his research interest in how AI-assisted development is governed at scale. His current work examines why individual productivity gains from AI coding assistants often fail to translate into organizational delivery outcomes, with a focus on code review capacity, comprehension debt, verification of security and efficiency properties, and risk-tiered approaches to agent autonomy. He is also interested in the security of LLM-based tooling in security operations.
