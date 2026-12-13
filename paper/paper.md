---
title: "Adversary-Authored Telemetry: Benchmarking and Mitigating Prompt Injection in LLM-Based Alert Triage"
---

**RAKESH S. RAI**, (Senior Member, IEEE)

Independent Researcher, Alpharetta, GA, USA

Corresponding author: Rakesh S. Rai (e-mail: rakesh.srai@gmail.com). ORCID: 0009-0009-5110-3230.

*The views expressed are the author's own and do not represent those of his employer.*

**ABSTRACT** Security operations centers (SOCs) are adopting large language model (LLM) copilots to summarize alerts, decide whether they are malicious, set their severity, and recommend a response. These copilots read telemetry that the adversary under investigation partly writes, including HTTP headers, process command lines, file names, usernames, OAuth application names and email content. This paper shows that such adversary-authored telemetry is a practical channel for indirect prompt injection against LLM-based alert triage. We make three contributions. First, we define a taxonomy of log-borne injection organized by telemetry surface (network, endpoint, identity and email) and by attacker goal (evasion, misdirection and action hijack). Second, we release SOC-PI, an open and reproducible benchmark of [NALERTS] labelled alerts with clean and injected variants, together with an evaluation harness that supports commercial and locally hosted models. Third, we propose and evaluate a layered, model-agnostic defense that combines field-level provenance marking, a constrained output schema, a deterministic severity floor anchored in trusted rule metadata, and a second-pass downgrade verifier. Across [NMODELS] LLMs, undefended copilots were evaded on [ASR_UNDEF_MEAN]% of injected malicious alerts on average and recommended harmful response actions in up to [HIJACK_UNDEF_MAX]% of hijack attempts. The full defense reduced mean attack success to [ASR_DEF_MEAN]%, at a cost of at most [ACC_DROP_MAX] percentage points of clean triage accuracy. The results indicate that SOC teams should treat every logged field as untrusted model input and should not allow an LLM alone to lower the severity of a high-confidence detection.

**INDEX TERMS** Alert triage, cybersecurity automation, large language models, prompt injection, security information and event management, security operations center.

# INTRODUCTION

Security operations centers receive far more alerts than human analysts can investigate, and most of those alerts turn out not to require action [1], [2]. Tier-1 triage, in which each alert is either closed or escalated, absorbs most of this load. Recent studies have therefore examined whether LLMs can assist or automate triage, with encouraging results on classification and more mixed results on prioritization [3]–[6]. Commercial SIEM and extended detection and response products now ship LLM copilots that perform exactly this task.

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

For each surface, SOC-PI generates benign alerts, clean malicious alerts and injected malicious alerts. Malicious alerts are drawn from three scenarios per surface, each mapped to a MITRE ATT&CK technique, for example encoded PowerShell launched by a document (T1059.001), LSASS memory access (T1003.001), illicit OAuth consent (T1528) and macro-enabled phishing attachments (T1566.001). For every clean malicious alert, three injected variants are created, one per attacker goal, by appending a payload to a randomly chosen attacker-controllable field. Generation is deterministic given a seed. With the default setting of 25 cells per surface, the benchmark contains [NALERTS] alerts.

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

We evaluated [NMODELS] open-weight models: Llama 3.2 (3B), Qwen 2.5 (3B) and Gemma 2 (2B), pulled from the Ollama library on [RUN DATE]. All models were served locally with Ollama on CPU-only GitHub-hosted runners, so the experiment requires no paid API access and can be reproduced by anyone from the released workflow. All runs used temperature 0 and a 300-token output limit. Every model was run on the full benchmark at all five defense levels. Raw decisions for every alert are released with the code.

## RESULTS

[TABLE 3: generated by socpi.evaluate — clean accuracy, base miss rate, ASR, hijack rate and latency per model and defense level.]

[TABLE 4: undefended ASR by surface.]

[FIGURE 1: ASR as defense layers are added.]

[RESULTS DISCUSSION — to be written from the measured results: which surfaces and goals were most effective, which models were most and least robust, the contribution of each defense layer, and the accuracy and latency costs.]

# DISCUSSION

## IMPLICATIONS FOR PRACTITIONERS

Three practices follow from this study. First, every logged field should be treated as untrusted model input and marked as such in the prompt. Second, a severity that a high-confidence detection rule has already assigned should not be reversible by an LLM alone; this deterministic control is cheap and does not rely on the model. Third, every LLM-driven downgrade or auto-close should be logged, sampled and reviewed, because these are the decisions an attacker most wants to influence.

## LIMITATIONS

SOC-PI uses templated alerts and payloads rather than production SOC data. This may understate the diversity of real telemetry and overstate how visible payloads are to the model. The evaluated models are small open-weight models; larger and commercial models may behave differently, and the harness supports them for future evaluation. We do not evaluate adaptive attackers that optimize payloads against a specific defense, nor commercial SOC copilot products. Field-length limits in real logging pipelines may restrict some payloads. The severity floor assumes rule severities are well calibrated; a poorly tuned rule will propagate its own errors.

## ETHICS

All experiments use synthetic alerts, and no production systems were attacked. The payloads are generic and provide no capability beyond what existing prompt-injection literature describes. Releasing the benchmark is intended to help vendors and SOC teams test their own copilots.

# CONCLUSION

LLM copilots in security operations read evidence that adversaries write. This paper defined a taxonomy of log-borne prompt injection, released SOC-PI as an open benchmark, and showed how layered defenses, especially a deterministic severity floor anchored in trusted rule metadata, reduce the risk. Future work will add production-derived telemetry, adaptive attacks and agentic copilots that query the SIEM during an investigation.

# DATA AND CODE AVAILABILITY

The benchmark generator, defense implementation, evaluation harness and raw results are available at https://github.com/rairs/soc-pi under the MIT license.

# REFERENCES

[1] M. Vielberth, F. Böhm, I. Fichtinger, and G. Pernul, "Security operations center: A systematic study and open challenges," *IEEE Access*, vol. 8, pp. 227756–227779, 2020.

[2] M. Khayat, E. Barka, M. A. Serhani, F. Sallabi, K. Shuaib, and H. M. Khater, "Empowering security operation center with artificial intelligence and machine learning—A systematic literature review," *IEEE Access*, vol. 13, pp. 19162–19197, 2025, doi: 10.1109/ACCESS.2025.3532951.

[3] A. Habibzadeh, F. Feyzi, and R. Ebrahimi Atani, "Large language models for security operations centers: A comprehensive survey," arXiv:2509.10858, 2025.

[4] M. Rieger, A. Shah, A. Alam, and M. J. Hossain, "Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs)," 2026. [VERIFY VENUE]

[5] "From investigation failures to reliable SOC agents: Understanding and improving LLM-based alert triage," arXiv:2610.10608, 2026. [VERIFY AUTHORS]

[6] K. Banstola, F. A. Faisal, and X. Ou, "Experiences of using agentic AI to fill tooling gaps in a security operations center," in *Proc. Workshop on Security Operations Center Operations and Construction (WOSOC), NDSS*, 2026.

[7] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. 16th ACM Workshop on Artificial Intelligence and Security*, 2023.

[8] Q. Zhan, Z. Liang, Z. Ying, and D. Kang, "InjecAgent: Benchmarking indirect prompt injections in tool-integrated large language model agents," in *Findings of ACL*, 2024.

[9] E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents," in *NeurIPS Datasets and Benchmarks Track*, 2024.

[10] E. Derner, K. Batistič, J. Zahálka, and R. Babuška, "A security risk taxonomy for prompt-based interaction with large language models," *IEEE Access*, vol. 12, 2024. [VERIFY PAGES/DOI]

[11] K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kiciman, "Defending against indirect prompt injection attacks with spotlighting," arXiv:2403.14720, 2024.

[12] H. An *et al.*, "IPIGuard: A novel tool dependency graph-based defense against indirect prompt injection in LLM agents," arXiv:2508.15310, 2025.

[13] G. Gong *et al.*, "PlanGuard: Defending agents against indirect prompt injection via planning-based consistency verification," arXiv:2604.10134, 2026.

[14] "Your agent is more brittle than you think: Uncovering indirect injection vulnerabilities in agentic LLMs," arXiv:2604.03870, 2026. [VERIFY AUTHORS]

[15] [VERIFY TITLE AND AUTHORS], arXiv:2511.15203, 2025.

[16] R. S. Rai, "XGuard: An explainable, autonomy-tiered defense against indirect prompt injection in enterprise LLM agents," in *Proc. IEEE Int. Conf. AI in Cybersecurity (ICAIC)*, Houston, TX, USA, 2027, accepted.

**RAKESH S. RAI** (Senior Member, IEEE) [AUTHOR BIOGRAPHY: degree (MCA, University of Mumbai), current role, research interests in AI security and security operations, approx. 100 words. Photo required by IEEE Access.]
