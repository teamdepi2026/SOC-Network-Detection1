# Week 4 - P10: Limitations Check

_Raw model output, saved unedited. Run on 2026-11-28 with P10 Limitations check from `../prompts/prompt-library.md` (temperature 0, seed 42, context 16384; see `../logs/run-log-batch2.csv`). The claim-by-claim check is in `../validation/validation-table.md`._

Based on the text provided, here are claims that appear stronger than the evidence supports, along with suggested softer wording:

### Claim 1: Attribution of Cobalt Strike
**Quote:** "...assessed as suspected command and control at medium confidence, not confirmed Cobalt Strike." (Section 3.2) & "Cobalt Strike was not confirmed." (Section 5)
**Analysis:** The text explicitly states in Section 8 ("The three wrong claims") that the model over-generalized a qualifier from one sample to a whole dataset and that "execution of `TD.zip`, credential theft, Cobalt Strike" are listed under "Not mapped because the evidence does not support it." While the report says Cobalt Strike was *not confirmed*, phrasing it as an assessment of "suspected C2" implies a specific attribution to that tool which is not supported by the packet data (which only shows TLS polling). The text admits in Section 8 that the model "over-generalises a qualifier from one sample to a whole dataset."
**Suggested Softer Wording:** "Traffic patterns consistent with command and control were observed; however, specific attribution to Cobalt Strike is not supported by the available packet metadata."

### Claim 2: Generalization of "Lab Simulation" to All Samples
**Quote:** "The Nmap scan is a controlled lab simulation, not an intrusion." (Section 1) & "All analysis was offline in an isolated environment. No malware was executed." (Section 2)
**Analysis:** Section 8 explicitly identifies this as a wrong claim: "'the active traffic represents lab simulations' applied to the three malware captures, which are real public malware traffic analysed offline. Only the Nmap capture is a simulation." The text in Section 1 and 2 implies *all* findings (including AgentTesla and VIP Recovery) come from a "lab" context or that no malware was executed at all, whereas Section 8 clarifies that only the Nmap scan was a simulation and the others were real public malware traffic.
**Suggested Soffer Wording:** "The Nmap capture represents a controlled lab simulation. The other samples (AgentTesla, VIP Recovery, TA577) are analyses of real public malware traffic captured offline; no malware was executed during this analysis."

### Claim 3: Absolute Certainty on False Positive Count
**Quote:** "125 carry SNI `masterunis.net`; the first has none... SID 3000004 x126 (125 to the C2, 1 false positive to `20.189.173.18`)" (Section 3.2 & 3.5)
**Analysis:** While the text provides a specific count of "1 false positive," Section 8 notes that the model "mistypes short technical strings" and had issues with counts ("the only numeric slip came from a prompt that allowed one number to stand for two sessions"). Presenting this as a definitive fact without qualifying it as an observation based on current rule logic (which might change) is slightly stronger than the evidence of a static log allows, especially given the admission in Section 8 about reproducibility gaps and potential slips.
**Suggested Softer Wording:** "Analysis indicates approximately 125 connections carried the SNI `masterunis.net`. Rule SID 3000004 triggered 126 times; based on current inspection, 125 align with the C2 target and 1 appears to be a false positive to `20.189.173.18`."

### Claim 4: Definitive Statement on Upload Volume as an Indicator
**Quote:** "Upload volume is a poor indicator: both exfiltration cases are far below the 3.48 MB normal upload seen in the Week 1 baseline." (Section 3.5)
**Analysis:** Section 7 ("Limitations") states, "The baseline is small: 7 PCAPs, 871 packets... Zero alerts there is weak evidence about false positives." Declaring upload volume definitively as a "poor indicator" based on such a small baseline (7 PCAPs) is stronger than the evidence supports. The text admits the baseline is weak evidence.
**Suggested Softer Wording:** "Given the limited size of the baseline (7 PCAPs), upload volume alone is an unreliable indicator; both exfiltration cases involved data transfers significantly smaller than the average observed in the Week 1 baseline."

### Claim 5: Specificity of JA3 False Positive
**Quote:** "JA3 alone produced 1 false positive in 126 alerts (3.5)." (Section 3.5) & "SID 3000004 x126 (125 to the C2, 1 false positive...)" (Section 3.5)
**Analysis:** Similar to Claim 3, while the text lists this, Section 8 warns that the model "mistypes short technical strings" and had issues with counts. Stating "JA3 alone produced 1 false positive" as a hard fact ignores the possibility of miscounting or the dynamic nature of JA3 hashes which can change with client updates (mentioned in Limitations).
**Suggested Softer Wording:** "Analysis of SID 3000004 alerts suggests that while most matches correspond to the C2 target, at least one alert appeared to be a false positive involving `20.189.173.18`."

### Claim 6: Definitive Statement on DGA/Web Shell Absence
**Quote:** "DGA not observed... Web shell not observed..." (Section 3.2) & "Not observed: T1568.002 DGA, T1505.003 Web Shell." (Section 5)
**Analysis:** While the text says these were "not observed," Section 7 ("Limitations") states, "Metadata only. Encrypted payloads and uploaded files were not inspected... Nothing is a confirmed breach." Saying something was "not observed" in traffic analysis when payloads weren't decrypted implies a negative finding based on metadata alone, which is technically correct but could be misinterpreted as "we looked for it and didn't find it" rather than "we couldn't see inside the encrypted traffic to confirm or deny it definitively."
**Suggested Softer Wording:** "No indicators of Domain Generation Algorithms (DGA) or web shells were detected in the metadata; however, without payload decryption, definitive confirmation or exclusion of these techniques within encrypted channels is not possible."
