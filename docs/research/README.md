# BootWarden / Evidence review

[Detection matrix](../DETECTION_MATRIX.md) · Phase 0 · Linux x86-64

This review maps published observations to defensive requirements. We have not run these samples. Case names explain why a control is proposed. They are never inferred from a single finding.

## Linux first

**Bootkitty** — [ESET](https://www.welivesecurity.com/en/eset-research/bootkitty-analyzing-first-uefi-bootkit-linux/) describes a limited PoC. Its self-signed image needs a trust decision to run under enforcing Secure Boot. [Binarly](https://www.binarly.io/blog/logofail-exploited-deploy-bootkitty-first-uefi-bootkit-linux) separately documents a LogoFAIL-related deployment scenario. Treat exposure to CVE-2023-40238, changes on the ESP and execution as three different claims. An ESP snapshot can support the second. It cannot establish the others. See BW-ESP, BW-POL and BW-FW.

**Antarctic** — the [author’s overview](https://www.themalwareguardian.com/) describes changes during Linux startup. An unchanged disk image cannot rule out transient changes. Record the observed Linux policy and compare it to an explicit host profile. No particular variable value, code offset or mismatch is a validated family signature. BW-POL provides context. BW-MEM remains an open research question.

## Comparative cases on other platforms

| Case and primary account | Observation | Implication for BootWarden |
|---|---|---|
| [FinSpy](https://securelist.com/finspy-unseen-findings/104322/) | The Windows boot manager on disk was replaced. | BW-ESP must compare content at expected paths even when names look normal. |
| [ESPecter](https://www.welivesecurity.com/2021/10/05/uefi-threats-moving-esp-introducing-especter-bootkit/) | The report includes changes to a fallback loader. | BW-ESP must include fallback paths. Presence does not prove selection. |
| [Glupteba](https://unit42.paloaltonetworks.com/glupteba-malware-uefi-bootkit/) | Unit 42 documents ESP changes and subsequent in-memory effects. | Keep evidence of file changes separate from BW-PRE observations. |
| [BlackLotus](https://www.welivesecurity.com/2023/03/01/blacklotus-uefi-bootkit-myth-confirmed/) | Signed but vulnerable components and changes in trust state mattered. | BW-TRUST must distinguish signer identity, authorization and revocation. |
| [BlackX](https://securelist.com/uefi-bootkit-blackx/121539/) | A later campaign highlighted gaps in revocation deployment. | An OS patch level cannot establish effective firmware policy. Consult [Microsoft KB5025885](https://support.microsoft.com/help/5025885) for Windows context only. |
| [Abyss](https://www.themalwareguardian.com/) | The author describes a Windows research project. | Comparative case only. No Windows kernel inspection in the Linux scope. |

An old Windows loader on a dual-boot ESP can be legitimate. Inventory it as a file, without inferring compromise or prescribing Windows key changes.

## Firmware and hardware boundaries

| Case and primary account | What the report supports | Consequence for BW-FW |
|---|---|---|
| [LoJax](https://www.welivesecurity.com/2018/09/27/lojax-first-uefi-rootkit-found-wild-courtesy-sednit-group/) | ESET distinguishes the Computrace connection from the RWEverything driver used for firmware access. | Keep software inventory separate from proof of firmware modification. |
| [MosaicRegressor](https://securelist.com/mosaicregressor/98849/) | Firmware persistence can restore disk artifacts. | A clean disk snapshot cannot attest to firmware. |
| [MoonBounce](https://apt.securelist.com/apt/moonbounce) | Kaspersky attributes the campaign to APT41. | Compare existing executable components, including CORE_DXE, when a compatible reference exists. |
| [CosmicStrand](https://securelist.com/cosmicstrand-uefi-firmware-rootkit/106973/) | The researchers identified changes within CSMCORE. | A list of component names misses modifications inside existing components. |
| [Thunderstrike](https://trmm.net/Thunderstrike/) | Historical Apple EFI research demonstrated a platform-specific boot ROM threat. | The trust boundary matters. This does not establish exposure on a Digma laptop. |

## Phase 1 handoff

Assume a trusted offline reference and an untrusted snapshot. A compromised running OS can misrepresent local reads. Record collection provenance even when every digest agrees. Decide who approves reference updates and how the verifier authenticates them before claiming trusted results.
