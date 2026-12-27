# Sources and terms

Read on 27 and 28 December 2026. Every source is public and needs no account.

| Source | What was used | Terms |
|---|---|---|
| [cfahlgren1/hub-stats](https://huggingface.co/datasets/cfahlgren1/hub-stats), revision `6fb8ff20e2eb` | List of Gradio Spaces, `sdk_version`, app file name, likes, dates, file names | Apache-2.0, as stated on the dataset card |
| [Hugging Face Hub API](https://huggingface.co/docs/hub/api), `/api/spaces` | Public status field of each Space (`RUNNING`, `SLEEPING`, `RUNTIME_ERROR` ...) | [Terms of Service](https://huggingface.co/terms-of-service), effective 15 September 2022; [rate limits](https://huggingface.co/docs/hub/rate-limits) respected, anonymous requests |
| Public Space repositories on huggingface.co | App file, local Python modules and `requirements.txt` of the sampled apps. Read once and counted. Not redistributed | The Terms of Service grant users a licence to use content of public repositories through the service. Each repository keeps its own licence |
| [GitHub Advisory Database](https://github.com/github/advisory-database) through [OSV.dev](https://google.github.io/osv.dev/data/) | Identifiers, severities, affected ranges and texts of the Gradio advisories | CC BY 4.0 |
| [gradio-app/gradio](https://github.com/gradio-app/gradio), 366 tagged releases from 3.0 | Read to check in which release the affected code exists | Apache-2.0. No code copied |
| [python-multipart on PyPI](https://pypi.org/project/python-multipart/) | Release date of 0.0.18 (28 November 2024) | Public package metadata |
| Hugging Face docs: [Spaces configuration](https://huggingface.co/docs/hub/spaces-config-reference), [sleep time](https://huggingface.co/docs/hub/spaces-gpus#sleep-time) | `sdk_version` decides the Gradio version; a sleeping Space restarts when someone visits it | Public documentation |

## Earlier work

Gu et al., *Your Space is My Zone: Demystifying the Security Risks of AI-Powered Applications on Pre-Trained Model Hubs*,
CCS 2026, [arXiv 2606.30373](https://arxiv.org/abs/2606.30373) (CC BY 4.0). Read in full. Section 6.3 counts apps by Gradio
version for five CVEs: 139,475 apps, 14.34%. The authors say themselves that this is a version-based exposure metric and not a guarantee of
exploitability. Our count starts where that sentence ends: is the app up, and are the stated conditions met?

## What was not done

No request was sent to any app. No app was tested, scanned or attacked. No model weight was downloaded and no app code was run.
The data scripts can reach two hosts only, `huggingface.co` and `api.osv.dev`, and keep a log of every request.
Gradio release source was fetched from `github.com` and package dates from `pypi.org`.
