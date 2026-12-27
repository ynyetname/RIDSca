# Notices

Application code is MIT licensed. Third-party models, libraries and upstream
content retain their own licenses; model licenses are
listed in data/models.lock.json. No model weights, training
datasets, original private pitch deck, AndroZoo corpus or live threat feed are
redistributed here.

Bundled advisories are short paraphrased reference notes with source URLs and
review dates, not official personalized determinations. `RIDSCA-LIMITS` is an
internal interpretation policy and is not an official external advisory.
Synthetic examples use reserved `.example` domains and fabricated hashes. They
are not real threat intelligence and must not be reported as observed incidents.

Jev and Hugging Face costs/eligibility were checked 2026-10-23 and may change.
No third-party affiliation, endorsement or guaranteed model quality is implied.

The optional fast-scan head (`scripts/train_fast_scan.py`, a classifier over
multilingual-e5-small vectors) is trained on the SMS Phishing Dataset by Sandhya Mishra and Devpriya Soni (Mendeley Data,
doi:10.17632/f45bkkt8pr.1) and the SMS Spam Collection by Tiago A. Almeida and
José María Gómez Hidalgo (UCI Machine Learning Repository), both CC BY 4.0. The
datasets are not redistributed here. `data/fast_scan_india.jsonl` is hand-written
synthetic text, not real messages.
