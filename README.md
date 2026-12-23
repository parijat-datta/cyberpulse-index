# Cyberpulse public similarity index

Derived search data for https://cyberpulse-intel.pages.dev. No accounts or application secrets are needed. Scheduled every 15 minutes on standard public GitHub Actions runners. Scheduling, feed availability, processing and CDN caching can delay updates. See the Actions tab for counts and failures.

The pinned Cisco SecureBERT 2.0 bi-encoder embeds changed English CVE text and public feed headlines. This is incremental retrieval indexing, with fixed weights. Sources include the CVE Program cvelistV5 change log and weekly cached daily bulk release, and feeds listed in the public Cyberpulse news catalog. The job handles recent changes first and gradually backfills older records. Rejected records are excluded. Missing feeds retry on subsequent runs. Similarity does not establish common exploitation or applicability of a patch.

Each index/cve-YYYY-D.json file maps IDs ending in digit D to related public IDs and cosine scores. News uses the first 24 hexadecimal characters of SHA-256 of the normalized headline prefixed by n. The vectors directory stores quantized, derived embeddings for reuse. Never place credentials or private records in this project. The workflow uses no paid inference, larger runners or paid storage upgrades.

Sources and terms: https://www.cve.org/Legal/TermsOfUse and https://huggingface.co/cisco-ai/SecureBERT2.0-biencoder
