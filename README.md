# PhishGuard — Phishing URL Scanner & Data Analysis

A comprehensive URL security analysis project combining **Exploratory Data Analysis (EDA)**, **Machine Learning**, and a **local Flask web interface** to classify any URL as **legitimate** or **phishing**. Trained on the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (**235,795** labeled URLs).

---

## Key Features

* **Pure Lexical ML Scoring:** Evaluates URLs instantly from string structure alone (32 engineered features) without crawling or loading the destination page.
* **Dataset Artifact Remediation:** Eliminates raw PhiUSIIL biases (bare domains and mandatory `www.` prefixes in legitimate samples) via controlled URL augmentation.
* **Brand-Impersonation & Typosquat Detection:** Explicit character-substitution normalization and bounded edit-distance matching against \~50 frequently targeted brands (e.g., `g00gle.com`, `paypa1-login.com`).
* **Public-Suffix-Aware Parsing:** Uses `tldextract` (Public Suffix List) to accurately parse multi-part TLDs like `.co.uk`, `.com.au`, and `.bank.in`.
* **Integrated EDA & Model Interpretability:** Includes a dedicated Jupyter Notebook (`01_EDA_and_Model_Analysis.ipynb`) to statistically validate feature distributions, correlations, and model decision drivers.
* **Holistic Threat Enrichment:** Combines ML risk scores with independent **VirusTotal**, **WHOIS**, and **DNS** checks into a transparent weighted breakdown.

---

## Project Structure

```text
phishing-detector/
├── app.py                              # Flask backend (routes: /, /api/scan, /api/enrich)
├── feature_extractor.py                # Shared 32-feature lexical extraction pipeline
├── enrichment.py                       # VirusTotal, WHOIS, and DNS lookup modules
├── holistic.py                         # Multi-source weighted risk aggregator
├── train_model.py                      # Model training & dataset augmentation script
├── requirements.txt                    # Project dependencies
├── notebooks/
│   └── 01_EDA_and_Model_Analysis.ipynb # Exploratory Data Analysis & Feature Importance
├── model/
│   └── phishing_model.pkl              # Pre-trained RandomForest model
├── templates/
│   └── index.html                      # Web UI template
└── static/
    ├── style.css                       # UI styling
    └── app.js                          # Frontend logic & async enrichment rendering
```

---

## Data Pipeline & Machine Learning

### 1. Feature Extraction (`feature_extractor.py`)

The model trains exclusively on **32 URL-string features** computable without network fetches, including:

* URL length, path depth, query parameters, and encoding ratios.
* Character composition (digits, hyphens, dots, special symbols).
* Subdomain count (via `tldextract`) and HTTPS usage.
* Suspicious phishing keywords and brand-impersonation signals.

### 2. Dataset Artifact Fix (`train_model.py`)

Raw PhiUSIIL legitimate URLs (`label=1`) contain two structural shortcuts: every sample is a bare `scheme://domain` (no path), and every sample starts with `www.`. Left untreated, a classifier learns naive rules (*"has path or lacks `www.` ⇒ phishing"*), causing false positives on normal sites like `google.com/search?q=...` or `github.com`.

`augment_legitimate_urls()` fixes this prior to training by:

* Injecting realistic paths into a portion of legitimate training URLs.
* Stripping `www.` from another portion of legitimate training URLs.

### 3. Model Performance

* **Algorithm:** `RandomForestClassifier` (scikit-learn, 150 trees)
* **Accuracy:** `~97.8%` on a held-out 20% test split
* **ROC AUC:** `~99.4%`

### 4. Typosquat Guardrail

Because brand impersonation is rare in the raw training set, `feature_extractor.py` runs a dedicated check against \~50 commonly impersonated brands (Google, PayPal, Amazon, Microsoft, major banks). It detects lookalikes via character-substitution normalization and bounded edit distance (including hyphenated compounds). When triggered, the phishing probability is floored at **93%**.

---

## Exploratory Data Analysis (EDA) & Model Insights

Located at `notebooks/01_EDA_and_Model_Analysis.ipynb`, this notebook uses `pandas`, `matplotlib`, and `seaborn` to turn the project into a complete Data Analysis workflow:

1. **Direct Pipeline Reuse:** Imports `feature_extractor.py` to transform a raw sample (e.g., 20,000 URLs from the PhiUSIIL CSV) into a structured 32-feature DataFrame.
2. **Target Class Distribution:** Bar chart verifying the balance between legitimate (`1`) and phishing (`0`) URLs.
3. **Lexical Feature Comparisons (Boxplots & KDE):** Compares URL length, digit counts, and subdomain depth across classes to statistically confirm phishing obfuscation patterns.
4. **Correlation Heatmap:** Maps inter-feature relationships and linear correlation with the target `label`.
5. **Feature Importance Analysis:** Extracts `feature_importances_` from `model/phishing_model.pkl` and plots the **top 10 most influential features** driving phishing detection (e.g., HTTPS presence, URL length, brand similarity).

---

## Holistic Risk Scoring (`holistic.py`)

In addition to the standalone ML score, PhishGuard runs a downstream aggregation layer that blends four independent sources into a unified verdict:

| Source | Base Weight | Risk Signal |
| :--- | :---: | :--- |
| **ML Model** | `55%` | RandomForest lexical phishing probability |
| **VirusTotal** | `30%` | Multi-engine detection ratio (\~90 security vendors) |
| **WHOIS** | `10%` | Domain age (newly registered domains score higher risk) |
| **DNS** | `5%` | Domain resolution status (`A`, `AAAA`, `MX`, `NS`, `TXT`) |

* **Dynamic Re-weighting:** If a source is unavailable (e.g., missing VirusTotal API key), it is excluded and its weight is redistributed among available sources instead of defaulting to neutral.
* **Escalate-Only Overrides:** If **3+ VirusTotal engines** flag the URL or the **typosquat check** fires, the holistic score is floored at **90–95%**. No de-escalation override is applied; disagreements are surfaced transparently in the `breakdown`.

---

## Local Setup & Usage

### 1. Environment Installation

```bash
cd phishing-detector
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

*(Optional)* Paste your free [VirusTotal API key](https://www.virustotal.com/gui/join-us) into `app.py` (`VIRUSTOTAL_API_KEY`) to enable VirusTotal enrichment.

### 2. Run the EDA Notebook

```bash
jupyter notebook notebooks/01_EDA_and_Model_Analysis.ipynb
```

### 3. Retrain the Model (Optional)

A pre-trained model is already included at `model/phishing_model.pkl`. To retrain from scratch:

```bash
python train_model.py --csv /path/to/PhiUSIIL_Phishing_URL_Dataset.csv
```

### 4. Run the Local Web App

```bash
python app.py
```

Open **`http://localhost:5000`** in your browser, paste any URL, and click **Scan**.

---

## API Reference

### `POST /api/scan` — Instant ML Verdict

**Request:**

```json
{ "url": "https://example.com/login" }
```

**Response:**

```json
{
  "url": "https://example.com/login",
  "label": "legitimate",
  "probability_legitimate": 97.33,
  "probability_phishing": 2.67,
  "domain": "example.com",
  "tld": "com",
  "matched_suspicious_words": ["login"],
  "signals": [
    { "label": "Uses HTTPS", "value": "Yes", "risky": false }
  ]
}
```

### `POST /api/enrich` — VirusTotal, WHOIS, DNS & Holistic Verdict

Runs asynchronously in parallel after `/api/scan`. Each lookup fails soft so an error in one never blocks the others.

**Request:**

```json
{ "url": "https://example.com/login" }
```

**Response:**

```json
{
  "url": "https://example.com/login",
  "domain": "example.com",
  "ml": { "label": "legitimate", "probability_legitimate": 91.2 },
  "virustotal": {
    "available": true,
    "status": "completed",
    "malicious": 0,
    "suspicious": 0,
    "harmless": 68,
    "undetected": 22,
    "total_engines": 90,
    "flagged": 0,
    "permalink": "https://www.virustotal.com/gui/url/..."
  },
  "whois": {
    "available": true,
    "registrar": "...",
    "creation_date": "1995-08-14T00:00:00",
    "domain_age_days": 11000,
    "name_servers": ["..."]
  },
  "dns": {
    "available": true,
    "resolves": true,
    "records": { "A": ["93.184.216.34"], "MX": [], "NS": ["..."], "TXT": [] }
  },
  "holistic": {
    "score": 8.4,
    "label": "legitimate",
    "confidence": 91.6,
    "breakdown": [
      { "source": "ml", "available": true, "risk": 0.088, "weight": 0.55 },
      { "source": "virustotal", "available": true, "risk": 0.0, "weight": 0.3 },
      { "source": "whois", "available": true, "risk": 0.05, "weight": 0.1 },
      { "source": "dns", "available": true, "risk": 0.1, "weight": 0.05 }
    ],
    "overrides": [],
    "sources_used": ["ml", "virustotal", "whois", "dns"]
  }
}
```

---

## Notes & Limitations

* **Heuristic Lexical Classifier:** A `"legitimate"` verdict indicates the absence of obvious red flags in the URL string itself — not an absolute guarantee of safety. Always exercise caution when entering credentials.
* **No Page Crawling:** Because the scanner never fetches destination content, threats that exist solely inside page HTML/JS (e.g., compromised legitimate domains hosting fake login forms) cannot be detected by URL text alone.
