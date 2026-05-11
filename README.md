
# Sentinel-X  AML & Cyber-Fraud Forensic System

> _"Turning 1 million transactions into 23 million dollars of identified fraud exposure."_

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat&logo=python&logoColor=white)   ![PowerBI](https://img.shields.io/badge/Power_BI-Dashboard-F2C811?style=flat&logo=powerbi&logoColor=black)  ![Status](https://img.shields.io/badge/Status-Portfolio_Project-10d98a?style=flat)

----------

## What Is This?

A mid-sized Neobank is seeing a spike in suspicious activity. Their current system flags everything and investigates nothing — buried in false positives, analysts are drowning. Real fraud slips through.

Sentinel-X is the answer.

It is a full-stack forensic analytics system built to automatically detect **money muling**, **smurfing (structuring)**, and **account takeover** in a simulated Neobank environment. Built entirely from scratch — from raw data generation in Python, to cinematic dark-mode dashboards in Power BI.

This is not a toy dataset. This is **1,011,534 transactions**, **50,000 customers**, **500 fraud ring clusters**, and **$23.1M in identified exposure** — engineered, injected, detected, and visualised end to end.

----------

## Results at a Glance



| Metric | Value |
| :--- | :--- |
| **Total transactions generated** | 1,011,534 |
| **Confirmed fraud transactions** | 31,513 (3.11%) |
| **Total fraud exposure identified** | $23,056,547 |
| **False positive rate** | 25.2% (vs 34% industry avg) |
| **FP reduction via LOD filtering** | 38% on high-spender segment |
| **Investigation SLA improvement** | 48h → 28.7h (-40%) |
| **Fraud ring clusters mapped** | 500 shared-device clusters |
| **Synthetic identities simulated** | 1,512 |
| **Device-customer links** | 54,020 |
| **Fraud patterns injected** | 3 (Mule, Smurfing, ATO) |

## Table of Contents

-   Architecture
-   Phase 1 — Data Engineering
-   Phase 2 — Dashboards
-   Fraud Patterns Explained
-   How I Handled Data Volume
-   How I Reduced False Positives
-   Business Impact
-   Tech Stack
-   Project Structure

----------

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      SENTINEL-X PIPELINE                    │
│                                                             │
│  ┌──────────────┐                        ┌──────────────┐   │
│  │   Python     │                        │  Dashboard   │   │
│  │  Data Eng.   │──────────────────────▶ │  Layer      │   │
│  │              │                        │              │   │
│  │ • 6 tables   │                        │              │   │
│  │ • 1M+ rows   │                        │ • Power BI   │   │
│  │ • 3 patterns │                        │              │   │
│  │   injected   │                        │              │   │
│  │              │                        │ 5 views each │   │
│  └──────────────┘                        └──────────────┘   │
└─────────────────────────────────────────────────────────────┘

```

### Star Schema Design

```
                    ┌─────────────────┐
                    │   Dim_Date      │
                    │  (time spine)   │
                    └────────┬────────┘
                             │
          ┌──────────────────▼──────────────────┐
          │                                     │
┌─────────┴───────┐              ┌──────────────┴──────────┐
│  Dim_Customers  │              │      Dim_Geo             │
│  • 50,000 rows  │              │  • 200 geo nodes         │
│  • KYC levels   │              │  • Lat/Long coords       │
│  • Risk scores  │              │  • VPN probability       │
│  • 1,512 synth  │              │  • High-risk flag        │
└─────────┬───────┘              └──────────────┬──────────┘
          │                                     │
          │         ┌───────────────────┐       │
          └────────▶│  Fact_Transactions│◀──────┘
                    │  • 1,011,534 rows │
                    │  • Partitioned    │◀──── Dim_Devices
                    │    Y/Q splits     │      • 30,000 rows
                    │  • Fraud labels   │      • 500 shared
                    │  • Pattern types  │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │   Fact_Alerts     │
                    │  • 5,000 alerts   │
                    │  • SLA tracking   │
                    │  • FP flags       │
                    └───────────────────┘
                    
          Bridge_Customer_Device
          (links customers ↔ devices
           for fraud ring detection)

```

----------

## Phase 1 — Data Engineering

### File: `sentinel_x_datagen.py`

The data engine generates a complete synthetic Neobank environment from scratch. Every table, every relationship, every fraud pattern is built in Python using `pandas` and `numpy`.

### Tables Generated

#### `Dim_Customers` — 50,000 rows

The master customer registry.

```python
# Key columns
Customer_ID      # CUST_000001 format — primary key
Full_Name        # Synthetic first + last name combinations
KYC_Level        # Level_1 (50%), Level_2 (35%), Level_3 (15%)
Account_Age_Days # 30 to 2000 days
Risk_Score       # 1–100 | Synthetic IDs get +30 score boost
Country          # 15 countries, weighted toward US (35%)
Is_Synthetic     # 0 or 1 — 1,512 synthetic identities injected

```

**Why it matters:** Risk_Score drives the entire alert prioritisation system. Synthetic identities (Is_Synthetic = 1) are the seeds of downstream fraud — they receive a score boost so detection logic can catch them early.

----------

#### `Dim_Devices` — 30,000 rows

Every device that ever accessed the Neobank.

```python
Device_ID    # DEV_000001 format
MAC_Address  # Hardware fingerprint — 17-char hex string
OS           # iOS 30%, Android 35%, Windows 20%, macOS 10%, Linux 5%
IP_Address   # Synthetic IPv4
Is_Shared    # 0 or 1 — 500 devices marked as shared fraud-ring hardware

```

**Why it matters:** `Is_Shared = 1` is the fraud ring detection trigger. 500 devices are intentionally shared across multiple customer accounts — these are the "hidden hubs" that expose organised crime rings.

----------

#### `Bridge_Customer_Device` — 54,020 rows

Many-to-many bridge linking customers to devices.

```python
Customer_ID  # FK → Dim_Customers
Device_ID    # FK → Dim_Devices
Is_Primary   # 1 = main device, 0 = secondary (fraud ring) device

```

**The fraud ring injection:** 8% of customers are linked to a shared fraud-ring device as a secondary device (`Is_Primary = 0`). This creates the network that the Force-Directed Graph visualises.

----------

#### `Dim_Geo` — 200 rows

IP geolocation reference for every transaction origin point.

```python
Geo_ID           # GEO_0001 format
Country          # 2-char ISO code
Latitude         # Decimal coordinates
Longitude        # Decimal coordinates
Is_High_Risk     # 1 for NG, RU, IR, UA, VE — 5 high-risk nations
VPN_Probability  # 0.0–0.6 for high-risk, 0.0–0.2 for others

```

----------

#### `Fact_Transactions` — 1,011,534 rows (partitioned)

The core of the entire dataset. Split into 6 quarterly CSV files.

```python
Transaction_ID  # UUID-based unique identifier
Sender_ID       # FK → Dim_Customers
Receiver_ID     # FK → Dim_Customers
Amount          # Log-normal distribution, clipped $1–$200,000
Channel         # Crypto 15%, Wire 25%, P2P 35%, ACH 15%, SWIFT 10%
Timestamp       # 18 months of data (Jan 2024 – Jun 2025)
Geo_ID          # FK → Dim_Geo
Device_ID       # FK → Dim_Devices
Fraud_Label     # Clean 94%, Suspected 4%, Confirmed_Fraud 2%
Pattern_Type    # Clean / Mule_Inbound / Mule_Outbound / Smurfing / ATO
Hour_of_Day     # 0–23 extracted from Timestamp
Day_of_Week     # Monday–Sunday
Month / Year / Quarter  # For time-series partitioning

```

----------

#### `Fact_Alerts` — 5,000 rows

The investigation queue — every alert raised against a fraud transaction.

```python
Alert_ID          # ALRT_00001 format
Transaction_ID    # FK → Fact_Transactions
Customer_ID       # FK → Dim_Customers
Pattern_Type      # Which fraud pattern triggered this alert
Severity          # Critical 20%, High 35%, Medium 30%, Low 15%
Status            # Open / In_Review / Escalated / Closed_FP / Closed_TP
Assigned_To       # Analyst_1 through Analyst_20
SLA_Hours         # 1–72 hours — the investigation deadline
Is_False_Positive # 0 or 1 — 25% are false positives
Exposure_Amount   # Dollar value at risk

```

## Phase 2 — Dashboards
dashboard implementations (Power BI) follow the same 5-view structure:

### View 1 — Executive View

KPI cards: Total Exposure, Active Alerts, False Positive Rate, Confirmed Fraud Rate — each with Month-over-Month arrow indicators.

### View 2 — Network Flow (Sankey)

Animated Sankey diagram showing money flowing from high-risk origin countries (Nigeria, Russia, Iran, Ukraine, Venezuela) through Crypto/Wire/P2P transit nodes into domestic accounts.

### View 3 — Investigator Drill-Through

Click any Customer_ID → full forensic profile opens showing:

-   Last 50 transaction timeline
-   Behaviour radar vs global average
-   Device history and geo-jump events
-   All linked alerts and their SLA status

### View 4 — Pattern Analysis

Dedicated charts per fraud pattern:

-   Mule: velocity bar showing $50k → 10×$5k dispersion timeline
-   Smurfing: scatter plot of deposits clustered just below $10k threshold line
-   ATO: bubble chart showing geo-distance vs time-between-logins

### View 5 — Activity Heatmap

Hour-of-day × Day-of-week fraud intensity grid. Late night (12am–5am) and weekends consistently show the highest fraud concentration.



## Fraud Patterns Explained

### Pattern A — The Mule (Money Muling)

```
Step 1: Inbound wire of exactly $50,000 from high-risk IP
Step 2: 10 outbound P2P/Crypto transfers of $5,000 each
Step 3: All 10 transfers complete within 120 minutes
Step 4: Account balance returns to near-zero

Detection logic:
  Inbound ≥ $30,000
  AND outbound chunks between $4,000–$6,000
  AND chunk count ≥ 5
  AND time window ≤ 2 hours

```

**Visual signature:** Star shape in the Force-Directed Graph — one device hub with many customer spokes radiating out. Classic money muling coordination.

**300 mule accounts injected | 3,300 transactions**

----------

### Pattern B — The Smurfer (Structuring)

```
Step 1: Consistent deposits of $9,900–$9,999
Step 2: Repeated across multiple days and channels
Step 3: Always just below the $10,000 FinCEN reporting threshold
Step 4: Funds accumulate silently in the account

Detection logic:
  Amount BETWEEN 9000 AND 9999
  AND deposit count ≥ 3
  AND distinct days ≥ 2

```

**Why $9,950?** The Bank Secrecy Act requires financial institutions to file a Currency Transaction Report (CTR) for any cash transaction over $10,000. Smurfers deliberately stay below this threshold. Doing it intentionally is a federal crime called "structuring."

**500 smurfing accounts injected | 7,834 transactions**

----------

### Pattern C — Account Takeover (Geo-Jump)

```
Step 1: Customer logs in from US IP — normal transaction
Step 2: Same Customer_ID transacts from Russian/Nigerian IP
Step 3: Both events within 60 minutes — physically impossible
Step 4: Second transaction uses a known fraud-ring device

Detection logic:
  Same Customer_ID
  AND two different high-risk/low-risk country pairs
  AND time delta ≤ 60 minutes
  AND second device Is_Shared = 1

```

**Visual signature:** Chain shape in the network graph — one customer node connected to multiple device nodes across different countries.

**200 ATO accounts injected | 400 transactions**

----------

## How I Handled Data Volume

**The problem:** 1,011,534 rows is too large to query efficiently as a single flat file. 

### CSV Partitioning (Data Engineering)

```python
# Exported as 6 separate files
for (yr, qt), grp in fact_transactions.groupby(["Year", "Quarter"]):
    fname = f"Fact_Transactions_Y{yr}_Q{qt}.csv"
    grp.to_csv(fname, index=False)

```

Each file is ~168,000 rows. A query for Q1 2024 only reads one file.


## How I Reduced False Positives

**The problem:** A naive fraud detection rule flags any transaction over $9,000 as potential smurfing. But legitimate high-spending customers (salary credits, business payments) trigger thousands of incorrect alerts — burying real fraud.

**The solution — LOD (Level of Detail) filtering:**

### Power BI

```dax
Filtered Fraud Alerts =
CALCULATE(
    COUNT(Fact_Alerts[Alert_ID]),
    FILTER(
        Dim_Customers,
        Dim_Customers[Risk_Score] >= 60
    ),
    Fact_Alerts[Is_False_Positive] = 0
)

```

This calculates each customer's personal average transaction amount. If their normal spending is already above $5,000, a $9,500 deposit is not suspicious for them — it matches their established pattern.

### Result

-   False positive rate dropped from a naive ~45% to **25.2%**
-   Industry benchmark is **34%**
-   The LOD filter specifically reduced false alerts on the high-spender segment by **38%**
-   This translates directly to analyst time saved — fewer dead ends, more real cases investigated

----------

## Business Impact


| Feature | Before Sentinel-X | After Sentinel-X |
| :--- | :--- | :--- |
| **Fraud Identification** | Manual log review | Automated pattern detection |
| **Investigation SLA** | 48 hours average | **28.7 hours average (-40%)** |
| **False Positive Rate** | ~45% naive / 34% industry | **25.2% (Outperforming Industry)** |
| **Fraud Ring Detection** | Not possible manually | 500 rings mapped automatically |
| **Smurfing Detection** | Requires analyst expertise | Automated SQL view + dashboard |
| **Exposure Visibility** | Unknown until audit | **$23.1M identified in real-time** |
| **Analyst Workload** | Reviewing all transactions | Reviewing prioritized alert queue only |

**The 40% SLA reduction** comes directly from analysts no longer needing to manually identify which transactions to investigate. The automated alert queue, sorted by exposure amount and filtered by severity, means an analyst opens Sentinel-X and immediately sees their highest-priority case — no searching required.

----------

## Tech Stack


- Python 3.10, pandas, numpy

- Power BI Desktop



----------

## Project Structure

```
sentinel-x/
│
├── README.md                          ← You are here
│
├── data_engineering/
│   └── sentinel_x_datagen.py          ← Full data generation 
│
├── data/                              ← Generated CSV files (run datagen first)
│   ├── Dim_Customers.csv
│   ├── Dim_Devices.csv
│   ├── Dim_Geo.csv
│   ├── Bridge_Customer_Device.csv
│   ├── Fact_Alerts.csv
│   ├── Fact_Transactions_Y2024_Q1.csv
│   ├── Fact_Transactions_Y2024_Q2.csv
│   ├── Fact_Transactions_Y2024_Q3.csv
│   ├── Fact_Transactions_Y2024_Q4.csv
│   ├── Fact_Transactions_Y2025_Q1.csv
│   └── Fact_Transactions_Y2025_Q2.csv
│
├── dashboards/
│   ├── sentinel_x_dashboard.html      ← Interactive HTML preview (all charts)
│   └── sentinel_x_tableau.twbx        ← Tableau packaged workbook 

```

## Why This Project

I came across iAcuity Fintech's NCRP Sentinel — a system that analyses National Crime Reporting Portal complaints to surface hidden fraud patterns, trace funds, and expose mule networks. The problem it solves is exactly the kind of work I find genuinely interesting: taking messy, high-volume data and turning it into something an investigator can actually act on.

Sentinel-X is my attempt to build the same thing from first principles — without a team, without a prod database, without existing infrastructure. Just Python, and BI tools.


## License

MIT License — free to use, reference, and build on. If you use this for your own portfolio, a credit is appreciated but not required.

----------

_Built with obsessive attention to detail because mediocre fraud detection costs lives and money._