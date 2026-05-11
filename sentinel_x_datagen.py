"""
SENTINEL-X: AML & Cyber-Fraud Forensic Data Engine
Generates relational schema with injected fraud patterns for a Neobank simulation.
"""

import pandas as pd
import numpy as np
import random
import uuid
from datetime import datetime, timedelta
import hashlib
import os

np.random.seed(42)
random.seed(42)

# Saves CSVs into a folder called "sentinel_x_data" next to this script file
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sentinel_x_data")
os.makedirs(OUTPUT_DIR, exist_ok=True)
print(f"  Output folder: {OUTPUT_DIR}")

print("=" * 60)
print("  SENTINEL-X  //  Data Engineering Engine v1.0")
print("=" * 60)

# ─────────────────────────────────────────────
# CONSTANTS & CONFIG
# ─────────────────────────────────────────────
N_CUSTOMERS     = 50_000
N_TRANSACTIONS  = 1_000_000
N_DEVICES       = 30_000
N_ALERTS        = 5_000
N_GEO_NODES     = 200

CHANNELS        = ["Crypto", "Wire", "P2P", "ACH", "SWIFT"]
KYC_LEVELS      = ["Level_1", "Level_2", "Level_3"]
COUNTRIES       = ["US", "NG", "RU", "CN", "BR", "MX", "UA", "VE", "IR", "AE", "GB", "DE", "IN", "SG", "ZA"]
HIGH_RISK_CTRY  = ["NG", "RU", "IR", "UA", "VE"]
DEVICE_OS       = ["iOS", "Android", "Windows", "macOS", "Linux"]
FRAUD_TYPES     = ["Mule", "Smurfing", "Synthetic_ID", "Account_Takeover", "Clean"]

START_DATE      = datetime(2024, 1, 1)
END_DATE        = datetime(2025, 6, 30)
DATE_RANGE_DAYS = (END_DATE - START_DATE).days

# ─────────────────────────────────────────────
# 1. DIM_CUSTOMERS
# ─────────────────────────────────────────────
print("\n[1/7] Generating Dim_Customers...")

first_names = ["James","Maria","Chen","Aisha","Dmitri","Fatima","Carlos","Priya","Oliver","Zara",
               "Miguel","Olga","Ahmed","Yuki","Pierre","Amara","Ivan","Sofia","Raj","Keiko"]
last_names  = ["Smith","Johnson","Williams","Brown","Jones","Garcia","Miller","Davis","Wilson","Moore",
               "Taylor","Anderson","Thomas","Jackson","White","Harris","Martin","Thompson","Martinez","Robinson"]

customer_ids   = [f"CUST_{str(i).zfill(6)}" for i in range(1, N_CUSTOMERS + 1)]
first_name_arr = np.random.choice(first_names, N_CUSTOMERS)
last_name_arr  = np.random.choice(last_names,  N_CUSTOMERS)
full_names     = [f"{f} {l}" for f, l in zip(first_name_arr, last_name_arr)]

account_ages   = np.random.randint(30, 2000, N_CUSTOMERS)           # days
kyc_levels     = np.random.choice(KYC_LEVELS, N_CUSTOMERS, p=[0.5, 0.35, 0.15])
base_risk      = np.random.randint(1, 60, N_CUSTOMERS)
countries_cust = np.random.choice(COUNTRIES, N_CUSTOMERS, p=[
    0.35,0.05,0.07,0.08,0.06,0.05,0.05,0.03,0.04,0.04,0.04,0.04,0.04,0.03,0.03])
email_domains  = ["gmail.com","yahoo.com","hotmail.com","proton.me","outlook.com"]
emails         = [f"{fn.lower()}.{ln.lower()}{random.randint(1,999)}@{random.choice(email_domains)}"
                  for fn, ln in zip(first_name_arr, last_name_arr)]
phone_numbers  = [f"+1-{random.randint(200,999)}-{random.randint(100,999)}-{random.randint(1000,9999)}"
                  for _ in range(N_CUSTOMERS)]
is_synthetic   = np.random.choice([0, 1], N_CUSTOMERS, p=[0.97, 0.03])

risk_scores    = np.clip(base_risk + is_synthetic * 30, 1, 100)

dim_customers = pd.DataFrame({
    "Customer_ID":   customer_ids,
    "Full_Name":     full_names,
    "Email":         emails,
    "Phone":         phone_numbers,
    "KYC_Level":     kyc_levels,
    "Account_Age_Days": account_ages,
    "Risk_Score":    risk_scores,
    "Country":       countries_cust,
    "Is_Synthetic":  is_synthetic,
    "Onboard_Date":  [START_DATE - timedelta(days=int(d)) for d in account_ages],
})

print(f"   ✓ {len(dim_customers):,} customers created | {dim_customers['Is_Synthetic'].sum()} synthetic IDs")

# ─────────────────────────────────────────────
# 2. DIM_DEVICES
# ─────────────────────────────────────────────
print("[2/7] Generating Dim_Devices + Fraud Rings...")

device_ids   = [f"DEV_{str(i).zfill(6)}" for i in range(1, N_DEVICES + 1)]
mac_addrs    = [":".join([f"{random.randint(0,255):02X}" for _ in range(6)]) for _ in range(N_DEVICES)]
device_os    = np.random.choice(DEVICE_OS, N_DEVICES, p=[0.30,0.35,0.20,0.10,0.05])
ip_addresses = [f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
                for _ in range(N_DEVICES)]

dim_devices = pd.DataFrame({
    "Device_ID":   device_ids,
    "MAC_Address": mac_addrs,
    "OS":          device_os,
    "IP_Address":  ip_addresses,
    "Is_Shared":   0,
})

# Inject Fraud Rings: share devices across multiple customers
FRAUD_RING_SIZE   = 500   # shared devices
RING_MEMBERS_EACH = 4     # avg customers per shared device
fraud_ring_devs   = random.sample(device_ids, FRAUD_RING_SIZE)
dim_devices.loc[dim_devices["Device_ID"].isin(fraud_ring_devs), "Is_Shared"] = 1

# Customer-Device bridge table
cust_device_rows = []
for cid in customer_ids:
    primary_dev = random.choice(device_ids)
    cust_device_rows.append({"Customer_ID": cid, "Device_ID": primary_dev, "Is_Primary": 1})
    # Fraud ring injection: some customers share a ring device
    if random.random() < 0.08:
        ring_dev = random.choice(fraud_ring_devs)
        cust_device_rows.append({"Customer_ID": cid, "Device_ID": ring_dev, "Is_Primary": 0})

bridge_cust_device = pd.DataFrame(cust_device_rows).drop_duplicates()
print(f"   ✓ {len(dim_devices):,} devices | {FRAUD_RING_SIZE} shared fraud-ring devices")
print(f"   ✓ {len(bridge_cust_device):,} customer-device links")

# ─────────────────────────────────────────────
# 3. DIM_GEO (IP Geolocation Reference)
# ─────────────────────────────────────────────
print("[3/7] Generating Dim_Geo nodes...")

geo_nodes = []
for i in range(N_GEO_NODES):
    country = random.choice(COUNTRIES)
    geo_nodes.append({
        "Geo_ID":    f"GEO_{str(i).zfill(4)}",
        "Country":   country,
        "City":      f"City_{random.randint(1,50)}",
        "Latitude":  round(random.uniform(-60, 70), 4),
        "Longitude": round(random.uniform(-170, 170), 4),
        "Is_High_Risk": 1 if country in HIGH_RISK_CTRY else 0,
        "VPN_Probability": round(random.uniform(0, 0.6) if country in HIGH_RISK_CTRY else random.uniform(0, 0.2), 3),
    })
dim_geo = pd.DataFrame(geo_nodes)
print(f"   ✓ {len(dim_geo):,} geo nodes | {dim_geo['Is_High_Risk'].sum()} high-risk zones")

# ─────────────────────────────────────────────
# 4. FACT_TRANSACTIONS (1M+ rows)
# ─────────────────────────────────────────────
print("[4/7] Generating Fact_Transactions (1M+ rows — this may take ~30s)...")

BATCH_SIZE  = 100_000
all_txn_dfs = []

normal_amounts   = np.random.lognormal(mean=6.5, sigma=1.4, size=N_TRANSACTIONS)
normal_amounts   = np.clip(normal_amounts, 1, 200_000)

txn_ids          = [f"TXN_{uuid.uuid4().hex[:10].upper()}" for _ in range(N_TRANSACTIONS)]
sender_ids       = np.random.choice(customer_ids,  N_TRANSACTIONS)
receiver_ids     = np.random.choice(customer_ids,  N_TRANSACTIONS)
channels         = np.random.choice(CHANNELS, N_TRANSACTIONS, p=[0.15, 0.25, 0.35, 0.15, 0.10])
geo_ids          = np.random.choice(dim_geo["Geo_ID"].values, N_TRANSACTIONS)
device_ids_txn   = np.random.choice(device_ids, N_TRANSACTIONS)
timestamps       = [START_DATE + timedelta(seconds=random.randint(0, DATE_RANGE_DAYS * 86400))
                    for _ in range(N_TRANSACTIONS)]
fraud_labels     = np.random.choice(["Clean", "Suspected", "Confirmed_Fraud"],
                                     N_TRANSACTIONS, p=[0.94, 0.04, 0.02])

fact_transactions = pd.DataFrame({
    "Transaction_ID": txn_ids,
    "Sender_ID":      sender_ids,
    "Receiver_ID":    receiver_ids,
    "Amount":         np.round(normal_amounts, 2),
    "Channel":        channels,
    "Timestamp":      timestamps,
    "Geo_ID":         geo_ids,
    "Device_ID":      device_ids_txn,
    "Fraud_Label":    fraud_labels,
    "Pattern_Type":   "Clean",
})

# Add derived columns
fact_transactions["Hour_of_Day"]  = pd.DatetimeIndex(fact_transactions["Timestamp"]).hour
fact_transactions["Day_of_Week"]  = pd.DatetimeIndex(fact_transactions["Timestamp"]).day_name()
fact_transactions["Month"]        = pd.DatetimeIndex(fact_transactions["Timestamp"]).month
fact_transactions["Year"]         = pd.DatetimeIndex(fact_transactions["Timestamp"]).year
fact_transactions["Quarter"]      = pd.DatetimeIndex(fact_transactions["Timestamp"]).quarter

print(f"   ✓ Base {len(fact_transactions):,} transactions generated")

# ─────────────────────────────────────────────
# 5. INJECT FRAUD PATTERNS
# ─────────────────────────────────────────────
print("[5/7] Injecting Sleeper Fraud Patterns...")

# ── Pattern A: THE MULE ──────────────────────
# Receives $50k then disperses in 10x$5k within 2 hours
MULE_COUNT  = 300
mule_custs  = random.sample(list(customer_ids), MULE_COUNT)
mule_rows   = []

for mc in mule_custs:
    base_time = START_DATE + timedelta(days=random.randint(0, DATE_RANGE_DAYS))
    geo_id    = random.choice(dim_geo.loc[dim_geo["Is_High_Risk"] == 1, "Geo_ID"].values)
    # Inbound $50,000 transfer
    mule_rows.append({
        "Transaction_ID": f"TXN_MULE_{uuid.uuid4().hex[:8].upper()}",
        "Sender_ID":      random.choice(customer_ids),
        "Receiver_ID":    mc,
        "Amount":         50000.00,
        "Channel":        random.choice(["Wire", "SWIFT"]),
        "Timestamp":      base_time,
        "Geo_ID":         geo_id,
        "Device_ID":      random.choice(device_ids),
        "Fraud_Label":    "Confirmed_Fraud",
        "Pattern_Type":   "Mule_Inbound",
    })
    # 10 outbound $5,000 chunks within 2 hours
    for chunk_i in range(10):
        mule_rows.append({
            "Transaction_ID": f"TXN_MULE_{uuid.uuid4().hex[:8].upper()}",
            "Sender_ID":      mc,
            "Receiver_ID":    random.choice(customer_ids),
            "Amount":         5000.00,
            "Channel":        random.choice(["P2P", "Crypto"]),
            "Timestamp":      base_time + timedelta(minutes=random.randint(5, 115)),
            "Geo_ID":         random.choice(dim_geo["Geo_ID"].values),
            "Device_ID":      random.choice(device_ids),
            "Fraud_Label":    "Confirmed_Fraud",
            "Pattern_Type":   "Mule_Outbound",
        })

mule_df = pd.DataFrame(mule_rows)
for col in ["Hour_of_Day","Day_of_Week","Month","Year","Quarter"]:
    if col == "Hour_of_Day":
        mule_df[col] = pd.DatetimeIndex(mule_df["Timestamp"]).hour
    elif col == "Day_of_Week":
        mule_df[col] = pd.DatetimeIndex(mule_df["Timestamp"]).day_name()
    elif col == "Month":
        mule_df[col] = pd.DatetimeIndex(mule_df["Timestamp"]).month
    elif col == "Year":
        mule_df[col] = pd.DatetimeIndex(mule_df["Timestamp"]).year
    elif col == "Quarter":
        mule_df[col] = pd.DatetimeIndex(mule_df["Timestamp"]).quarter

print(f"   ✓ Pattern A (Mule):       {len(mule_df):,} rows | {MULE_COUNT} mule accounts")

# ── Pattern B: THE SMURFER ───────────────────
# Consistent $9,950 deposits just under $10k reporting threshold
SMURF_COUNT = 500
smurf_custs = random.sample(list(customer_ids), SMURF_COUNT)
smurf_rows  = []

for sc in smurf_custs:
    n_deposits = random.randint(5, 25)
    for _ in range(n_deposits):
        ts = START_DATE + timedelta(days=random.randint(0, DATE_RANGE_DAYS))
        smurf_rows.append({
            "Transaction_ID": f"TXN_SMRF_{uuid.uuid4().hex[:8].upper()}",
            "Sender_ID":      random.choice(customer_ids),
            "Receiver_ID":    sc,
            "Amount":         round(random.uniform(9900, 9999), 2),
            "Channel":        random.choice(["P2P", "ACH"]),
            "Timestamp":      ts,
            "Geo_ID":         random.choice(dim_geo["Geo_ID"].values),
            "Device_ID":      random.choice(device_ids),
            "Fraud_Label":    "Confirmed_Fraud",
            "Pattern_Type":   "Smurfing",
        })

smurf_df = pd.DataFrame(smurf_rows)
for col in ["Hour_of_Day","Day_of_Week","Month","Year","Quarter"]:
    if col == "Hour_of_Day":
        smurf_df[col] = pd.DatetimeIndex(smurf_df["Timestamp"]).hour
    elif col == "Day_of_Week":
        smurf_df[col] = pd.DatetimeIndex(smurf_df["Timestamp"]).day_name()
    elif col == "Month":
        smurf_df[col] = pd.DatetimeIndex(smurf_df["Timestamp"]).month
    elif col == "Year":
        smurf_df[col] = pd.DatetimeIndex(smurf_df["Timestamp"]).year
    elif col == "Quarter":
        smurf_df[col] = pd.DatetimeIndex(smurf_df["Timestamp"]).quarter

print(f"   ✓ Pattern B (Smurfing):   {len(smurf_df):,} rows | {SMURF_COUNT} smurfer accounts")

# ── Pattern C: ACCOUNT TAKEOVER (Bonus) ──────
# Sudden geo-jump: same customer transacts in 2 countries within 1 hour
ATO_COUNT = 200
ato_custs = random.sample(list(customer_ids), ATO_COUNT)
ato_rows  = []
hr_geos   = dim_geo.loc[dim_geo["Is_High_Risk"] == 1, "Geo_ID"].values
us_geos   = dim_geo.loc[dim_geo["Country"] == "US", "Geo_ID"].values if len(dim_geo.loc[dim_geo["Country"]=="US"]) > 0 else dim_geo["Geo_ID"].values

for ac in ato_custs:
    ts = START_DATE + timedelta(days=random.randint(0, DATE_RANGE_DAYS))
    ato_rows.append({
        "Transaction_ID": f"TXN_ATO_{uuid.uuid4().hex[:8].upper()}",
        "Sender_ID":      ac,
        "Receiver_ID":    random.choice(customer_ids),
        "Amount":         round(random.uniform(500, 15000), 2),
        "Channel":        random.choice(["Wire", "Crypto"]),
        "Timestamp":      ts,
        "Geo_ID":         random.choice(us_geos) if len(us_geos) > 0 else random.choice(dim_geo["Geo_ID"].values),
        "Device_ID":      random.choice(device_ids),
        "Fraud_Label":    "Confirmed_Fraud",
        "Pattern_Type":   "Account_Takeover",
    })
    ato_rows.append({
        "Transaction_ID": f"TXN_ATO_{uuid.uuid4().hex[:8].upper()}",
        "Sender_ID":      ac,
        "Receiver_ID":    random.choice(customer_ids),
        "Amount":         round(random.uniform(200, 5000), 2),
        "Channel":        random.choice(["Crypto", "P2P"]),
        "Timestamp":      ts + timedelta(minutes=random.randint(10, 55)),
        "Geo_ID":         random.choice(hr_geos) if len(hr_geos) > 0 else random.choice(dim_geo["Geo_ID"].values),
        "Device_ID":      random.choice(fraud_ring_devs),
        "Fraud_Label":    "Confirmed_Fraud",
        "Pattern_Type":   "Account_Takeover",
    })

ato_df = pd.DataFrame(ato_rows)
for col in ["Hour_of_Day","Day_of_Week","Month","Year","Quarter"]:
    if col == "Hour_of_Day":
        ato_df[col] = pd.DatetimeIndex(ato_df["Timestamp"]).hour
    elif col == "Day_of_Week":
        ato_df[col] = pd.DatetimeIndex(ato_df["Timestamp"]).day_name()
    elif col == "Month":
        ato_df[col] = pd.DatetimeIndex(ato_df["Timestamp"]).month
    elif col == "Year":
        ato_df[col] = pd.DatetimeIndex(ato_df["Timestamp"]).year
    elif col == "Quarter":
        ato_df[col] = pd.DatetimeIndex(ato_df["Timestamp"]).quarter

print(f"   ✓ Pattern C (ATO):        {len(ato_df):,} rows | {ATO_COUNT} compromised accounts")

# Combine all transactions
fact_transactions = pd.concat([fact_transactions, mule_df, smurf_df, ato_df], ignore_index=True)
fact_transactions = fact_transactions.sample(frac=1, random_state=42).reset_index(drop=True)
print(f"   ✓ TOTAL transactions:     {len(fact_transactions):,}")

# ─────────────────────────────────────────────
# 6. FACT_ALERTS (Investigation Queue)
# ─────────────────────────────────────────────
print("[6/7] Generating Fact_Alerts...")

fraud_txns   = fact_transactions[fact_transactions["Fraud_Label"] == "Confirmed_Fraud"].sample(
    min(N_ALERTS, len(fact_transactions[fact_transactions["Fraud_Label"]=="Confirmed_Fraud"])),
    random_state=42
)

alert_statuses  = ["Open", "In_Review", "Escalated", "Closed_FP", "Closed_TP"]
alert_severities= ["Critical", "High", "Medium", "Low"]
analysts        = [f"Analyst_{i}" for i in range(1, 21)]

fact_alerts = pd.DataFrame({
    "Alert_ID":       [f"ALRT_{str(i).zfill(5)}" for i in range(1, len(fraud_txns)+1)],
    "Transaction_ID": fraud_txns["Transaction_ID"].values,
    "Customer_ID":    fraud_txns["Sender_ID"].values,
    "Alert_Date":     fraud_txns["Timestamp"].values,
    "Pattern_Type":   fraud_txns["Pattern_Type"].values,
    "Severity":       np.random.choice(alert_severities, len(fraud_txns), p=[0.20,0.35,0.30,0.15]),
    "Status":         np.random.choice(alert_statuses,   len(fraud_txns), p=[0.30,0.25,0.10,0.20,0.15]),
    "Assigned_To":    np.random.choice(analysts, len(fraud_txns)),
    "SLA_Hours":      np.random.randint(1, 72, len(fraud_txns)),
    "Is_False_Positive": np.random.choice([0,1], len(fraud_txns), p=[0.75, 0.25]),
    "Exposure_Amount": fraud_txns["Amount"].values,
})
print(f"   ✓ {len(fact_alerts):,} alerts generated")

# ─────────────────────────────────────────────
# 7. EXPORT TO CSV (Partitioned)
# ─────────────────────────────────────────────
print("[7/7] Exporting CSVs...")

dim_customers.to_csv(f"{OUTPUT_DIR}/Dim_Customers.csv", index=False)
print(f"   ✓ Dim_Customers.csv          ({len(dim_customers):,} rows)")

dim_devices.to_csv(f"{OUTPUT_DIR}/Dim_Devices.csv", index=False)
print(f"   ✓ Dim_Devices.csv            ({len(dim_devices):,} rows)")

bridge_cust_device.to_csv(f"{OUTPUT_DIR}/Bridge_Customer_Device.csv", index=False)
print(f"   ✓ Bridge_Customer_Device.csv ({len(bridge_cust_device):,} rows)")

dim_geo.to_csv(f"{OUTPUT_DIR}/Dim_Geo.csv", index=False)
print(f"   ✓ Dim_Geo.csv                ({len(dim_geo):,} rows)")

fact_alerts.to_csv(f"{OUTPUT_DIR}/Fact_Alerts.csv", index=False)
print(f"   ✓ Fact_Alerts.csv            ({len(fact_alerts):,} rows)")

# Partition transactions by Year-Quarter for performance
for (yr, qt), grp in fact_transactions.groupby(["Year", "Quarter"]):
    fname = f"{OUTPUT_DIR}/Fact_Transactions_Y{yr}_Q{qt}.csv"
    grp.to_csv(fname, index=False)
    print(f"   ✓ Fact_Transactions_Y{yr}_Q{qt}.csv  ({len(grp):,} rows)")

# Summary stats
print("\n" + "=" * 60)
print("  SENTINEL-X  //  Data Generation Complete")
print("=" * 60)
total_exposure = fact_alerts["Exposure_Amount"].sum()
fp_rate        = fact_alerts["Is_False_Positive"].mean() * 100
confirmed      = (fact_transactions["Fraud_Label"] == "Confirmed_Fraud").sum()
print(f"  Total Transactions   : {len(fact_transactions):>12,}")
print(f"  Confirmed Fraud Txns : {confirmed:>12,}")
print(f"  Total Alerts         : {len(fact_alerts):>12,}")
print(f"  Total $ Exposure     : ${total_exposure:>14,.2f}")
print(f"  False Positive Rate  : {fp_rate:>11.1f}%")
print(f"  Synthetic IDs        : {dim_customers['Is_Synthetic'].sum():>12,}")
print(f"  Fraud Ring Devices   : {FRAUD_RING_SIZE:>12,}")
print("=" * 60)
