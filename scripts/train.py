"""Train PhishNet on the PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0).

Downloads the dataset if not present, extracts PhishNet lexical features
from the raw URLs (we deliberately ignore the dataset's precomputed
features so the shipped model only depends on the URL string), trains a
RandomForest, evaluates on a stratified held-out test set, and saves the
model + metrics into phishnet/artifacts/.

Usage: python scripts/train.py [--sample N]
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split

from phishnet.features import FEATURE_NAMES, feature_vector
from phishnet.model import METRICS_PATH, MODEL_PATH, PhishNetModel

DATA_URL = ("https://archive.ics.uci.edu/static/public/967/"
            "phiusiil+phishing+url+dataset.zip")
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
CSV_PATH = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"


def ensure_dataset() -> Path:
    if CSV_PATH.exists():
        return CSV_PATH
    DATA_DIR.mkdir(exist_ok=True)
    zip_path = DATA_DIR / "phiusiil.zip"
    print(f"Downloading {DATA_URL} ...")
    urllib.request.urlretrieve(DATA_URL, zip_path)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(DATA_DIR)
    zip_path.unlink()
    return CSV_PATH


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=40000,
                    help="rows to sample (stratified) for training; 0 = all")
    args = ap.parse_args()

    df = pd.read_csv(ensure_dataset(), usecols=["URL", "label"],
                     encoding="utf-8-sig")
    # PhiUSIIL: label 1 = legitimate, 0 = phishing. Flip to 1 = phishing.
    df["y"] = 1 - df["label"]
    print(f"Dataset rows: {len(df)} "
          f"(phishing={int(df.y.sum())}, legitimate={int((1-df.y).sum())})")

    if args.sample and args.sample < len(df):
        parts = [g.sample(n=int(args.sample * len(g) / len(df)),
                          random_state=42)
                 for _, g in df.groupby("y")]
        df = pd.concat(parts).sample(frac=1, random_state=42)
        print(f"Sampled {len(df)} rows for training")

    # PhiUSIIL legitimate URLs are almost all bare homepages while phishing
    # URLs have deep paths, so a naive model learns "has a path = phishing"
    # and flags e.g. github.com/user. Augment legitimate URLs with common
    # realistic paths to break that spurious correlation (documented in
    # README). Test metrics below are on the augmented distribution.
    import random
    rng = random.Random(42)
    paths = ["/", "/about", "/login", "/signin", "/products", "/blog/post-1",
             "/search?q=shoes", "/account/settings", "/wiki/Phishing",
             "/dp/B08N5WRWNW", "/news/2026/story.html", "/contact",
             "/pricing", "/docs/getting-started", "/user/profile?id=42"]
    urls = [u.rstrip("/") + rng.choice(paths)
            if (y == 0 and rng.random() < 0.75) else u
            for u, y in zip(df["URL"].astype(str), df["y"])]

    print("Extracting features ...")
    X = [feature_vector(u) for u in urls]
    y = df["y"].tolist()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=None, min_samples_leaf=2,
        n_jobs=-1, random_state=42, class_weight="balanced")
    clf.fit(X_train, y_train)

    pred = clf.predict(X_test)
    metrics = {
        "dataset": "PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0)",
        "dataset_rows_total": 235795,
        "rows_used": len(df),
        "train_rows": len(X_train),
        "test_rows": len(X_test),
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision_score(y_test, pred)), 4),
        "recall": round(float(recall_score(y_test, pred)), 4),
        "f1": round(float(f1_score(y_test, pred)), 4),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
        "model": "RandomForestClassifier(n_estimators=200, min_samples_leaf=2)",
        "features": FEATURE_NAMES,
    }
    importances = dict(zip(FEATURE_NAMES,
                           [float(v) for v in clf.feature_importances_]))
    metrics["top_features"] = sorted(importances.items(),
                                     key=lambda kv: -kv[1])[:10]

    model = PhishNetModel(clf, importances)
    model.save()
    metrics["model_artifact"] = MODEL_PATH.name
    metrics["model_artifact_bytes"] = MODEL_PATH.stat().st_size
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2))
    print(json.dumps({k: metrics[k] for k in
                      ("accuracy", "precision", "recall", "f1",
                       "confusion_matrix")}, indent=2))
    print("Saved model + metrics to phishnet/artifacts/")


if __name__ == "__main__":
    main()
