"""Train an offline research baseline on a supplied, licensed CSV."""
import argparse
import csv
import json
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.pipeline import make_pipeline
from joblib import dump


def train(path, destination):
    with path.open(encoding="utf-8-sig",newline="") as file:
        rows = list(csv.DictReader(file))
    seen = set()
    for row in rows:
        key = " ".join(row["text"].casefold().split())
        if not all(row[k].strip() for k in ("text","label","source","licence","language")):
            raise ValueError("Missing provenance or label")
        if key in seen or row["split"] not in ("train","test") or row["synthetic"] not in ("yes","no"):
            raise ValueError("Duplicate example or invalid split/metadata")
        if row["split"] == "test" and row["synthetic"] != "no":
            raise ValueError("Test rows must be real")
        seen.add(key)
    training = [r for r in rows if r["split"]=="train"]
    test = [r for r in rows if r["split"]=="test"]
    if not test or len(set(r["label"] for r in training))<2:
        raise ValueError("Provide independent test rows and at least two train labels")
    model = make_pipeline(TfidfVectorizer(analyzer="char",ngram_range=(3,5),max_features=50000),
                          LogisticRegression(max_iter=500,class_weight="balanced",random_state=42))
    model.fit([r["text"] for r in training],[r["label"] for r in training])
    metrics = {}
    for language in ["all",*sorted(set(r["language"] for r in test))]:
        group = test if language=="all" else [r for r in test if r["language"]==language]
        metrics[language]=classification_report([r["label"] for r in group],model.predict([r["text"] for r in group]),output_dict=True,zero_division=0)
    destination.mkdir(parents=True,exist_ok=False)
    dump(model,destination/"baseline.joblib")
    (destination/"evaluation.json").write_text(json.dumps(metrics,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("csv",type=Path)
    parser.add_argument("destination",type=Path)
    args=parser.parse_args()
    train(args.csv,args.destination)
