"""Fine-tune an operator-provided local XLM-R/MuRIL checkpoint; no downloads."""
import argparse
import csv
import json
from pathlib import Path


def read_rows(path):
    with path.open(encoding="utf-8-sig",newline="") as file:
        rows=list(csv.DictReader(file))
    known=set()
    for row in rows:
        if not all(row.get(k,"").strip() for k in ("text","source","licence","language","label")):
            raise ValueError("Every row needs text, label and provenance.")
        key=" ".join(row["text"].casefold().split())
        if key in known or row["split"] not in ("train","test") or row["synthetic"] not in ("yes","no"):
            raise ValueError("Invalid split, synthetic field or duplicate text.")
        if row["split"]=="test" and row["synthetic"]=="yes":
            raise ValueError("Synthetic test row found.")
        known.add(key)
    train=[r for r in rows if r["split"]=="train"]
    test=[r for r in rows if r["split"]=="test"]
    labels=sorted({r["label"] for r in train})
    if len(labels)<2 or not test or any(r["label"] not in labels for r in test):
        raise ValueError("Provide at least two train labels and a compatible real test set.")
    return train,test,labels


def main():
    parser=argparse.ArgumentParser()
    for name in ("csv","checkpoint","output"):parser.add_argument(name,type=Path)
    args=parser.parse_args()
    train,test,labels=read_rows(args.csv)
    import torch
    from sklearn.metrics import classification_report
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.manual_seed(42)
    tokenizer=AutoTokenizer.from_pretrained(args.checkpoint,local_files_only=True)
    model=AutoModelForSequenceClassification.from_pretrained(args.checkpoint,local_files_only=True,
        num_labels=len(labels),id2label=dict(enumerate(labels)),label2id={v:k for k,v in enumerate(labels)},
        ignore_mismatched_sizes=True,use_safetensors=True)
    optimizer=torch.optim.AdamW(model.parameters(),lr=2e-5)
    def encode(batch):
        return tokenizer([r["text"] for r in batch],padding=True,truncation=True,max_length=192,return_tensors="pt")
    model.train()
    for _ in range(2):
        order=torch.randperm(len(train)).tolist()
        for i in range(0,len(order),4):
            batch=[train[j] for j in order[i:i+4]]
            optimizer.zero_grad()
            loss=model(**encode(batch),labels=torch.tensor([labels.index(r["label"]) for r in batch])).loss
            loss.backward()
            optimizer.step()
    model.eval()
    predictions=[]
    with torch.no_grad():
        for i in range(0,len(test),4):
            predictions.extend(labels[j] for j in model(**encode(test[i:i+4])).logits.argmax(-1).tolist())
    metrics={}
    for language in ["all",*sorted({r["language"] for r in test})]:
        indexes=[i for i,r in enumerate(test) if language=="all" or r["language"]==language]
        metrics[language]=classification_report([test[i]["label"] for i in indexes],[predictions[i] for i in indexes],output_dict=True,zero_division=0)
    args.output.mkdir(parents=True,exist_ok=False)
    model.save_pretrained(args.output,safe_serialization=True)
    tokenizer.save_pretrained(args.output)
    (args.output/"evaluation.json").write_text(json.dumps(metrics,indent=2))


if __name__=="__main__":
    main()
