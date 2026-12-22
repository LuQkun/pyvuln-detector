"""Train the production model on all five folds and save it with its threshold and SHA-256 hash.

The settings come from 08_improve_model.py. Report the scores of the cross-validation, never the scores of this model on its own data.
Usage: python scripts/09_train_final_model.py
"""
import hashlib, json, sys, warnings
from pathlib import Path
import joblib
import pandas as pd
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
warnings.filterwarnings("ignore", category=SyntaxWarning)
from src.detector import META, MODEL
from src.training.model import words_and_flow

if __name__ == "__main__":
    choice = json.loads((ROOT / "results/unchanged/production_choice.json").read_text())
    if choice["features"] != "words + flow":
        raise SystemExit(f"src/training/model.py builds 'words + flow', but the chosen features are '{choice['features']}'.")
    df = pd.read_csv(ROOT / "data/processed/unchanged/all_folds.csv")
    model = words_and_flow(choice["C"]).fit(df["code"], df["class"])
    joblib.dump(model, MODEL, compress=3)
    META.write_text(json.dumps({**choice, "functions": len(df), "scikit_learn": sklearn.__version__,
                                "sha256": hashlib.sha256(MODEL.read_bytes()).hexdigest()}, indent=2))
    print(f"Saved {MODEL.relative_to(ROOT)} ({MODEL.stat().st_size / 1e6:.1f} MB), threshold {choice['threshold']}")
