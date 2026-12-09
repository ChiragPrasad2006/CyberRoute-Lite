"""Train and serialize the Random Forest Network Intrusion Detection model."""

from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "cicids2017_train.csv"
MODEL_PATH = BASE_DIR / "models" / "rf_ids_model.joblib"

NON_BEHAVIORAL_COLS = ["Src_IP", "Dst_IP"]
TARGET_COL = "Label"


def main() -> None:
    """Load training data, train RandomForestClassifier, evaluate, and save artifact."""
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Training dataset not found at {DATA_PATH}. Run generate_dataset.py first."
        )

    df = pd.read_csv(DATA_PATH)
    feature_df = df.drop(columns=[*NON_BEHAVIORAL_COLS, TARGET_COL])
    feature_columns = list(feature_df.columns)
    X = feature_df
    y = df[TARGET_COL]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    labels = list(clf.classes_)
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    report = classification_report(y_test, y_pred, digits=4)

    print(f"Test Accuracy: {accuracy:.4f} ({accuracy * 100:.2f}%)\n")
    print("Confusion Matrix (rows=actual, cols=predicted):")
    print(pd.DataFrame(cm, index=labels, columns=labels).to_string())
    print("\nClassification Report:")
    print(report)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": clf,
        "feature_columns": feature_columns,
    }
    joblib.dump(artifact, MODEL_PATH)
    print(f"Saved model artifact to {MODEL_PATH}")


if __name__ == "__main__":
    main()
