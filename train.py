import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
import onnxruntime as rt
import sys

# Define the exact 25 lexical features extracted directly from URL structure
LEXICAL_FEATURES = [
    'NumDots',
    'SubdomainLevel',
    'PathLevel',
    'UrlLength',
    'NumDash',
    'NumDashInHostname',
    'AtSymbol',
    'TildeSymbol',
    'NumUnderscore',
    'NumPercent',
    'NumQueryComponents',
    'NumAmpersand',
    'NumHash',
    'NumNumericChars',
    'NoHttps',
    'RandomString',
    'IpAddress',
    'DomainInSubdomains',
    'DomainInPaths',
    'HttpsInHostname',
    'HostnameLength',
    'PathLength',
    'QueryLength',
    'DoubleSlashInPath',
    'NumSensitiveWords'
]

def main():
    print(f"Starting training pipeline with {len(LEXICAL_FEATURES)} pure lexical features...")
    
    dataset_path = 'Phishing_Legitimate_full.csv'
    
    try:
        df = pd.read_csv(dataset_path)
        print(f"Dataset '{dataset_path}' loaded successfully! Total rows: {len(df)}")
    except FileNotFoundError:
        print(f"Dataset '{dataset_path}' not found! Please place it in the project root.")
        sys.exit(1)
        
    if 'CLASS_LABEL' not in df.columns:
        print("Dataset must contain 'CLASS_LABEL' column.")
        sys.exit(1)

    # Verify all lexical features exist in dataset
    missing = [f for f in LEXICAL_FEATURES if f not in df.columns]
    if missing:
        print(f"Missing feature columns in dataset: {missing}")
        sys.exit(1)

    # Extract target and selected 25 lexical features
    y = df['CLASS_LABEL'].to_numpy(dtype=int)
    X_df = df[LEXICAL_FEATURES]
    X = X_df.to_numpy(dtype=np.float32)

    num_features = X.shape[1]
    print(f"Selected {num_features} lexical features for model training.")

    # Train-Test Split (80% train, 20% test)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    print(f"Training set: {len(X_train)} samples, Validation set: {len(X_test)} samples.")

    # Train RandomForest model
    print("Training RandomForestClassifier model (n_estimators=100)...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1)
    
    clf.fit(X_train, y_train)
    
    train_acc = clf.score(X_train, y_train)
    val_acc = clf.score(X_test, y_test)
    print(f"Training Accuracy: {train_acc * 100:.2f}%")
    print(f"Validation Accuracy: {val_acc * 100:.2f}%")

    # Export model to ONNX
    print("Exporting model to ONNX format...")
    initial_type = [('inputs', FloatTensorType([None, num_features]))]
    
    options = {id(clf): {'zipmap': False}}
    onx = convert_sklearn(
        clf, 
        initial_types=initial_type, 
        target_opset=12,
        options=options
    )
    
    model_output_path = "custom_model.onnx"
    with open(model_output_path, "wb") as f:
        f.write(onx.SerializeToString())
    
    print(f"Model successfully saved to '{model_output_path}'!")
    
    # Test ONNX Inference
    print("Testing ONNX Inference on sample dummy data...")
    sess = rt.InferenceSession(model_output_path, providers=["CPUExecutionProvider"])
    
    # Test with dummy inputs (shape [2, 25])
    test_input = np.zeros((2, num_features), dtype=np.float32)
    res = sess.run(None, {'inputs': test_input})
    print("Predictions shape:", res[0].shape)
    print("Probabilities sample:", res[1][:2])

if __name__ == "__main__":
    main()
