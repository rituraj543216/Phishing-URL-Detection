import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score
import pickle
from feature import FeatureExtraction

# Load dataset
df = pd.read_csv("phishing.csv").sample(2000, random_state=42)

# Clean data
df = df[['url', 'label']]
df = df.dropna()

# Convert label (0 = safe, 1 = phishing → convert to -1,1)
df['label'] = df['label'].replace({0: 1, 1: -1})

print("Total URLs:", len(df))

# 🔥 Extract features from URLs
X = []
y = []

for i, row in df.iterrows():
    try:
        features = FeatureExtraction(row['url']).getFeaturesList()

        # Ensure correct feature length
        if len(features) == 30:
            X.append(features)
            y.append(row['label'])
    except:
        continue

print("Valid samples:", len(X))

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# Train model
model = GradientBoostingClassifier(
    n_estimators=300,
    learning_rate=0.05,
    max_depth=5
)

model.fit(X_train, y_train)

# Accuracy
y_pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))

# Save model
pickle.dump(model, open("model.pkl", "wb"))

print("✅ Model trained successfully!")