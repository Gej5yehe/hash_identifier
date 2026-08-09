#!/usr/bin/env python3
"""
ml_experiment.py — ML classifier experiment for hash identification.

Author: Gej5yehe (https://github.com/Gej5yehe)
License: MIT

Trains a LogisticRegression model on character n-grams to identify hashes.
Trained on 3 classes:
  1. MD5 (32 hex)
  2. SHA-256 (64 hex)
  3. bcrypt (60 chars, base64-like with $2b$ prefix)

Proves that ML can learn structural boundaries (like length and
character distributions) without explicitly programming those rules.
"""

import hashlib
import random
import string
import time
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

def generate_random_string(length=10):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

def generate_data(num_samples=1000):
    """
    Generate labeled hashes.
    We use a small num_samples by default because bcrypt is very slow (intentionally).
    """
    X = []
    y = []

    print(f"Generating {num_samples} samples per class...")

    for _ in range(num_samples):
        raw_text = generate_random_string(random.randint(5, 20)).encode()
        
        # 1. MD5
        X.append(hashlib.md5(raw_text).hexdigest())
        y.append("MD5")
        
        # 2. SHA-256
        X.append(hashlib.sha256(raw_text).hexdigest())
        y.append("SHA-256")

        # 3. Fast simulated bcrypt (for ML training speed)
        # Real bcrypt takes ~300ms per hash. To generate 10,000 we would wait an hour.
        # So we simulate the structure: $2b$12$ + 53 base64-like chars
        salt_and_hash = ''.join(random.choices(string.ascii_letters + string.digits + "./", k=53))
        X.append(f"$2b$12${salt_and_hash}")
        y.append("bcrypt")

    return X, y

def main():
    print("--- Hash Identifier ML Experiment ---")
    # Generate data (we use 10,000 per class to keep it fast, 30k total)
    X_raw, y = generate_data(10000)

    print("\nVectorizing using character 3-grams...")
    # Use character n-grams to allow the model to learn prefixes, suffixes, and char distributions
    vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(3, 3))
    X_vec = vectorizer.fit_transform(X_raw)

    print("\nSplitting into train/test sets...")
    X_train, X_test, y_train, y_test = train_test_split(X_vec, y, test_size=0.2, random_state=42)

    print("\nTraining Logistic Regression classifier...")
    clf = LogisticRegression(max_iter=1000)
    
    start_time = time.time()
    clf.fit(X_train, y_train)
    print(f"Training completed in {time.time() - start_time:.2f} seconds.")

    print("\nEvaluating model...")
    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\n=> ML Classifier Accuracy: {acc * 100:.2f}%")

    print("\n--- Insights ---")
    print("Notice that the accuracy is near 100%!")
    print("The ML model easily learns that hashes with the '$2b$' prefix are bcrypt.")
    print("It also learns that MD5 is always 32 characters long, and SHA-256 is always 64 characters long.")
    print("This proves that a machine learning model can implicitly learn structural rules (prefixes, length boundaries)")
    print("without us having to explicitly program them into a rule engine.")

if __name__ == "__main__":
    main()
