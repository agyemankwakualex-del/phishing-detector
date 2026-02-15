# train_model.py - Train ML models
import pandas as pd
import numpy as np
import pickle
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from features import FeatureExtractor
import os

def train_email_model():
    """Train email classification model"""
    print("Training email model...")
    
    # Create directories
    os.makedirs('models', exist_ok=True)
    
    # Load or create dataset
    if not os.path.exists('data/email_dataset.csv'):
        print("Creating dataset...")
        from prepare_data import create_email_dataset
        create_email_dataset()
    
    df = pd.read_csv('data/email_dataset.csv')
    
    # Extract features
    feature_extractor = FeatureExtractor()
    X = []
    
    for email in df['email']:
        features = feature_extractor.extract_email_features(email)
        feature_vector = list(features.values())
        X.append(feature_vector)
    
    X = np.array(X)
    y = df['label'].values
    
    print(f"Features extracted: {X.shape[1]} features per sample")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"Training samples: {X_train.shape[0]}")
    print(f"Testing samples: {X_test.shape[0]}")
    
    # Train model
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        class_weight='balanced'
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print("\n" + "="*50)
    print(f"Model Accuracy: {accuracy:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, 
                               target_names=['Legitimate', 'Phishing']))
    print("="*50)
    
    # Feature importance
    feature_names = list(feature_extractor.extract_email_features("").keys())
    importances = model.feature_importances_
    
    print("\nTop 5 Important Features:")
    for idx in np.argsort(importances)[-5:][::-1]:
        print(f"  {feature_names[idx]}: {importances[idx]:.3f}")
    
    # Save model
    with open('models/email_model.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    # Save feature names
    with open('models/email_features.pkl', 'wb') as f:
        pickle.dump(feature_names, f)
    
    print("\n✓ Email model saved to models/email_model.pkl")
    return model

def create_url_dataset():
    """Create comprehensive URL dataset for training"""
    
    # ============ PHISHING URLS ============
    phishing_urls = [
        # IP address URLs
        "http://192.168.1.100/login",
        "http://10.0.0.1/paypal.com/verify",
        "http://217.146.253.158/bank-of-america",
        
        # Suspicious TLDs
        "http://secure-login-verify-account.xyz",
        "http://bank-account-update.info",
        "http://free-prize-claim.online",
        "http://amazon-payment-confirm.top",
        "http://microsoft-account-verify.club",
        "http://netflix-billing-renew.online",
        "http://apple-id-verify.xyz/login",
        "http://google-account-recovery.biz",
        "http://paypal-security-center.tk",
        "http://facebook-login.ml",
        
        # URL shorteners
        "http://bit.ly/3kL9xR2",
        "http://tinyurl.com/y8k9p3m",
        "http://ow.ly/XN8r30qRk",
        
        # Brand in subdomain (deceptive)
        "http://paypal.secure-login-verify.com",
        "http://amazon.account-update.net",
        "http://apple.id-verify.org",
        "http://microsoft.security-alert.co",
        "http://netflix.billing-update.info",
        "http://google.account-recovery.xyz",
        
        # Brand in path (deceptive)
        "http://fake-login.com/paypal/verify",
        "http://secure-server.net/amazon/login",
        "http://account-verify.org/apple/id",
        "http://billing-center.com/netflix/renew",
        "http://security-check.net/microsoft/alert",
        
        # @ symbol in URL
        "http://www.paypal.com@phishing-site.ru",
        "http://amazon.com@malicious-site.net/login",
        
        # Multiple subdomains
        "http://login.verify.account.secure.bank-update.com",
        "http://security.check.auth.paypal-verify.net",
        
        # Long URLs
        "http://secure-login-verification-account-security-update-center.com/login/verify/authenticate/checkout/payment/confirm",
        
        # Hyphen abuse
        "http://pay-pal-secure-account-verification-login.com",
        "http://www.ama-zon-secure-update.net",
        
        # HTTPS in domain (deceptive)
        "http://https-www-paypal-com.phishing-site.com",
        "http://https-amazon-secure.net",
        
        # Port numbers
        "http://fake-bank.com:8080/login",
        "http://secure-login.org:8443/verify",
        
        # Encoded characters
        "http://paypal.com%40phishing-site.ru",
        "http://amazon%2Dsecure.com/login",
        
        # Suspicious country TLDs
        "http://apple-id-verify.tk",
        "http://microsoft-account.ml",
        "http://amazon-payment.ga",
        "http://netflix-renew.cf",
    ]
    
    # ============ LEGITIMATE URLS ============
    legitimate_urls = [
        # Major websites
        "https://www.google.com",
        "https://www.google.com/search?q=phishing",
        "https://mail.google.com",
        "https://drive.google.com",
        
        "https://github.com",
        "https://github.com/username/project",
        "https://stackoverflow.com/questions",
        "https://stackoverflow.com/users/12345",
        
        "https://www.amazon.com",
        "https://www.amazon.com/gp/cart/view.html",
        "https://aws.amazon.com",
        
        "https://www.youtube.com",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        
        "https://www.linkedin.com",
        "https://www.linkedin.com/in/username",
        
        "https://www.twitter.com",
        "https://www.twitter.com/home",
        
        "https://www.instagram.com",
        "https://www.instagram.com/username",
        
        "https://www.netflix.com",
        "https://www.netflix.com/browse",
        
        "https://www.paypal.com",
        "https://www.paypal.com/myaccount",
        
        "https://www.microsoft.com",
        "https://www.microsoft.com/en-us/software-download",
        
        "https://www.apple.com",
        "https://www.apple.com/iphone",
        
        "https://www.facebook.com",
        "https://www.facebook.com/username",
        
        "https://en.wikipedia.org",
        "https://en.wikipedia.org/wiki/Phishing",
        
        "https://www.reddit.com",
        "https://www.reddit.com/r/cybersecurity",
        
        "https://www.dropbox.com",
        "https://www.dropbox.com/home",
        
        "https://www.spotify.com",
        "https://open.spotify.com/playlist",
        
        "https://www.adobe.com",
        "https://www.adobe.com/acrobat/online.html",
        
        "https://www.salesforce.com",
        "https://login.salesforce.com",
        
        "https://www.zoom.us",
        "https://zoom.us/recording",
        
        "https://www.slack.com",
        "https://app.slack.com/client",
        
        "https://www.trello.com",
        "https://trello.com/b/boardname",
        
        "https://www.atlassian.com",
        "https://id.atlassian.com/login",
        
        "https://www.cloudflare.com",
        "https://dash.cloudflare.com",
    ]
    
    # Add more legitimate URLs with parameters (these are safe patterns)
    legitimate_with_params = [
        "https://www.google.com/search?q=cybersecurity&safe=active",
        "https://www.amazon.com/s?k=laptop&ref=nb_sb_noss",
        "https://www.youtube.com/results?search_query=python+tutorial",
        "https://github.com/search?q=machine+learning&type=repositories",
        "https://stackoverflow.com/questions/tagged/python?tab=Votes",
    ]
    legitimate_urls.extend(legitimate_with_params)
    
    # Create labels: 1 for phishing, 0 for legitimate
    urls = phishing_urls + legitimate_urls
    labels = [1] * len(phishing_urls) + [0] * len(legitimate_urls)
    
    print(f"Created URL dataset with {len(urls)} samples")
    print(f"  - Phishing URLs: {len(phishing_urls)}")
    print(f"  - Legitimate URLs: {len(legitimate_urls)}")
    
    return urls, labels

def train_url_model():
    """Train URL classification model"""
    print("\n" + "="*50)
    print("Training URL model...")
    
    # Create dataset - THIS WAS MISSING!
    urls, labels = create_url_dataset()
    
    # Extract features
    feature_extractor = FeatureExtractor()
    X = []
    
    for url in urls:
        features = feature_extractor.extract_url_features(url)
        feature_vector = list(features.values())
        X.append(feature_vector)
    
    X = np.array(X)
    y = np.array(labels)
    
    # Count phishing and legitimate URLs
    phishing_count = sum(1 for label in labels if label == 1)
    legitimate_count = sum(1 for label in labels if label == 0)
    
    print(f"URL Features extracted: {X.shape[1]} features per sample")
    print(f"Dataset: {phishing_count} phishing, {legitimate_count} legitimate")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    
    # Train model
    model = RandomForestClassifier(
        n_estimators=50,
        max_depth=8,
        random_state=42,
        class_weight='balanced'
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\nURL Model Accuracy: {accuracy:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, 
                               target_names=['Legitimate', 'Phishing']))
    
    # Save model
    os.makedirs('models', exist_ok=True)
    with open('models/url_model.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    # Save feature names
    feature_names = list(feature_extractor.extract_url_features("http://example.com").keys())
    with open('models/url_features.pkl', 'wb') as f:
        pickle.dump(feature_names, f)
    
    print("✓ URL model saved to models/url_model.pkl")
    return model

if __name__ == "__main__":
    print("="*50)
    print("PHISHING DETECTOR MODEL TRAINING")
    print("="*50)
    
    # Train both models
    email_model = train_email_model()
    url_model = train_url_model()
    
    print("\n" + "="*50)
    print("TRAINING COMPLETE!")
    print("Models saved in 'models/' directory")
    print("="*50)